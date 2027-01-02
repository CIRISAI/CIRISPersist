//! v62.0.5 — **WHO A ROW'S SIGNER SPEAKS FOR, AT THAT ROW** (CC C1.8): the
//! Kernel's `consent_state::party_of` over the seat lane's one reading
//! ([`SeatReading`]), exactly as capacity consent reads a row's party
//! ([`super::consent`]). Edge's MLS door compares PERSONS, each read at its
//! own row: the party an `mls:*` row's signer speaks for AT THAT ROW must equal
//! the party the leaf's `mls:leaf_vouch` signer speaks for AT THE VOUCH. A
//! head read would drop an evicted device, so it is never one.
//!
//! The rows gathered: `row` with its past, and the signer's key lane (its
//! records, its revocation, the occurrence rows naming it: an evicted
//! device's included). Nothing here decides a rule.

use super::claims::SeatReading;
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::consent_state::party_of;
pub use crate::present::k5::consent_state::Party;
use crate::present::k5::seat::{self, StatementVoice};
use crate::present::Key;
use std::collections::{BTreeMap, BTreeSet};

/// **The party `signer` speaks for at the held row `row`** (Kernel
/// `party_of`): `Person(p)` where the person reading at `row` (inclusive) names
/// one, else `Unresolved(signer)`. An agent's key is itself, never its owner;
/// a voice's room key is the voice.
///
/// # Errors
/// [`AskError::Waiting`] where `row` (or a row its past names) is not held;
/// as [`seats::presented_over`].
pub async fn party_at<D>(dir: &D, signer: &Key, row: &RowId) -> Result<Party<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = seats::presented_with_identities(dir, vec![*row], signer).await?;
    let law = p.law();
    p.read(|sc, spec| {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rd = SeatReading { sc, law, spec, kv };
        Ok(party_of(&rd, signer, row))
    })
}

/// v63.1.0 — **the identity a key is bound under, as of now**, read from the
/// directory's own verified state: the person whose self roster seats `key`
/// ([`seats::person_of_key`], the crate's `seat::person_keys`), or the agent
/// `key` is a live further key of ([`super::agent_keys::agent_of_key`]).
/// `None` where neither has the key (a node's, an agent's first key, a key not
/// yet seated) and for a key that has left. A key bound under an identity signs
/// every row as that identity ([`crate::federation::edition2::produce::signer_pen`]).
///
/// # Errors
/// As [`seats::person_of_key`].
pub async fn bound_identity<D>(dir: &D, key: &Key) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let bound = match seats::person_of_own_key(dir, key).await {
        Ok(person) => match person.map(|(p, _)| p).filter(|person| person != key) {
            None => {
                let now = crate::host::clock::now().timestamp_millis();
                super::agent_keys::agent_of_key(dir, key, u64::try_from(now).unwrap_or(0))
                    .await
                    .map(|a| a.map(|(agent, _)| agent))
            }
            person => Ok(person),
        },
        Err(e) => Err(e),
    };
    match bound {
        Ok(identity) => Ok(identity),
        // A key whose seat has not concluded here (its add, or a row it names,
        // is not held or not decided) is seated in no roster this node reads:
        // unbound.
        Err(
            AskError::Waiting { .. } | AskError::Undecided { .. } | AskError::UndecidedAt { .. },
        ) => Ok(None),
        Err(e) => Err(e),
    }
}

/// v63.1.0 -- **the rows that seat the key of `pen` under the identity it signs
/// as** (`pen.iss`): the heads of that identity's self roster that seat the
/// key. A row signed as an identity by one of its keys reads for that identity
/// only where the seating is in the row's own causal past, so a producer cites
/// these (`refs.also.cites`). Empty where the pen is the key's own reference
/// (the key signs as itself, nothing to cite), or no roster seats the key.
///
/// v63.8.0 (CC 3.3.6) -- for an agent's further key, the row its owner added
/// it by ([`super::agent_keys::agent_of_key`]).
///
/// # Errors
/// [`AskError::Waiting`] where the row that adds the key is not complete yet;
/// the directory's read failures; never an empty answer in their place.
pub async fn seating_cites<D>(dir: &D, pen: &super::produce::Pen) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let own_key = ciris_verify_core::edition2::identity_ref(&pen.kid);
    if own_key == pen.iss {
        return Ok(Vec::new());
    }
    let now = crate::host::clock::now().timestamp_millis();
    let now_ms = u64::try_from(now).unwrap_or(0);
    if let Some((agent, on)) = super::agent_keys::agent_of_key(dir, &own_key, now_ms).await? {
        if agent == pen.iss {
            return Ok(vec![on]);
        }
    }
    let room = seats::room_of_own_key(dir, &own_key).await?;
    let read = seats::devices_of_read_in(dir, &pen.iss, false, room.as_deref()).await?;
    // Only the gap that adds THIS key matters: another device's missing add
    // holds nothing up.
    if !read.devices.iter().any(|d| d.key == own_key) {
        let gap = seats::gap_adding(dir, &read, &pen.iss, &own_key).await?;
        if !gap.is_empty() {
            crate::ask::verdict_log::verdict(
                "seating_cites",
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
    Ok(read
        .devices
        .into_iter()
        .find(|d| d.key == own_key)
        .map(|d| d.roster_heads)
        .unwrap_or_default())
}

/// v63.8.0 (CC 2.6.1.7, CC 3.3.6) -- **whose word the held row `row` is**, as
/// far as this node knows now: the person or the agent its author's key speaks
/// for on it. A key that signed under its own name speaks for itself, or for
/// the person whose list has it. `None` where it speaks for nobody: an end of
/// the key does not reach the row, or the key is not one of the author's. The
/// key that signed is the row's signer whatever this says.
///
/// # Errors
/// [`AskError::Waiting`] where the row, or one the answer needs, is not held;
/// read failures.
pub async fn speaker_of<D>(dir: &D, row: &RowId) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::authority::{speaks_for, Speaks};
    let waiting = |lacks: Vec<RowId>| AskError::Waiting {
        lacks,
        not_presentable: Vec::new(),
    };
    let super::rows::Loaded::Row(r) = super::rows::load_row(dir, row).await? else {
        return Err(waiting(vec![*row]));
    };
    // The row speaks in the room it is placed in.
    let room = seats::room_of_row(&r);
    let mut lacks = Vec::new();
    for v in r
        .voices
        .iter()
        .filter(|v| Some(&v.iss) == r.author.as_ref())
    {
        match speaks_for(dir, &r, &v.key, &v.iss, &[], room.as_deref()).await? {
            Speaks::Yes { party } => return Ok(Some(party)),
            Speaks::No => {}
            Speaks::NotYet { waits_on } => lacks.push(waits_on),
        }
    }
    if lacks.is_empty() {
        Ok(None)
    } else {
        Err(waiting(lacks))
    }
}

/// v63.1.0 — **the one identity that issued a held key record of `key`**
/// (the record's `author`, where it is not the key itself). A key whose add
/// is not complete yet is no one's device (Kernel 0.7.4), but its record
/// still says whose list it is being added to, so a reading of that list can
/// wait for the add. `None` where no record names another issuer, or where
/// several do.
///
/// # Errors
/// As [`rows::load_row`].
pub async fn record_issuer<D>(dir: &D, key: &Key) -> Result<Option<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let fam = ciris_verify_core::namespace_match::family_id("key:record");
    let mut issuers: BTreeSet<Key> = BTreeSet::new();
    for id in crate::ask::rows::rows_about_in_family(dir, &fam, key).await? {
        if let crate::ask::rows::Loaded::Row(r) = crate::ask::rows::load_row(dir, &id).await? {
            if let Some(a) = r.author.as_ref().filter(|a| *a != key) {
                issuers.insert(a.clone());
            }
        }
    }
    Ok(match issuers.len() {
        1 => issuers.into_iter().next(),
        _ => None,
    })
}

/// v63.1.0 — **what a statement speaks for**: the Kernel's
/// `seat::statement_voice_at` over the held row `row`'s own causal past, the
/// row included. `kid` is the statement's key and `iss` the identity it was
/// signed as (both as identity references); `own_row` is true only for a key's
/// proof of possession on its `identity:occurrence` row and its own revocation
/// of itself ([`StatementVoice::OwnRow`] / [`StatementVoice::SeatedKeySignsAsItself`]).
/// A reading never defaults to a voice: where the row's past is not held it
/// waits.
///
/// # Errors
/// [`AskError::Waiting`] where `row` (or a row its past names) is not held;
/// [`AskError::Undecided`] where the row did not conclude; as
/// [`seats::presented_over`].
pub async fn statement_voice_at<D>(
    dir: &D,
    row: &RowId,
    kid: &Key,
    iss: &Key,
    own_row: bool,
) -> Result<StatementVoice<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // The row speaks in the room it is placed in.
    let room = match super::rows::load_row(dir, row).await? {
        super::rows::Loaded::Row(r) => seats::room_of_row(&r),
        _ => None,
    };
    statement_voice_in(dir, row, kid, iss, own_row, room.as_deref()).await
}

/// v63.10.0 — [`statement_voice_at`], the lists asked in the room `at_room`: that of what the
/// answer is compared with ([`super::authority::speaks_for`]).
///
/// # Errors
/// As [`statement_voice_at`].
pub(crate) async fn statement_voice_in<D>(
    dir: &D,
    row: &RowId,
    kid: &Key,
    iss: &Key,
    own_row: bool,
    at_room: Option<&str>,
) -> Result<StatementVoice<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let keys = vec![kid.clone(), iss.clone()];
    let at_room = at_room.map(str::to_owned);
    let p = seats::presented_for_signers(dir, vec![*row], keys, BTreeSet::new(), at_room).await?;
    let law = p.law();
    p.read(|sc, spec| {
        let at = sc.g.idx(row).ok_or(AskError::UndecidedAt {
            what: "the statement's row is not in the set read",
            row: *row,
        })?;
        if let Some(v) = seat::statement_voice_at(sc, at, law, spec, kid, iss, own_row) {
            return Ok(v);
        }
        // A held row the seat law does not conclude (a file, a grant, a
        // withdrawal): the same reading over its own causal past, the row
        // included, as `seat::statement_voice_at` makes it.
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rows: Vec<&crate::present::PRow> = sc
            .cs()
            .iter()
            .copied()
            .filter(|&q| q == at || sc.g.in_past(q, at))
            .map(|q| sc.g.row(q))
            .collect();
        Ok(seat::Persons::over(&rows, law, spec, None, kv).statement_voice(kid, iss, own_row))
    })
}

/// v63.1.0 -- [`statement_voice_at`] for a statement whose row this node does
/// not hold yet (an offered row): the Kernel's `Persons::statement_voice` over
/// the rows `past` names and their own pasts, which is the row's causal past
/// without the row. Where any of them is not held it waits.
///
/// # Errors
/// As [`statement_voice_at`].
pub async fn statement_voice_over_past<D>(
    dir: &D,
    past: Vec<RowId>,
    kid: &Key,
    iss: &Key,
    own_row: bool,
) -> Result<StatementVoice<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let none = BTreeSet::new();
    statement_voice_over_past_leaving_out(dir, past, kid, iss, own_row, none, None).await
}

/// [`statement_voice_over_past`] leaving `left_out` out of the rows and of the
/// pasts they sit in (any depth): rows with an erasure record, which stand in
/// by id and whose content a voice never depends on. The lists are asked in
/// `at_room` ([`super::authority::speaks_for`]).
///
/// # Errors
/// As [`statement_voice_over_past`].
pub(crate) async fn statement_voice_over_past_leaving_out<D>(
    dir: &D,
    past: Vec<RowId>,
    kid: &Key,
    iss: &Key,
    own_row: bool,
    left_out: BTreeSet<RowId>,
    at_room: Option<String>,
) -> Result<StatementVoice<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let keys = vec![kid.clone(), iss.clone()];
    let p = seats::presented_for_signers(dir, past, keys, left_out, at_room).await?;
    let law = p.law();
    p.read(|sc, spec| {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rows: Vec<&crate::present::PRow> = sc.cs().iter().map(|&q| sc.g.row(q)).collect();
        Ok(seat::Persons::over(&rows, law, spec, None, kv).statement_voice(kid, iss, own_row))
    })
}

/// v62.0.5 (CC R1, M10.6) — **THE ROWS AN END OF A KEY NAMES in
/// `refs.trusted_through`**: the newest rows of `key` held good, at most 64.
///
/// An eviction of `key` from a self roster, a revocation of it, or a
/// resignation names them: a row `key` signed counts for its person, for a
/// reader that HOLDS the end, only where it is among the end's ancestors or
/// is named (or in the past of a named row). So the ones to name are the
/// TIPS of `key`'s own held rows: each row `key` signed that no other row
/// `key` signed has in its past (a consent series' `prev` chain carries the
/// rest). Computed from the rows held, as
/// [`super::consent::consent_refs`] is, so no host assembles it. Past 64 tips
/// 64 are kept, in this order: the key's own record, its `mls:leaf_vouch` rows,
/// the owner bindings it signed, the other rows, each the newest first; the door
/// admits no more. v63.8.0 — the vouches before the rest: where an end names none
/// of a device's, every Commit whose tree held the device stops standing, the
/// other members' among them (the Kernel's reading from 0.6.20 on).
/// Sorted by row id.
///
/// A row that ends `key` itself (an eviction, a revocation, a resignation of
/// it) is not a row held good: it is excluded.
///
/// v63.12.0 (CC 2.7.3, CC 2.6.1.7) — a row that goes whole when it is withdrawn is held good
/// itself alone, so what stands behind it is named beside it: else whoever held it goes on
/// reading that, and whoever comes later never does ([`uncovered`]).
///
/// # Errors
/// As [`super::rows::load_row`] and the directory's indexed reads.
pub async fn trusted_through_of<D>(dir: &D, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::rows::{self, Loaded};
    use crate::federation::edition2::index_reads::RowSelector;
    use std::collections::BTreeSet;
    /// The most tips a `refs.trusted_through` names.
    const MAX: usize = crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;
    let ends = |f: &str| {
        f.starts_with("identity:occurrence_revocation")
            || f.starts_with("key:revocation")
            || f.starts_with("membership:resignation")
    };
    // v62.7.0 (CIRISPersist#1330) — by the store's indexes, no scan: the
    // key's rows by the `(kid, row_id)` index, and one closure of what they
    // name.
    let signed: Vec<RowId> = rows::select(dir, &RowSelector::Signer(key.clone()))
        .await?
        .into_iter()
        .collect();
    let heads = rows::heads(dir, &signed).await?;
    let mine: BTreeSet<RowId> = signed
        .into_iter()
        .filter(|id| heads.get(id).is_some_and(|h| !ends(&h.family)))
        .collect();
    // a tip: no other row of the key has this one in its past. A row is in
    // the past of another of the key's rows exactly when it is in the closure
    // of what those rows name.
    let named: BTreeSet<RowId> = mine
        .iter()
        .filter_map(|id| heads.get(id))
        .flat_map(|h| h.names.iter().copied())
        .collect();
    let below = rows::past(dir, &named).await?;
    let below: Vec<RowId> = below.difference(&mine).copied().collect();
    let behind = rows::heads(dir, &below).await?;
    let row = |id: &RowId| {
        let head = heads.get(id).or_else(|| behind.get(id))?;
        Some((head.family.as_str(), &head.names))
    };
    // the type is named: on Apple's systems the compiler doesn't come to an end looking for it (#1426)
    let mut tips: Vec<RowId> = uncovered::<BTreeSet<RowId>>(&mine, row);
    if tips.len() > MAX {
        // The key's own record first (its signatures stay checkable), then its
        // leaf vouches, then the bindings of agents and nodes, then the rest,
        // each the newest first.
        // A room seat needs no name: removing a device takes no seat it
        // accepted.
        let family_id = ciris_verify_core::namespace_match::family_id;
        let bindings = family_id(super::audience::OWNERSHIP_PREFIX);
        let mut dated: Vec<(u8, std::cmp::Reverse<i64>, RowId)> = Vec::new();
        for id in &tips {
            if let Loaded::Row(r) = rows::load_row(dir, id).await? {
                let rank = if r.family.starts_with("key:record") {
                    0
                } else if crate::present::mls::is_family(&r, crate::present::mls::P_LEAF_VOUCH) {
                    1
                } else if r.family == bindings {
                    2
                } else {
                    3
                };
                dated.push((rank, std::cmp::Reverse(r.asserted_at_ms), *id));
            }
        }
        dated.sort_unstable();
        dated.truncate(MAX);
        tips = dated.into_iter().map(|(_, _, id)| id).collect();
    }
    tips.sort_unstable();
    Ok(tips)
}

/// Which of `mine` no other one of them holds good when it is named: the rows to name. `row`: the
/// family of a row, and the rows it names.
///
/// A row holds good what stands behind it, over rows that stay. One that may go whole
/// ([`may_go_whole`](super::takedown::may_go_whole)) covers nothing (CC 2.7.3). But what a file in
/// the middle of somebody's messages stands on is reached through it by the chain of those messages
/// (CC 3.1.3.2), so the walk goes on there: only a file that is itself the newest covers nothing.
fn uncovered<'a, N>(
    mine: &BTreeSet<RowId>,
    row: impl Fn(&RowId) -> Option<(&'a str, &'a N)>,
) -> Vec<RowId>
where
    N: 'a,
    &'a N: IntoIterator<Item = &'a RowId>,
{
    use super::takedown::{may_go_whole, FILE_FAMILY};
    let stays = |id: &&RowId| row(id).is_some_and(|(family, _)| !may_go_whole(family));
    let names = |id: &RowId| {
        let (_, names) = row(id)?;
        Some(names.into_iter().copied())
    };
    let first = mine.iter().filter(stays).filter_map(names);
    let mut next: Vec<RowId> = first.flatten().collect();
    let mut covered = BTreeSet::new();
    while let Some(id) = next.pop() {
        if !covered.insert(id) {
            continue;
        }
        let goes_on = |(family, _): &(&str, _)| *family == FILE_FAMILY || !may_go_whole(family);
        if row(&id).filter(goes_on).is_some() {
            next.extend(names(&id).into_iter().flatten());
        }
    }
    mine.difference(&covered).copied().collect()
}

/// v63.7.0 (CC 3.1.3.2, "The tips"; CIRISPersist#1381) — **the newest content
/// rows of one member in one room**, as this node holds them: what a removal of
/// that member, or their own resignation, names in `refs.trusted_through`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomTips {
    /// Every tip, the newest first (by the instant it states, then its id): a
    /// content row of the member in the room that no other held one of theirs
    /// reaches by `refs.prev` and `refs.further_prev`.
    ///
    /// v63.12.0 (CC 3.1.3.2) — a file that is the newest holds good itself alone,
    /// for it may go whole when it is withdrawn: what stands behind it is a tip too.
    pub tips: Vec<RowId>,
}

impl RoomTips {
    /// The tips one row can name: the newest 64, sorted by id as the set is
    /// written.
    #[must_use]
    pub fn to_name(&self) -> Vec<RowId> {
        self.in_rows().into_iter().next().unwrap_or_default()
    }

    /// The tips as the lists of several rows, 64 to a row, the newest first: the
    /// first is the end's own ([`Self::to_name`]); each further one takes a
    /// `membership:keeps` row. A tip left out keeps nothing, and the rows only
    /// it reaches leave the room's content with it.
    #[must_use]
    pub fn in_rows(&self) -> Vec<Vec<RowId>> {
        self.tips
            .chunks(crate::federation::edition2::produce::TRUSTED_THROUGH_MAX)
            .map(|c| {
                let mut c = c.to_vec();
                c.sort_unstable();
                c
            })
            .collect()
    }
}

/// [`RoomTips`] of `member` (the key the room seats: a person's identity, or a
/// voice's in a private room) in `room` (its group id).
///
/// Every row the member authored there is read, whichever of their devices
/// signed it. Rows of an earlier stay are among them; they hold nothing good
/// for the end of a later one (CC 3.1.3.2, "A later seat").
///
/// # Errors
/// `InvalidArgument` where `room` is no group id; as
/// [`super::rows::load_row`] and the directory's indexed reads.
pub async fn room_tips_of<D>(dir: &D, room: &str, member: &Key) -> Result<RoomTips, AskError>
where
    D: FederationDirectory + ?Sized,
{
    room_tips(dir, room, member, None).await
}

/// [`room_tips_of`], over the rows this node held BEFORE it held `end`, the row
/// that ended the member's stay: for a `membership:keeps` row written later.
///
/// A member who has left can still sign rows that name the old head, and a tip
/// once named is never taken back. What the rows state of time is their
/// writer's word, so this node's own first-held instants decide; another node
/// may answer otherwise. A row that came late over a slow link is left out with
/// them, and a person may still name it.
///
/// `None`: this node cannot tell. It holds content rows of the member there, all
/// of them only since the end (a device added later is given the old rows and
/// the end together). An empty list says the member had written nothing.
///
/// # Errors
/// As [`room_tips_of`]; [`AskError::Waiting`] where `end` is not held.
pub async fn room_tips_before<D>(
    dir: &D,
    room: &str,
    member: &Key,
    end: &RowId,
) -> Result<Option<RoomTips>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let held = match super::rows::load_row(dir, end).await? {
        super::rows::Loaded::Row(r) => first_held(&r),
        _ => None,
    };
    let Some(held) = held else {
        return Err(AskError::Waiting {
            lacks: vec![*end],
            not_presentable: Vec::new(),
        });
    };
    let before = room_tips(dir, room, member, Some(held)).await?;
    if before.tips.is_empty() && !room_tips(dir, room, member, None).await?.tips.is_empty() {
        return Ok(None);
    }
    Ok(Some(before))
}

/// When this node first held a statement of `r`, in microseconds.
fn first_held(r: &crate::present::PRow) -> Option<i64> {
    r.voices.iter().filter_map(|v| v.first_held_us).min()
}

/// Over the rows kept for the store ([`super::rows::held`]): a row read once is not read
/// again until it changes. Outside of it every row of the member was read, decoded and
/// looked up anew at each question.
async fn room_tips<D>(
    dir: &D,
    room: &str,
    member: &Key,
    before: Option<i64>,
) -> Result<RoomTips, AskError>
where
    D: FederationDirectory + ?Sized,
{
    super::rows::held(dir, Box::pin(room_tips_read(dir, room, member, before))).await
}

/// [`room_tips`], read now.
async fn room_tips_read<D>(
    dir: &D,
    room: &str,
    member: &Key,
    before: Option<i64>,
) -> Result<RoomTips, AskError>
where
    D: FederationDirectory + ?Sized,
{
    use super::rows::{self, Loaded};
    use crate::federation::edition2::room_content::{is_room_content, ROOM_CONTENT};
    use crate::federation::types::attestation_type as t;
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::namespace_match::family_id;
    let gid = seats::group_id32(room).ok_or_else(|| {
        crate::federation::Error::InvalidArgument(format!("room_tips_of: {room:?} is no group id"))
    })?;
    let mut mine: Vec<(i64, RowId)> = Vec::new();
    let mut chain: BTreeMap<RowId, (String, Vec<RowId>)> = BTreeMap::new();
    for (prefix, _) in ROOM_CONTENT {
        let family = family_id(prefix);
        for id in dir
            .edition2_rows_authored_in_family(&family, member)
            .await?
        {
            let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
                continue;
            };
            // An instant not known, or the same one, is not before.
            if before.is_some_and(|end| first_held(&r).is_none_or(|at| at >= end)) {
                continue;
            }
            let Some(p) = r.payload.as_ref() else {
                continue;
            };
            let text = |k: &str| p.get_text(k).and_then(Value::as_text);
            let here = ["community_id", "family_id"]
                .iter()
                .find_map(|m| text(m))
                .and_then(seats::group_id32)
                == Some(gid);
            // A retraction names its target, never a predecessor, and works
            // whether it is kept or not: it is no tip.
            let retracts = matches!(r.row_type.as_str(), t::WITHDRAWS | t::RECANTS);
            let content = is_room_content(
                &r.family,
                text("dimension"),
                text("cohort_scope").unwrap_or_default(),
            );
            if !here || retracts || !content {
                continue;
            }
            let before = r.refs.iter();
            let before = before.filter(|n| matches!(n.role.as_str(), "prev" | "further_prev"));
            chain.insert(id, (r.family.clone(), before.map(|n| n.row).collect()));
            mine.push((r.asserted_at_ms, id));
        }
    }
    let all: BTreeSet<RowId> = chain.keys().copied().collect();
    let row = |id: &RowId| {
        chain
            .get(id)
            .map(|(family, before)| (family.as_str(), before))
    };
    let tips: BTreeSet<RowId> = uncovered::<Vec<RowId>>(&all, row).into_iter().collect();
    mine.retain(|(_, id)| tips.contains(id));
    mine.sort_unstable_by(|a, b| b.cmp(a));
    Ok(RoomTips {
        tips: mine.into_iter().map(|(_, id)| id).collect(),
    })
}
