//! **What a device signs next to take another device off its person's list**
//! (CC 3.3.6.4).
//!
//! A majority of the list removes a device at once. One device alone asks, waits
//! a day in which the other signs nothing, and lands the removal. With two
//! devices that is the only way. [`device_removal_next`] reads what is held and
//! says the ONE next step: it drafts one row at a time, never a row that
//! stands on a draft not yet signed and kept. It decides nothing about the
//! list: who is on it, what a change names (`seat::next_change_names`) and where
//! the count stands (`seat::quorum_standing`) are the Kernel's answers.
//!
//! A private room keeps a list of its own: the room keys one person speaks
//! through there (CC 3.1.3.2). It changes the same two ways, by its own keys,
//! and [`room_key_removal_next`] gives its steps.

use super::{
    fam, identity_types, is_founding, present_for, rows, text_member, AskError, Key, PRow, RowId,
    Seed, LIST_WINDOWS, P_KEY_RECORD, P_OBJECTION, P_OCCURRENCE, P_OCCURRENCE_REVOCATION, P_WINDOW,
};
use crate::ask::moderation::{window_held_citing, window_landing, Landing, WindowAt};
use crate::ask::produce::{
    evict_device, Eviction, GrantPlacement, GroupKind, Pen, TRUSTED_THROUGH_MAX,
};
use crate::ask::rows::Loaded;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::occurrence::current_roster_heads;
use crate::federation::FederationDirectory;
use crate::present::k5::layers::Concluded;
use crate::present::k5::seat::{self, Obj, SeatKind};
use crate::present::mls;
use std::collections::BTreeSet;

/// The most rows of the device a waiting row cites.
const CITED_MAX: usize = 64;

/// The list a key is taken off, and with it where the rows of the removal sit.
#[derive(Clone, Copy, Debug)]
enum KeyList<'a> {
    /// A person's devices, at `self`.
    Devices,
    /// A voice's room keys, in their room.
    RoomKeys(GroupKind, &'a str),
}

impl<'a> KeyList<'a> {
    fn placement(self) -> GrantPlacement<'a> {
        match self {
            KeyList::Devices => GrantPlacement::SelfScope,
            KeyList::RoomKeys(kind, room) => GrantPlacement::Group(kind, room),
        }
    }

    fn window(self) -> WindowAt<'a> {
        match self {
            KeyList::Devices => WindowAt {
                cohort_scope: "self",
                group: None,
            },
            KeyList::RoomKeys(kind, room) => {
                let (_, cohort_scope, member) = kind.parts();
                WindowAt {
                    cohort_scope,
                    group: Some((member, room)),
                }
            }
        }
    }

    /// The list's kind in the policy table ([`LIST_WINDOWS`]).
    fn seat(self) -> &'static str {
        match self {
            KeyList::Devices => "self",
            KeyList::RoomKeys(..) => "key",
        }
    }
}

/// The next step of a removal ([`device_removal_next`]). A draft is signed with
/// the asking device's key, kept and sent; then ask again.
#[derive(Clone, Debug)]
pub enum RemovalStep {
    /// Sign the request. Nothing is held of one at the list as it is now, or
    /// the one held can no longer land alone (the device it names signed more
    /// rows over it than a waiting row cites) and this one replaces it.
    Ask(Draft),
    /// The request is held. Sign the waiting row: the day starts at its
    /// instant.
    Wait {
        /// The request.
        request: RowId,
        /// The waiting row.
        draft: Draft,
        /// The device signed something after the day had started: that day is
        /// void and this row starts a new one. `None` for the first.
        restarted_by: Option<RowId>,
    },
    /// The day runs. Nothing to sign before `until_ms`, unless another
    /// device's approval lands the request first.
    Waiting {
        /// The request.
        request: RowId,
        /// When the day is over, POSIX ms by this device's own instants.
        until_ms: i64,
    },
    /// The day is over and the device signed nothing. Sign the landing.
    Land {
        /// The request.
        request: RowId,
        /// The landing.
        draft: Draft,
    },
    /// The request cannot land alone: the device itself, or more than half of
    /// the others, said no. A majority of the list can still approve it.
    Objected {
        /// The request.
        request: RowId,
        /// Who said no.
        by: BTreeSet<Key>,
    },
    /// This device still has a request open against another key, made at the
    /// same list. Two changes side by side block each other: finish that one
    /// (ask for its next step), or withdraw it first.
    AnotherOpen {
        /// The open request.
        request: RowId,
        /// The key it is against.
        key: Key,
    },
    /// The device is not on the list.
    Removed {
        /// More than half of the list approved it: no later row brings the
        /// device back. `false`: the device can still undo it, by an objection
        /// or by signing anything that does not name the landing.
        is_final: bool,
    },
}

/// The rows of the target a waiting row cites, `theirs` being the target's
/// rows the newest first and `after` the rows that have the request in their
/// past: every one of those (each is a sign of life whatever its instant,
/// unless the waiting row cites that very row), and the newest of the others.
///
/// `None` where they are more than a waiting row cites (`cited_max`). A row
/// left out would start the day again at every reading, so this request can no
/// longer land alone: the device asks again. The older rows do not have the
/// new request in their past, so they count by their instant only and the
/// newest one cited covers them all.
fn rows_to_cite(
    theirs: &[(i64, RowId)],
    after: &BTreeSet<RowId>,
    cited_max: usize,
) -> Option<Vec<[u8; 32]>> {
    let newest = theirs.first().map(|(_, id)| *id);
    let mut cite: Vec<[u8; 32]> = theirs
        .iter()
        .filter(|(_, id)| after.contains(id) || Some(*id) == newest)
        .map(|(_, id)| id.0)
        .collect();
    if cite.len() > cited_max {
        return None;
    }
    cite.sort_unstable();
    Some(cite)
}

fn producer(e: crate::federation::Error) -> AskError {
    AskError::Directory(Box::new(e))
}

fn refuse(m: &str) -> AskError {
    producer(crate::federation::Error::InvalidArgument(m.into()))
}

fn names(r: &PRow, role: &str, id: &RowId) -> bool {
    r.refs.iter().any(|n| n.role == role && n.row == *id)
}

/// `trusted`, and the leaf vouches `target` signed, the newest first, as far as
/// a request names rows.
///
/// A vouch says which leaf of a group was the device's. Where a request names
/// none, every Commit made while the device was in the group stops standing,
/// the other members' among them, and the chats and calls of its rooms fall
/// silent for everybody (the Kernel's reading from 0.6.20 on). So a person who
/// trusts nothing of a stolen device names them all the same.
///
/// Naming a row holds good whatever the device signed in that row's past. A
/// vouch that has more of the device's there than its record, its place on the
/// list and other vouches is left out: whoever had the device could have put it
/// there.
async fn with_vouches<D>(dir: &D, target: &Key, trusted: &[RowId]) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let is_vouch = |r: &PRow| mls::is_family(r, mls::P_LEAF_VOUCH);
    let family = ciris_verify_core::namespace_match::family_id(mls::P_LEAF_VOUCH);
    let signed = rows::select(dir, &RowSelector::Signer(target.clone())).await?;
    let signed: Vec<RowId> = signed.into_iter().collect();
    let heads = rows::heads(dir, &signed).await?;
    let mut vouches = Vec::new();
    for id in signed.iter().filter(|id| !trusted.contains(id)) {
        let Some(h) = heads.get(id).filter(|h| h.family == family) else {
            continue;
        };
        if let Loaded::Row(v) = rows::load_row(dir, id).await? {
            vouches.push((std::cmp::Reverse(v.asserted_at_ms), *id, &h.names));
        }
    }
    vouches.sort_unstable_by_key(|(at, id, _)| (*at, *id));
    let mut out = trusted.to_vec();
    for (_, id, names) in vouches {
        if out.len() >= TRUSTED_THROUGH_MAX {
            break;
        }
        let below = rows::past(dir, &names.iter().copied().collect()).await?;
        let mut plain = true;
        for own in signed.iter().filter(|o| below.contains(o)) {
            plain &= match rows::load_row(dir, own).await? {
                Loaded::Row(r) => {
                    let place = fam(&r, P_OCCURRENCE)
                        && text_member(&r, "occurrence_key_id").as_ref() == Some(target);
                    trusted.contains(own) || place || fam(&r, P_KEY_RECORD) || is_vouch(&r)
                }
                _ => false,
            };
        }
        if plain {
            out.push(id);
        }
    }
    Ok(out)
}

/// The held rows that name `id` under `role`, presented one by one.
async fn naming<D>(dir: &D, id: &RowId, role: &str) -> Result<Vec<PRow>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for r in rows::rows_naming_role(dir, id, role).await? {
        if let Loaded::Row(p) = rows::load_row(dir, &r).await? {
            out.push(*p);
        }
    }
    Ok(out)
}

/// What the Kernel answers about the list before a request is looked at.
struct ListFacts {
    on_list: bool,
    final_removal: bool,
    heads: Vec<[u8; 32]>,
    cites: Vec<[u8; 32]>,
    /// The held requests of `device` against the target, the newest first, each
    /// with where its count stands and who said no.
    requests: Vec<(RowId, BTreeSet<RowId>, seat::Quorum, BTreeSet<Key>)>,
    /// This device's open requests against other keys still on the list.
    others: Vec<(RowId, BTreeSet<RowId>, Key)>,
}

/// **The next step of taking `target` off `person`'s device list**, signed by
/// `device` (the asking device's own pen, `iss` its own identity reference) at
/// `now_ms`. `trusted` are the rows of the target the removal holds good
/// ([`crate::Engine::trusted_through_of`], ordered by the caller: the target's
/// own key record, the bindings the person keeps, the newest good row of each
/// room), at most 64. The device's leaf vouches need not be among them: the
/// request names them itself, for without one the groups the device was in
/// fall silent for everybody.
///
/// **Not yet: a list after such a landing.** Where this device alone took
/// another off (`Removed { is_final: false }`), no later change of the list is
/// read as one: no second removal lands, and no new device joins. Until the
/// release that reads them (63.9.0) a host offers the removal only where another
/// device agrees; then it lands by the count and the list goes on.
///
/// Where both devices ask to remove each other, each request is a sign of life
/// of its signer for the other: the day starts again, and the one that stays
/// quiet first comes off.
///
/// Ask again after every row signed or received. A request stays the same
/// request through a late row of the target or an objection that was taken
/// back; a new one is drafted where the list changed meanwhile, and where the
/// target has signed more rows over the request than a waiting row cites (64):
/// each of those restarts the day unless the waiting row cites that very row,
/// so the old request cannot land alone any more and the new one can.
///
/// # Errors
/// [`AskError::Directory`] (`InvalidArgument`) for a `target` that is the asking device itself, a
/// device that is not on the list, or a producer's refusal;
/// [`AskError::Waiting`] where the list cannot be read yet.
pub async fn device_removal_next<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    device: &Pen,
    trusted: &[RowId],
    now_ms: i64,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    device_removal_next_citing(dir, person, target, device, trusted, now_ms, CITED_MAX).await
}

/// [`device_removal_next`] with the most rows a waiting row cites given by the
/// caller (`cited_max`, read as at least 1 and at most 64). A host calls
/// [`device_removal_next`]; this is the door a test reaches the step past that
/// number through without signing 65 rows.
///
/// # Errors
/// As [`device_removal_next`].
pub async fn device_removal_next_citing<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    device: &Pen,
    trusted: &[RowId],
    now_ms: i64,
    cited_max: usize,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let list = KeyList::Devices;
    removal_next(
        dir, list, person, target, device, trusted, now_ms, cited_max,
    )
    .await
}

/// v63.8.0 (CC 3.1.3.2, CC 3.3.6.4) — **the next step of taking the room key
/// `target` off the list of `voice` in the private room `room`**, signed by
/// `by`, another room key of that voice (`iss` its own identity reference).
///
/// Taking a device off its person's list ends nothing in a private room: the
/// device keeps the key it has there, is given every new content key and reads
/// on. So a host does this too, in each private room the device had a key in,
/// from a device that has a key of its own in that room. The room's other
/// members have no say in it, and the person stays a member. Once it has
/// landed, the key is in no reading of the room: a content key held so far is
/// closed for every member ([`crate::ask::key_grants::mint_is_open`]), and the
/// next one is not granted to it.
///
/// `voice` is named by its first room key there, whether or not that key is
/// still on the list. The steps are those of [`device_removal_next`], with the
/// rows placed in the room. At once instead of after a day: another key of the
/// voice signs the held request too, as the voice
/// ([`crate::ask::produce::further_voice`]), and the two are more than half of
/// the voice's keys. A person with no other key in that room cannot do it: the
/// members remove the voice, and the person joins again.
///
/// # Errors
/// As [`device_removal_next`].
#[allow(clippy::too_many_arguments)]
pub async fn room_key_removal_next<D>(
    dir: &D,
    (kind, room): (GroupKind, &str),
    voice: &Key,
    target: &Key,
    by: &Pen,
    trusted: &[RowId],
    now_ms: i64,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let list = KeyList::RoomKeys(kind, room);
    removal_next(dir, list, voice, target, by, trusted, now_ms, CITED_MAX).await
}

/// [`device_removal_next`] over either list.
#[allow(clippy::too_many_arguments)]
async fn removal_next<D>(
    dir: &D,
    list: KeyList<'_>,
    person: &Key,
    target: &Key,
    device: &Pen,
    trusted: &[RowId],
    now_ms: i64,
    cited_max: usize,
) -> Result<RemovalStep, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cited_max = cited_max.clamp(1, CITED_MAX);
    let own = &device.iss;
    if own == target {
        return Err(refuse(
            "device_removal: a device is taken off by another device, or revokes its own key",
        ));
    }
    let facts = list_facts(dir, person, target, own).await?;
    if !facts.on_list {
        return Ok(RemovalStep::Removed {
            is_final: facts.final_removal,
        });
    }
    let at = u64::try_from(now_ms).map_err(|_| refuse("device_removal: an instant before 1970"))?;
    // The same request goes on while the list is the one it was made at.
    let heads: BTreeSet<RowId> = facts.heads.iter().map(|h| RowId(*h)).collect();
    let ask = |trusted: Vec<RowId>| {
        let Some((head, further)) = facts.heads.split_first() else {
            return Err(AskError::Waiting {
                lacks: Vec::new(),
                not_presentable: Vec::new(),
            });
        };
        let trusted: Vec<[u8; 32]> = trusted.iter().map(|r| r.0).collect();
        let as_person = Pen {
            kid: device.kid,
            iss: person.clone(),
        };
        let draft = evict_device(
            &as_person,
            &Eviction {
                placement: list.placement(),
                identity_key_id: person,
                occurrence_key_id: target,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head,
                further_heads: further,
                cites: &facts.cites,
                trusted_through: &trusted,
                asserted_at_ms: at,
            },
        )
        .map_err(producer)?;
        Ok(RemovalStep::Ask(draft))
    };
    let Some((request, _, standing, no)) = facts
        .requests
        .iter()
        .find(|(_, at_heads, _, _)| *at_heads == heads)
    else {
        if let Some((request, _, key)) = facts.others.iter().find(|(_, h, _)| *h == heads) {
            return Ok(RemovalStep::AnotherOpen {
                request: *request,
                key: key.clone(),
            });
        }
        return ask(with_vouches(dir, target, trusted).await?);
    };
    if no.contains(target) || *standing == seat::Quorum::Refused {
        return Ok(RemovalStep::Objected {
            request: *request,
            by: no.clone(),
        });
    }
    match day_step(dir, list, request, target, device, now_ms, at, cited_max).await? {
        Some(step) => Ok(step),
        // The target signed more rows over this request than a waiting row
        // cites: a new request, which the next reading follows (the newest at
        // this list). The old one stays open and changes nothing.
        None => ask(with_vouches(dir, target, trusted).await?),
    }
}

/// The step of the one-day path over the held `request`; `None` where the
/// request can no longer land alone and the device asks again
/// ([`rows_to_cite`]).
#[allow(clippy::too_many_arguments)]
async fn day_step<D>(
    dir: &D,
    list: KeyList<'_>,
    request: &RowId,
    target: &Key,
    device: &Pen,
    now_ms: i64,
    at: u64,
    cited_max: usize,
) -> Result<Option<RemovalStep>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let place = list.window();
    let day_ms = LIST_WINDOWS
        .get(&("self_roster_evict".to_owned(), list.seat()))
        .ok_or_else(|| refuse("device_removal: the policy table gives no window"))?
        .secs;
    let steps: Vec<PRow> = naming(dir, request, "target")
        .await?
        .into_iter()
        .filter(|w| fam(w, P_WINDOW) && w.signer == device.iss)
        .collect();
    let state = |w: &PRow, s: &str| {
        text_member(w, "dimension").is_some_and(|d| d.starts_with(&format!("window:{s}:")))
    };
    let held = steps
        .iter()
        .filter(|w| state(w, "held"))
        .max_by_key(|w| (w.asserted_at_ms, w.id));
    // The rows of the target, the newest first. One the request only trusts is
    // not in its past, so none is passed over.
    let after = rows::over(dir, &BTreeSet::from([*request])).await?;
    let mut theirs: Vec<(i64, RowId)> = Vec::new();
    for id in rows::select(dir, &RowSelector::Signer(target.clone())).await? {
        if let Some(t) = super::life_signs::instant_of(dir, &id).await? {
            theirs.push((t, id));
        }
    }
    theirs.sort_unstable_by_key(|(t, id)| (std::cmp::Reverse(*t), *id));
    let mut restarted_by = None;
    if let Some(h) = held {
        let cited: BTreeSet<RowId> = h
            .refs
            .iter()
            .filter(|n| n.role == "also:cites")
            .map(|n| n.row)
            .collect();
        let newest = theirs
            .iter()
            .filter(|(_, id)| cited.contains(id))
            .map(|(t, _)| *t)
            .max();
        restarted_by = theirs
            .iter()
            .find(|(t, id)| {
                !cited.contains(id) && (after.contains(id) || newest.is_none_or(|n| *t > n))
            })
            .map(|(_, id)| *id);
        if restarted_by.is_none() {
            let until_ms = h.asserted_at_ms.saturating_add(day_ms);
            if now_ms < until_ms {
                return Ok(Some(RemovalStep::Waiting {
                    request: *request,
                    until_ms,
                }));
            }
            // The landing names its waiting row, the answers to the request
            // and any earlier landing of it.
            let mut counted: Vec<[u8; 32]> = naming(dir, request, "answers")
                .await?
                .into_iter()
                .map(|a| a.id.0)
                .collect();
            counted.extend(steps.iter().filter(|w| state(w, "landed")).map(|w| w.id.0));
            counted.sort_unstable();
            counted.dedup();
            let draft = window_landing(
                device,
                &place,
                Landing::Landed,
                &request.0,
                &h.id.0,
                &counted,
                at,
            )
            .map_err(producer)?;
            return Ok(Some(RemovalStep::Land {
                request: *request,
                draft,
            }));
        }
    }
    let Some(cite) = rows_to_cite(&theirs, &after, cited_max) else {
        return Ok(None);
    };
    let draft = window_held_citing(device, &place, &request.0, &cite, at).map_err(producer)?;
    Ok(Some(RemovalStep::Wait {
        request: *request,
        draft,
        restarted_by,
    }))
}

/// The proof of a voice of `person`'s list: the asking key `own`'s record and
/// its place on the list.
fn proof_of_voice(
    rows: &[PRow],
    person: &Key,
    own: &Key,
    concluded: impl Fn(&RowId) -> bool,
) -> Vec<RowId> {
    rows.iter()
        .filter(|r| {
            let record = fam(r, P_KEY_RECORD)
                && r.sub == *own
                && identity_types(r).iter().any(|t| t == "user");
            let place = fam(r, P_OCCURRENCE)
                && text_member(r, "identity_key_id").as_ref() == Some(person)
                && concluded(&r.id)
                && r.seat.to.contains(own);
            record || place
        })
        .map(|r| r.id)
        .collect()
}

/// What the next change of a person's device list names ([`next_list_change`]),
/// as [`crate::ask::produce::Occurrence`] and [`Eviction`] take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListChange {
    /// `refs.head`.
    pub head: [u8; 32],
    /// `refs.further_heads`: the list's other heads, where changes were made side
    /// by side.
    pub further_heads: Vec<[u8; 32]>,
    /// `refs.also.cites`: the answers that landed the changes so far, and the
    /// signing key's own place on the list. A new device's key record goes beside
    /// them.
    pub cites: Vec<[u8; 32]>,
}

/// v63.8.0 (CC 3.3.6.4) — **what the next change of `person`'s device list names
/// when `by` signs it**: the list's heads and the rows it cites, the Kernel's
/// answer (`seat::next_change_names`). `by` is the signing device's own key;
/// `off` the keys the change takes off, none for an addition. `person` may be the
/// voice of a private room, named by its first room key: its list is read alike.
///
/// A change is counted over the list at the heads it names. One that names the
/// person's first key record, as every addition did before this call, is counted
/// over that one key, so it takes effect only where the first key signs it.
///
/// An addition lands with the signature of the device that asks, the new one's,
/// and enough of the others' to be more than half of the list. Each signs the
/// same row ([`crate::ask::produce::further_voice`]): whoever is handed the
/// change is then handed every yes with it. A yes in a row of its own
/// ([`crate::ask::moderation::roster_vote`]) counts too, but it is a row at the
/// person's own `self`: the members of a room never see it, and for them the list does
/// not change. Asked by one device alone it lands after a
/// day in which no other signs a no, with the limit [`device_removal_next`]
/// states: such a list takes no later change yet. For a removal that call drafts
/// each step itself.
///
/// **A device that is given away asks for its own removal** while it still has its
/// key: [`crate::ask::produce::evict_device`] with itself in `off` here and as the
/// key taken off, naming in `trusted_through` what it signed
/// ([`crate::Engine::trusted_through_of`]; without its vouches the rooms' groups it
/// was in stop). Another device's signature on that row is the second voice.
/// It is the way to go for good: a key that only ends itself
/// ([`crate::ask::produce::revoke_key`]) still weighs in the count of a later change,
/// unless that change has the end in its past (CC 3.3.6.4; Kernel 0.16.2): name it in
/// `refs.also.cites` beside what is answered here.
///
/// # Errors
/// [`AskError::Directory`] (`InvalidArgument`) where `by` is not on the list, or
/// the person's key record is not held; [`AskError::Waiting`] where the list
/// cannot be read yet.
pub async fn next_list_change<D>(
    dir: &D,
    person: &Key,
    by: &Key,
    off: &[Key],
) -> Result<ListChange, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = vec![person.clone(), by.clone()];
    keys.extend(off.iter().cloned());
    let p = present_for(
        dir,
        &Seed {
            keys,
            ..Seed::default()
        },
    )
    .await?;
    let law = p.law();
    let read = p.read(|c, spec| {
        if !seat::person_keys(c, law, spec, person).contains(by) {
            return Err(refuse(
                "next_list_change: the signing device is not on the person's list",
            ));
        }
        let list = list_of(c, person).or_else(|| begun_by(c, person));
        Ok(list.map(|list| {
            let (heads, mut cites) = seat::next_change_names(c, law, spec, &list, off, Some(by));
            cites.extend(proof_of_voice(p.rows(), person, by, |id| {
                c.concluded_id(id)
            }));
            (heads, cites)
        }))
    })?;
    // The person's own key record says nothing here yet: the door knows it alone.
    let (heads, cites) = match read {
        Some((heads, cites)) => (heads.into_iter().collect::<Vec<RowId>>(), cites),
        None => (
            current_roster_heads(dir, person)
                .await
                .map_err(producer)?
                .map(|(h, _)| h)
                .into_iter()
                .collect(),
            BTreeSet::new(),
        ),
    };
    let Some((head, further)) = heads.split_first() else {
        return Err(refuse(
            "next_list_change: the person's key record is not held",
        ));
    };
    Ok(ListChange {
        head: head.0,
        further_heads: further.iter().map(|h| h.0).collect(),
        cites: cites.into_iter().map(|c| c.0).collect(),
    })
}

/// The list of keys `person` began, as a concluded change of it names it; `None`
/// while nothing has changed it. The person a change NAMES is text its signer
/// typed; the list it changes is the one its head walks back to, and that is
/// theirs where the record it began with is. A stranger's row that names this
/// person changes the stranger's own list and is passed over here.
fn list_of(c: &Concluded<'_, PRow>, person: &Key) -> Option<Obj<RowId, Key>> {
    let begun_by_them = |o: &Obj<RowId, Key>| match o {
        Obj::Row(id) => c.g.idx(id).is_some_and(|i| c.g.row(i).signer == *person),
        _ => false,
    };
    c.cs()
        .iter()
        .map(|&i| c.g.row(i))
        .filter(|r| fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION))
        .filter_map(|r| r.seat.obj.clone())
        .find(begun_by_them)
}

/// The list `person` began, by one of its first records: the crate reads all of them as one
/// list, whichever names it.
fn begun_by(c: &Concluded<'_, PRow>, person: &Key) -> Option<Obj<RowId, Key>> {
    c.cs()
        .iter()
        .map(|&i| c.g.row(i))
        .find(|r| fam(r, P_KEY_RECORD) && is_founding(r) && r.signer == *person)
        .and_then(|r| r.seat.obj.clone())
}

async fn list_facts<D>(
    dir: &D,
    person: &Key,
    target: &Key,
    own: &Key,
) -> Result<ListFacts, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let p = present_for(
        dir,
        &Seed {
            keys: vec![person.clone(), target.clone(), own.clone()],
            ..Seed::default()
        },
    )
    .await?;
    let law = p.law();
    // Who said no in a row whose past is not all held: the reading goes on without it, but it is
    // held here, and no step is made as if nobody had said so.
    let waiting: Vec<&PRow> = (p.stalled.iter())
        .filter(|s| s.seated)
        .map(|s| &s.row)
        .collect();
    let raised = |r: &PRow| {
        let says = text_member(r, "dimension");
        fam(r, P_OBJECTION) && says.is_some_and(|d| d.split(':').nth(1) == Some("raised"))
    };
    let taken_back = |a: &PRow| {
        (waiting.iter())
            .any(|w| w.row_type == "withdraws" && names(w, "target", &a.id) && w.signer == a.signer)
    };
    let says_no: Vec<&PRow> = (waiting.iter().copied())
        .filter(|r| r.row_type != "withdraws" && raised(r) && !taken_back(r))
        .collect();
    p.read(|c, spec| {
        let all: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let keys = seat::person_keys(c, law, spec, person);
        let Some(list) = list_of(c, person) else {
            return Err(refuse("device_removal: the person has no second device"));
        };
        let of_person = |r: &PRow| {
            r.seat.obj.as_ref() == Some(&list)
                && text_member(r, "identity_key_id").as_ref() == Some(person)
        };
        let against = |r: &PRow| {
            fam(r, P_OCCURRENCE_REVOCATION)
                && of_person(r)
                && r.seat.kind == SeatKind::Unseat
                && r.seat.to.contains(target)
        };
        let standing = |r: &PRow| {
            c.g.idx(&r.id).map_or(seat::Quorum::Open, |i| {
                seat::quorum_standing(c, law, spec, None, i)
            })
        };
        if keys.contains(target) && !keys.contains(own) {
            return Err(refuse(
                "device_removal: the asking device is not on the person's list",
            ));
        }
        let (heads, mut cites) =
            seat::next_change_names(c, law, spec, &list, std::slice::from_ref(target), Some(own));
        cites.extend(proof_of_voice(p.rows(), person, own, |id| {
            c.concluded_id(id)
        }));
        let withdrawn = |r: &PRow| {
            all.iter().any(|w| {
                w.row_type == "withdraws"
                    && names(w, "target", &r.id)
                    && w.voices.iter().any(|v| r.signer == v.key || v.key == *own)
            })
        };
        let mut requests: Vec<_> = all
            .iter()
            .filter(|r| against(r) && r.voices.iter().any(|v| v.key == *own) && !withdrawn(r))
            .map(|r| {
                let no: BTreeSet<Key> = all
                    .iter()
                    .filter(|a| {
                        a.seat.kind == SeatKind::Answer
                            && a.seat.answers == Some(r.id)
                            && a.seat.says.as_deref() == Some("raised")
                            && keys.contains(&a.signer)
                            && !all.iter().any(|w| {
                                w.row_type == "withdraws"
                                    && names(w, "target", &a.id)
                                    && w.signer == a.signer
                            })
                    })
                    .map(|a| a.signer.clone())
                    .chain(
                        (says_no.iter())
                            .filter(|a| names(a, "answers", &r.id) && keys.contains(&a.signer))
                            .map(|a| a.signer.clone()),
                    )
                    .collect();
                (
                    r.asserted_at_ms,
                    (
                        r.id,
                        r.seat.head.iter().copied().collect::<BTreeSet<RowId>>(),
                        standing(r),
                        no,
                    ),
                )
            })
            .collect();
        requests.sort_by_key(|(t, r)| (std::cmp::Reverse(*t), r.0));
        let others = all
            .iter()
            .filter(|r| {
                fam(r, P_OCCURRENCE_REVOCATION)
                    && of_person(r)
                    && r.seat.kind == SeatKind::Unseat
                    && r.voices.iter().any(|v| v.key == *own)
                    && standing(r) == seat::Quorum::Open
                    && !withdrawn(r)
            })
            .filter_map(|r| {
                let key = r
                    .seat
                    .to
                    .iter()
                    .find(|k| *k != target && keys.contains(*k))?;
                Some((r.id, r.seat.head.iter().copied().collect(), key.clone()))
            })
            .collect();
        Ok(ListFacts {
            others,
            on_list: keys.contains(target),
            final_removal: all
                .iter()
                .any(|r| against(r) && standing(r) == seat::Quorum::Landed),
            heads: heads.into_iter().map(|h| h.0).collect(),
            cites: cites.into_iter().map(|h| h.0).collect(),
            requests: requests.into_iter().map(|(_, r)| r).collect(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{rows_to_cite, CITED_MAX};
    use crate::federation::edition2::names::RowId;
    use std::collections::BTreeSet;

    fn id(n: usize) -> RowId {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(n as u64).to_be_bytes());
        RowId(b)
    }

    /// `n` rows of the target, the newest first.
    fn theirs(n: usize) -> Vec<(i64, RowId)> {
        (0..n).rev().map(|i| (i as i64, id(i))).collect()
    }

    /// Every row over the request is cited, and the newest of the others;
    /// nothing is left out up to the cap.
    #[test]
    fn a_waiting_row_cites_every_row_over_the_request() {
        let rows = theirs(CITED_MAX + 6);
        let after: BTreeSet<RowId> = (0..CITED_MAX - 1).map(id).collect();
        let cite = rows_to_cite(&rows, &after, CITED_MAX).expect("within the cap");
        assert_eq!(cite.len(), CITED_MAX, "the rows over it and the newest");
        assert!(after.iter().all(|r| cite.contains(&r.0)));
        assert!(cite.contains(&id(CITED_MAX + 5).0), "the newest row");
        // The older rows that do not have the request in their past are
        // covered by the newest one's instant.
        assert!(!cite.contains(&id(CITED_MAX + 2).0));
    }

    /// One row over the request more than a waiting row cites: no waiting row
    /// is drafted that leaves one out (it would start the day again at every
    /// reading); the device asks again.
    #[test]
    fn past_the_cap_no_waiting_row_leaves_a_row_out() {
        let rows = theirs(CITED_MAX + 1);
        let after: BTreeSet<RowId> = (0..=CITED_MAX).map(id).collect();
        assert_eq!(rows_to_cite(&rows, &after, CITED_MAX), None);
        let at_cap: BTreeSet<RowId> = (1..=CITED_MAX).map(id).collect();
        assert_eq!(
            rows_to_cite(&rows, &at_cap, CITED_MAX).map(|c| c.len()),
            Some(CITED_MAX),
            "exactly the cap is still one request"
        );
    }
}
