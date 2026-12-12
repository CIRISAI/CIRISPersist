//! v62.7.0 — **what a person owes, as a function of the rows held**
//! (CIRISServer#985; Eric, 2026-12-11: "what is needed to get a node caught
//! up is a function of the current rows").
//!
//! A device or a contact that arrives later must be brought the state that
//! existed before it. On the field each kind of state had its own host sweep,
//! and each missed one case (CIRISServer#985, #982, #976). This read lists the
//! duties from the rows alone, one list for every kind, so a host runs one
//! sweep and a harness can assert the list empties after a device or a
//! contact is added.
//!
//! Two kinds of duty, as the text splits them:
//! - **to sign** a row that should exist and does not. CC 5.4.6: "Which rows
//!   exist is the owner's duty, and it follows the bindings … each contact a
//!   binding was addressed to, so each of a person's devices is held wherever
//!   one of them is placed." Expected rows less held rows.
//! - **to seal** what is not a row: an invitation is a sealed envelope per
//!   invitee device key (CIRISServer#982), owed to a device that went live
//!   while the invitation was unanswered.
//!
//! Rows a party lacks but which already exist (the contact list at self, for
//! a later device) are the Kernel's copy route (`copy::route`) and the
//! owed-rows read of CIRISPersist#1294, not this read.
//!
//! Persist decides nothing new here: which devices are live is the seat
//! lane's (`seats::devices_of`), which contacts a person has is
//! `audience::addressed_bindings` over the live owner bindings, and whether a
//! proposal is answered is a held row naming it under `answers`. Each duty
//! names the key that must sign or seal it; a host does only those it holds
//! the key for, so a later device never claims a duty it cannot sign.
//!
//! v62.8.0 adds the epoch key grant: a minter's grant a room member lacks
//! (`key_grants::unreached`), and a key of the person that HOLDS a mint
//! owing it to the person's own later keys.
//!
//! v62.8.0 also adds the room seat (a COUNT of room keys against devices,
//! per voice the caller passes) and the self content re-wrap.
//! The Constitution's rule belongs in the Kernel as a law; this read is its
//! composition over persist's reads until then, behind one function.

use crate::ask::audience::{addressed_bindings, owned_nodes, AudienceError};
use crate::ask::content_grants;
use crate::ask::key_grants;
use crate::ask::person::PersonError;
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// One duty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwedAct {
    /// Sign an `identity:occurrence` of the person's live device `device`,
    /// ADDRESSED to `contact` (`for_key_id`), at `self`: the person addressed
    /// a binding to the contact (`binding`), and the device came after, or
    /// its addressed occurrence was never made (CC 5.4.6, 6.1.9).
    AddressedOccurrence {
        /// The live device of the person.
        device: Key,
        /// The contact.
        contact: Key,
        /// The person's live binding addressed to the contact.
        binding: RowId,
    },
    /// Seal the invitation `proposal` (a held, unanswered
    /// `membership:proposal` the caller's voice authored) to the invitee's
    /// live device `device`, at its `room_binding_xwing_pubkey`. The envelope
    /// is no row, so the read cannot see whether it was sent: a host skips
    /// the devices it already sealed to, by its own record (CIRISServer#982).
    InvitationSeal {
        /// The proposal row.
        proposal: RowId,
        /// The invitee (the proposal's `sub`).
        invitee: Key,
        /// The invitee's live device that holds a room-binding key.
        device: Key,
    },
    /// v62.8.0 (CC 4.4.3.22, 3.3.2) — grant the epoch key of the mint
    /// `(community, minter, epoch)` to `to.key`, a live key of the voice
    /// `to.voice` that no concluding `key_grant:epoch:v1` row of the mint
    /// names. Two cases, told apart by the signer:
    /// - `signer` is the minter: its own mint reaching a room key it has not
    ///   reached.
    /// - `signer` is a VOICE that holds the mint (a concluding grant to it)
    ///   and forwards it to the keys of that same voice only, never to
    ///   another member (CIRISServer 9310b9f0). Any key of the voice that
    ///   holds the grant may discharge it: `cites` carries the held grant
    ///   rows to LIVE keys of the voice (empty where none is live), so a host
    ///   sees whether one names a key it holds.
    ///
    /// A mint with NO grant row at all is not visible to persist and is not
    /// listed.
    EpochGrant {
        /// The community the epoch key belongs to.
        community: String,
        /// The mint's minter.
        minter: Key,
        /// The mint's epoch.
        epoch: u64,
        /// The key to wrap to, with its voice and the voice-roster heads a
        /// grant cites.
        to: seats::WrapTo,
    },
    /// v62.8.0 (CC 3.1.3.2) — the voice `voice` of the caller (one of the
    /// `voices` passed in) has fewer LIVE room keys than the person has live
    /// devices (the identity key is not a device): a further room key is
    /// owed, seated by an `identity:occurrence` placed in the room and
    /// counted by the voice's own roster. A COUNT, one entry per (room,
    /// voice): which device lacks its key is the host's knowledge (a node
    /// knows whether it holds a room key for the room); persist cannot and
    /// must not say, since a voice is a person's only by the binding, which
    /// is never a row. Signed by the voice; `cites` its roster heads.
    RoomSeat {
        /// The room's group id.
        room: String,
        /// The voice.
        voice: Key,
        /// The voice's live room keys.
        keys: usize,
        /// The person's live devices.
        devices: usize,
    },
    /// v62.8.0 (CC 4.4.x) — wrap the DEK of the sealed content whose at-rest
    /// digest is `at_rest_sha256`, at `self`, to `key`, a live content-KEM
    /// recipient of the person that no `key_grant:content:v1` row of that
    /// digest names. Signed by the person; `cites` the grant rows that exist
    /// for the digest (their recipient keys are who can do it). Content with
    /// NO grant row at all is not visible to persist and is not listed.
    Rewrap {
        /// SHA-256 of the content at rest, as its grants state it.
        at_rest_sha256: [u8; 32],
        /// The recipient key lacking a grant.
        key: Key,
    },
}

/// A duty, with the key that must sign or seal it and the rows it rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owed {
    /// What is owed.
    pub act: OwedAct,
    /// The key that must sign it (the person, for a row the person's roster
    /// signs) or seal it (the proposal's author, the inviting voice).
    pub signer: Key,
    /// The further voices the row needs before it stands, each over the
    /// same payload: an occurrence carries "the occurrence key's own
    /// statement over the same payload, its proof of possession … A row that
    /// lacks it waits for it" (CC 3.3.6). So an addressed occurrence of a
    /// device other than the signer's needs that device's voice: the two
    /// nodes pass the draft between them (the seat channel). Empty for a
    /// seal.
    pub with: Vec<Key>,
    /// The rows the duty rests on.
    pub cites: Vec<RowId>,
}

/// What [`owed_by`] found: the duties, and the rows it could not read yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwedReading {
    /// The duties, in a stable order.
    pub owed: Vec<Owed>,
    /// Rows a reading waited on: duties that rest on them are not listed
    /// yet. Never a "nothing owed" while a row is missing.
    pub waiting: Vec<RowId>,
}

/// v62.7.0 — **what `person` owes**, and what the caller's own `voices`
/// (the keys it signs with beyond the person's roster: its room keys) owe as
/// inviters. A function of the held rows alone.
///
/// # Errors
/// [`PersonError`] for a failed read; a reading that waits is listed in
/// [`OwedReading::waiting`], never an error and never an empty list.
pub async fn owed_by<D>(dir: &D, person: &Key, voices: &[Key]) -> Result<OwedReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(owed_read(dir, person, voices))).await
}

async fn owed_read<D>(dir: &D, person: &Key, voices: &[Key]) -> Result<OwedReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = OwedReading::default();
    addressed_occurrences(dir, person, &mut out).await?;
    invitation_seals(dir, person, voices, &mut out).await?;
    epoch_grants(dir, person, voices, &mut out).await?;
    room_seats(dir, person, voices, &mut out).await?;
    rewraps(dir, person, &mut out).await?;
    out.waiting.sort();
    out.waiting.dedup();
    Ok(out)
}

/// The person's live devices, or the rows the reading waits on.
async fn live_devices<D>(
    dir: &D,
    person: &Key,
    out: &mut OwedReading,
) -> Result<Option<Vec<seats::Device>>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    match seats::devices_of(dir, person, false).await {
        Ok(d) => Ok(Some(d.into_iter().filter(|d| d.live).collect())),
        Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) => {
            out.waiting.extend(lacks);
            out.waiting
                .extend(not_presentable.into_iter().map(|(i, _)| i));
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// CC 5.4.6: for each contact the person addressed a live binding to, an
/// occurrence of each live device of the person addressed to that contact.
async fn addressed_occurrences<D>(
    dir: &D,
    person: &Key,
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let owned = match owned_nodes(dir, person).await {
        Ok(o) => o,
        Err(AudienceError::Waiting { lacks }) => {
            out.waiting.extend(lacks);
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    // One binding per contact is enough to owe the occurrence.
    let mut contacts: Vec<(Key, RowId)> = Vec::new();
    for b in addressed_bindings(dir, &owned).await? {
        if !contacts.iter().any(|(c, _)| *c == b.contact) {
            contacts.push((b.contact, b.binding));
        }
    }
    if contacts.is_empty() {
        return Ok(());
    }
    let Some(devices) = live_devices(dir, person, out).await? else {
        return Ok(());
    };
    let occ = family_id("identity:occurrence");
    // The identity's own key is the roster's genesis key, not a device: it
    // is the one the occurrences are OF, never one addressed to a contact.
    for d in devices.iter().filter(|d| d.key != *person) {
        // The contacts an occurrence of this device is already addressed to.
        let mut held: BTreeSet<Key> = BTreeSet::new();
        for id in rows::rows_about_in_family(dir, &occ, &d.key).await? {
            match rows::load_row(dir, &id).await? {
                Loaded::Row(r) => {
                    let p = r.payload.as_ref();
                    let text = |m: &str| p.and_then(|p| p.get_text(m)).and_then(Value::as_text);
                    if text("identity_key_id") == Some(person.as_str()) {
                        if let Some(c) = text("for_key_id") {
                            held.insert(c.to_owned());
                        }
                    }
                }
                // A half-voiced occurrence is being made: wait on it rather
                // than owe it twice.
                Loaded::NotPresentable { .. } => out.waiting.push(id),
                _ => {}
            }
        }
        for (contact, binding) in &contacts {
            if !held.contains(contact) {
                let mut cites = vec![*binding];
                cites.extend(d.occurrence_row);
                out.owed.push(Owed {
                    act: OwedAct::AddressedOccurrence {
                        device: d.key.clone(),
                        contact: contact.clone(),
                        binding: *binding,
                    },
                    signer: person.clone(),
                    with: vec![d.key.clone()],
                    cites,
                });
            }
        }
    }
    Ok(())
}

/// CIRISServer#982: each held, unanswered `membership:proposal` the person
/// or one of `voices` authored is owed, sealed, to each live device of its
/// invitee that holds a room-binding key.
async fn invitation_seals<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let family = family_id("membership:{stage}");
    let mut authors: BTreeSet<Key> = voices.iter().cloned().collect();
    authors.insert(person.clone());
    match seats::person_keys(dir, person).await {
        Ok(k) => authors.extend(k),
        Err(AskError::Waiting { lacks, .. }) => out.waiting.extend(lacks),
        Err(e) => return Err(e.into()),
    }
    for author in &authors {
        for id in dir
            .edition2_rows_authored_in_family(&family, author)
            .await?
        {
            let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
                continue;
            };
            let dim = r
                .payload
                .as_ref()
                .and_then(|p| p.get_text("dimension"))
                .and_then(Value::as_text);
            if dim != Some("membership:proposal:v1") {
                continue;
            }
            // Answered: an acceptance or a decline names it under `answers`.
            if !rows::rows_naming_role(dir, &id, "answers")
                .await?
                .is_empty()
            {
                continue;
            }
            let invitee = r.sub.clone();
            let Some(devices) = live_devices(dir, &invitee, out).await? else {
                continue;
            };
            for d in devices
                .iter()
                .filter(|d| d.room_binding_xwing_pubkey.is_some())
            {
                let mut cites = vec![id];
                cites.extend(d.occurrence_row);
                out.owed.push(Owed {
                    act: OwedAct::InvitationSeal {
                        proposal: id,
                        invitee: invitee.clone(),
                        device: d.key.clone(),
                    },
                    signer: author.clone(),
                    with: Vec::new(),
                    cites,
                });
            }
        }
    }
    Ok(())
}

/// The `(community, minter, epoch)` of a held epoch key-grant row, `None` for
/// any other row.
fn mint_of(p: &crate::present::PRow) -> Option<(String, Key, u64)> {
    let payload = p.payload.as_ref()?;
    let text = |m: &str| payload.get_text(m).and_then(Value::as_text);
    if text("dimension") != Some("key_grant:epoch:v1") {
        return None;
    }
    let epoch = match payload.get_text("epoch")? {
        Value::Uint(e) => *e,
        _ => return None,
    };
    Some((
        text("community")?.to_owned(),
        text("minter")?.to_owned(),
        epoch,
    ))
}

/// CC 4.4.3.22 (a mint reaches key K exactly when a concluding row of the
/// mint names K) and CC 3.3.2 (a grant is to a voice's key):
/// - a mint the person's own keys or `voices` minted, to each key of the
///   room's wrap set it has not reached (`key_grants::unreached`), signed by
///   the minter;
/// - a mint a voice of the caller HOLDS (a concluding grant to it), to the
///   keys of that voice it has not reached, signed by the key that holds it,
///   and never to another member's key: the minter reaches those.
async fn epoch_grants<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(family) = key_grants::grant_family() else {
        return Ok(());
    };
    let mut ours: BTreeSet<Key> = voices.iter().cloned().collect();
    ours.insert(person.clone());
    match seats::person_keys(dir, person).await {
        Ok(k) => ours.extend(k),
        Err(AskError::Waiting { lacks, .. }) => out.waiting.extend(lacks),
        Err(e) => return Err(e.into()),
    }
    // Mints our keys made, from the rows they authored.
    let mut minted: BTreeSet<(String, Key, u64)> = BTreeSet::new();
    for author in &ours {
        for id in dir.edition2_rows_authored_in_family(family, author).await? {
            let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
                continue;
            };
            if let Some(m) = mint_of(&r).filter(|m| m.1 == *author) {
                minted.insert(m);
            }
        }
    }
    for (community, minter, epoch) in &minted {
        let Some(to) = unreached_of(dir, community, minter, *epoch, out).await? else {
            continue;
        };
        for w in to {
            let cites = w.roster_heads.clone();
            out.owed.push(Owed {
                act: OwedAct::EpochGrant {
                    community: community.clone(),
                    minter: minter.clone(),
                    epoch: *epoch,
                    to: w,
                },
                signer: minter.clone(),
                with: Vec::new(),
                cites,
            });
        }
    }
    // Mints a voice of ours holds, forwarded to that voice's own keys.
    let mut holders: BTreeSet<Key> = voices.iter().cloned().collect();
    holders.insert(person.clone());
    for voice in &holders {
        let grants = match key_grants::concluded_grants_to(dir, voice).await {
            Ok(g) => g,
            Err(AskError::Waiting { lacks, .. }) => {
                out.waiting.extend(lacks);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        // The grant rows the voice holds, by mint.
        let mut held: BTreeMap<(String, Key, u64), Vec<(RowId, Key)>> = BTreeMap::new();
        for (row, held_by) in grants {
            let Loaded::Row(r) = rows::load_row(dir, &row).await? else {
                continue;
            };
            if let Some(m) = mint_of(&r) {
                held.entry(m).or_default().push((row, held_by));
            }
        }
        for ((community, minter, epoch), rows_held) in held {
            // Our own mint was listed above.
            if minted.contains(&(community.clone(), minter.clone(), epoch)) {
                continue;
            }
            let Some(to) = unreached_of(dir, &community, &minter, epoch, out).await? else {
                continue;
            };
            // Only a grant to a key that is still LIVE can be discharged by
            // it: a dead key's grant is not cited. The duty is listed with
            // no cites where no live key of the voice holds the mint.
            let live: BTreeSet<Key> = match seats::group_id32(&community) {
                Some(gid) => match seats::wrap_set_to(dir, &gid).await {
                    Ok(set) => set
                        .into_iter()
                        .filter(|w| w.voice == *voice)
                        .map(|w| w.key)
                        .collect(),
                    Err(AskError::Waiting { lacks, .. }) => {
                        out.waiting.extend(lacks);
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                },
                None => continue,
            };
            let cites: Vec<RowId> = rows_held
                .iter()
                .filter(|(_, k)| live.contains(k))
                .map(|(r, _)| *r)
                .collect();
            for w in to.into_iter().filter(|w| w.voice == *voice) {
                let cites = cites.clone();
                out.owed.push(Owed {
                    act: OwedAct::EpochGrant {
                        community: community.clone(),
                        minter: minter.clone(),
                        epoch,
                        to: w,
                    },
                    signer: voice.clone(),
                    with: Vec::new(),
                    cites,
                });
            }
        }
    }
    Ok(())
}

/// CC 3.1.3.2: per voice of the caller, per room it is seated in, a further
/// room key is owed when its live room keys are fewer than the person's
/// live devices. With no `voices`, none is listed.
async fn room_seats<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    if voices.is_empty() {
        return Ok(());
    }
    let Some(devices) = live_devices(dir, person, out).await? else {
        return Ok(());
    };
    let n = devices.iter().filter(|d| d.key != *person).count();
    for voice in voices.iter().collect::<BTreeSet<_>>() {
        let rooms = seats::rooms_of(dir, voice).await?;
        for (_, e) in &rooms.undecided {
            if let AskError::Waiting {
                lacks,
                not_presentable,
            } = e
            {
                out.waiting.extend(lacks.iter().copied());
                out.waiting.extend(not_presentable.iter().map(|(i, _)| *i));
            }
        }
        for r in rooms.rooms {
            let cr = match seats::concluded_room(dir, &r.group).await {
                Ok(c) => c,
                Err(AskError::Waiting {
                    lacks,
                    not_presentable,
                }) => {
                    out.waiting.extend(lacks);
                    out.waiting
                        .extend(not_presentable.into_iter().map(|(i, _)| i));
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let keys = cr.keys_of().get(voice).map_or(0, BTreeSet::len);
            if keys < n {
                let cites = cr
                    .wrap_to()
                    .into_iter()
                    .filter(|w| w.voice == *voice)
                    .flat_map(|w| w.roster_heads)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                out.owed.push(Owed {
                    act: OwedAct::RoomSeat {
                        room: seats::group_text(&r.group),
                        voice: voice.clone(),
                        keys,
                        devices: n,
                    },
                    signer: voice.clone(),
                    with: Vec::new(),
                    cites,
                });
            }
        }
    }
    Ok(())
}

/// CC 4.4.x: a content row at self is wrapped to every current recipient
/// occurrence, one `key_grant:content:v1` row per wrap. For each at-rest
/// digest the person's concluding grants name, a live content-KEM recipient
/// key with no grant row of it is owed one.
async fn rewraps<D>(dir: &D, person: &Key, out: &mut OwedReading) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let grants = match key_grants::concluded_grants_to(dir, person).await {
        Ok(g) => g,
        Err(AskError::Waiting { lacks, .. }) => {
            out.waiting.extend(lacks);
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let mut by_digest: BTreeMap<[u8; 32], (BTreeSet<Key>, Vec<RowId>)> = BTreeMap::new();
    for (row, key) in grants {
        let Loaded::Row(r) = rows::load_row(dir, &row).await? else {
            continue;
        };
        let Some(payload) = r.payload.as_ref() else {
            continue;
        };
        let text = |m: &str| payload.get_text(m).and_then(Value::as_text);
        if text("dimension") != Some("key_grant:content:v1")
            || text("cohort_scope") != Some("self")
            || text("owner") != Some(person.as_str())
        {
            continue;
        }
        let Some(Value::Array(a)) = payload.get_text("at_rest_sha256") else {
            continue;
        };
        let Some(Value::Bytes(b)) = a.get(1) else {
            continue;
        };
        let Ok(digest) = <[u8; 32]>::try_from(b.as_slice()) else {
            continue;
        };
        let e = by_digest.entry(digest).or_default();
        e.0.insert(key);
        e.1.push(row);
    }
    if by_digest.is_empty() {
        return Ok(());
    }
    let Some(devices) = live_devices(dir, person, out).await? else {
        return Ok(());
    };
    let recipients = match content_grants::recipients(
        dir,
        &content_grants::Cohort::Person(person.clone()),
    )
    .await
    {
        Ok(r) => r,
        Err(content_grants::GrantError::Seats(AskError::Waiting {
            lacks,
            not_presentable,
        })) => {
            out.waiting.extend(lacks);
            out.waiting
                .extend(not_presentable.into_iter().map(|(i, _)| i));
            return Ok(());
        }
        Err(content_grants::GrantError::Seats(e)) => return Err(e.into()),
        Err(content_grants::GrantError::Rows(e)) => return Err(e.into()),
        Err(content_grants::GrantError::Audience(e)) => return Err(e.into()),
        Err(content_grants::GrantError::Directory(e)) => return Err(e.into()),
        Err(_) => {
            return Err(AskError::Undecided {
                what: "content-grant recipients",
            }
            .into())
        }
    };
    for (digest, (named, cites)) in by_digest {
        for r in &recipients.granted {
            if devices.iter().any(|d| d.key == r.to.key) && !named.contains(&r.to.key) {
                out.owed.push(Owed {
                    act: OwedAct::Rewrap {
                        at_rest_sha256: digest,
                        key: r.to.key.clone(),
                    },
                    signer: person.clone(),
                    with: Vec::new(),
                    cites: cites.clone(),
                });
            }
        }
    }
    Ok(())
}

/// [`key_grants::unreached`], where a wait is recorded and a room not held
/// is no duty.
async fn unreached_of<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
    out: &mut OwedReading,
) -> Result<Option<Vec<seats::WrapTo>>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    match key_grants::unreached(dir, community, minter, epoch).await {
        Ok(t) => Ok(Some(t)),
        Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) => {
            out.waiting.extend(lacks);
            out.waiting
                .extend(not_presentable.into_iter().map(|(i, _)| i));
            Ok(None)
        }
        Err(AskError::NoRoom) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
