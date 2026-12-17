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
//! (the mint's reach over the room's wrap set), and a key of the person that
//! HOLDS a mint owing it to the person's own later keys.
//!
//! v62.8.0 also adds the room seat (a COUNT of room keys against devices,
//! per voice the caller passes). The self content re-wrap is not listed here:
//! the content grant walk covers it.
//! The Constitution's rule belongs in the Kernel as a law; this read is its
//! composition over persist's reads until then, behind one function.

use crate::ask::audience::{addressed_bindings, owned_nodes, AudienceError, OWNERSHIP_PREFIX};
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
    /// Sign an owner binding of the person's node `node` ADDRESSED to
    /// `contact` (`for_key_id`): the caller listed `contact` as accepted and
    /// the node has no live binding addressed to it (CC 5.4.6: "each contact
    /// a binding was addressed to"). Signed by the person, voiced by the
    /// node. Gone once the node's addressed binding is held and live. Not
    /// owed where the owner ended the node's binding to the contact after the
    /// contact was accepted; a binding held in the owner's name that is not
    /// live and not ended is waited on ([`OwedReading::waiting`]), never owed
    /// again.
    AddressedBinding {
        /// The person's node that lacks the binding.
        node: Key,
        /// The accepted contact.
        contact: Key,
        /// A live binding of the person already addressed to the contact, on
        /// another node, if there is one to cite.
        binding: Option<RowId>,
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
    /// The minter's CURRENT epoch (its highest) is owed to every unreached
    /// key; an EARLIER epoch only to an unreached key whose voice already
    /// holds it through another key (CC 4.4.3.16: a new member is granted
    /// no earlier epoch's). A key whose grant row waits is not owed.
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
    /// Rows or rooms the Kernel could not judge (rivals, undecided, ...):
    /// `(subject, reason token)`. The read went on without them, so the
    /// duties that rest on them are not listed; only a STORAGE failure fails
    /// the call.
    pub failed: Vec<(String, String)>,
}

/// v62.7.0 — **what `person` owes**, and what the caller's own `voices`
/// (the keys it signs with beyond the person's roster: its room keys) owe as
/// inviters. A function of the held rows alone.
///
/// # Errors
/// [`PersonError`] for a failed read; a reading that waits is listed in
/// [`OwedReading::waiting`], never an error and never an empty list.
pub async fn owed_by<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    contacts: &[(Key, u64)],
) -> Result<OwedReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    owed_by_with(
        dir,
        person,
        voices,
        contacts,
        key_grants::HOLDER_MAY_FORWARD,
    )
    .await
}

/// [`owed_by`] with the holder's forward switched by `forward` (a test seam:
/// production reads [`key_grants::HOLDER_MAY_FORWARD`], the one switch).
///
/// # Errors
/// As [`owed_by`].
#[doc(hidden)]
pub async fn owed_by_with<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    contacts: &[(Key, u64)],
    forward: bool,
) -> Result<OwedReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(
        dir,
        Box::pin(owed_read(dir, person, voices, contacts, forward)),
    )
    .await
}

async fn owed_read<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    contacts: &[(Key, u64)],
    forward: bool,
) -> Result<OwedReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = OwedReading::default();
    addressed_occurrences(dir, person, &mut out).await?;
    addressed_binding_duties(dir, person, contacts, &mut out).await?;
    invitation_seals(dir, person, voices, &mut out).await?;
    epoch_grants(dir, person, voices, forward, &mut out).await?;
    room_seats(dir, person, voices, &mut out).await?;
    out.waiting.sort();
    out.waiting.dedup();
    Ok(out)
}

/// A per-row or per-room judgement error is recorded, not raised; a STORAGE
/// failure still fails the call.
fn soft(out: &mut OwedReading, what: &str, e: AskError) -> Result<(), PersonError> {
    if key_grants::is_storage_failure(&e) {
        return Err(e.into());
    }
    out.failed
        .push((what.to_owned(), key_grants::failure_token(&e).to_owned()));
    Ok(())
}

/// Load a row; a per-row failure (undecodable, past limit, ...) is recorded
/// in `failed` and the row is skipped; only a directory failure is an error.
async fn load_soft<D>(
    dir: &D,
    id: &RowId,
    out: &mut OwedReading,
) -> Result<Option<Loaded>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    match rows::load_row(dir, id).await {
        Ok(l) => Ok(Some(l)),
        Err(rows::Error::Directory(d)) => Err((*d).into()),
        Err(e) => {
            out.failed
                .push((id.hex(), key_grants::rows_failure_token(&e).to_owned()));
            Ok(None)
        }
    }
}

/// The rows of `person`'s list that the list reading leaves out because their
/// past is not all held are rows the answer waits on: they are named in
/// `waiting`, and the answer goes on.
async fn note_left_out<D>(dir: &D, person: &Key, out: &mut OwedReading) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    match seats::person_keys_read(dir, person).await {
        Ok(k) => {
            for l in k.left_out {
                out.waiting.extend(l.lacks);
            }
            Ok(())
        }
        Err(AskError::Waiting { lacks, .. }) => {
            out.waiting.extend(lacks);
            Ok(())
        }
        Err(e) => soft(out, &format!("keys:{person}"), e),
    }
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
    match seats::devices_of_read(dir, person, false).await {
        // The devices known go on; what the reading left out is waited on.
        Ok(read) => {
            out.waiting.extend(read.lacks());
            Ok(Some(read.devices.into_iter().filter(|d| d.live).collect()))
        }
        Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) => {
            out.waiting.extend(lacks);
            out.waiting
                .extend(not_presentable.into_iter().map(|(i, _)| i));
            Ok(None)
        }
        Err(e) => {
            soft(out, &format!("devices:{person}"), e)?;
            Ok(None)
        }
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
    // The identity's own key is the roster's genesis key, not an added
    // device: it is owed to a contact only where it carries its own pair row
    // (its room key), as any device's row is; with no pair row nothing is
    // owed for it, as before. The pair row is P's alone to sign.
    for d in devices
        .iter()
        .filter(|d| d.key != *person || d.occurrence_row.is_some())
    {
        // The contacts an occurrence of this device is already addressed to.
        let mut held: BTreeSet<Key> = BTreeSet::new();
        for id in rows::rows_about_in_family(dir, &occ, &d.key).await? {
            match load_soft(dir, &id, out).await? {
                None => {}
                Some(Loaded::Row(r)) => {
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
                Some(Loaded::NotPresentable { .. }) => out.waiting.push(id),
                Some(_) => {}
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
                    // A device's own voice is its proof of possession; the
                    // identity's own key is the signer itself.
                    with: if d.key == *person {
                        Vec::new()
                    } else {
                        vec![d.key.clone()]
                    },
                    cites,
                });
            }
        }
    }
    Ok(())
}

/// CC 5.4.6: for each contact in `contacts` (accepted, at the instant given),
/// each of the person's nodes holds a live binding addressed to it. For a
/// node that does not:
/// - the owner ended the node's binding to the contact, the end stated after
///   the contact was accepted: nothing is owed;
/// - a binding of the node to the contact is held in the owner's name, is not
///   live and is not ended (a rival, or one the Kernel does not count yet):
///   the row is waited on, never owed again;
/// - otherwise the binding is owed.
///
/// A node with a binding that is held and not readable yet is waited on.
async fn addressed_binding_duties<D>(
    dir: &D,
    person: &Key,
    contacts: &[(Key, u64)],
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    if contacts.is_empty() {
        return Ok(());
    }
    let owned = match owned_nodes(dir, person).await {
        Ok(o) => o,
        Err(AudienceError::Waiting { lacks }) => {
            out.waiting.extend(lacks);
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let mut owners: BTreeSet<Key> = BTreeSet::new();
    owners.insert(person.clone());
    match seats::person_keys(dir, person).await {
        Ok(k) => {
            owners.extend(k);
            note_left_out(dir, person, out).await?;
        }
        Err(AskError::Waiting { lacks, .. }) => {
            out.waiting.extend(lacks);
            return Ok(());
        }
        Err(e) => return soft(out, &format!("keys:{person}"), e),
    }
    let ownership = family_id(OWNERSHIP_PREFIX);
    let revocation = family_id("key:revocation");
    // Per node: the contacts its live bindings are addressed to (`None` where
    // a binding of the node does not read yet), and the first live binding
    // addressed to each contact on any node.
    let mut per_node: Vec<Option<BTreeSet<Key>>> = Vec::with_capacity(owned.len());
    let mut first_live: BTreeMap<Key, RowId> = BTreeMap::new();
    for n in &owned {
        let mut live_to: BTreeSet<Key> = BTreeSet::new();
        let mut readable = true;
        for id in &n.bindings {
            match load_soft(dir, id, out).await? {
                None => readable = false,
                Some(Loaded::Row(r)) => {
                    if let Some(c) = r
                        .payload
                        .as_ref()
                        .and_then(|p| p.get_text("for_key_id"))
                        .and_then(Value::as_text)
                    {
                        live_to.insert(c.to_owned());
                        first_live.entry(c.to_owned()).or_insert(*id);
                    }
                }
                Some(Loaded::NotPresentable { .. } | Loaded::Unproven { .. }) => {
                    out.waiting.push(*id);
                    readable = false;
                }
                Some(_) => readable = false,
            }
        }
        per_node.push(readable.then_some(live_to));
    }
    for (n, live_to) in owned.iter().zip(per_node) {
        let Some(live_to) = live_to else { continue };
        let wanted: Vec<&(Key, u64)> = contacts
            .iter()
            .filter(|(c, _)| *c != n.node && !live_to.contains(c))
            .collect();
        if wanted.is_empty() {
            continue;
        }
        // The node's held bindings that are not live, by the contact each is
        // addressed to, when written in the owner's name.
        let mut held_to: Vec<(Key, RowId)> = Vec::new();
        for id in rows::rows_about_in_family(dir, &ownership, &n.node).await? {
            if n.bindings.contains(&id) {
                continue;
            }
            let Some(Loaded::Row(r)) = load_soft(dir, &id, out).await? else {
                continue;
            };
            let by = r.author.clone().unwrap_or_else(|| r.signer.clone());
            let to = r
                .payload
                .as_ref()
                .and_then(|p| p.get_text("for_key_id"))
                .and_then(Value::as_text);
            if let (true, Some(to)) = (owners.contains(&by), to) {
                held_to.push((to.to_owned(), id));
            }
        }
        // The owner's revocations of the node's bindings: (binding, instant).
        let mut ends: Vec<(RowId, i64)> = Vec::new();
        if !held_to.is_empty() {
            for id in rows::rows_about_in_family(dir, &revocation, &n.node).await? {
                let Some(Loaded::Row(r)) = load_soft(dir, &id, out).await? else {
                    continue;
                };
                let by = r.author.clone().unwrap_or_else(|| r.signer.clone());
                if !owners.contains(&by) {
                    continue;
                }
                for h in r.refs.iter().filter(|m| m.role == "head") {
                    ends.push((h.row, r.asserted_at_ms));
                }
            }
        }
        'contacts: for (contact, accepted_ms) in wanted {
            let accepted = i64::try_from(*accepted_ms).unwrap_or(i64::MAX);
            let mut pending: Vec<RowId> = Vec::new();
            for (to, id) in &held_to {
                if to != contact {
                    continue;
                }
                let ended_at = ends
                    .iter()
                    .filter(|(b, _)| b == id)
                    .map(|(_, at)| *at)
                    .max();
                match ended_at {
                    // Ended after the contact was accepted: not owed.
                    Some(at) if at > accepted => continue 'contacts,
                    // Ended before it was accepted: accepted again since.
                    Some(_) => {}
                    None => pending.push(*id),
                }
            }
            if !pending.is_empty() {
                out.waiting.extend(pending);
                continue;
            }
            out.owed.push(Owed {
                act: OwedAct::AddressedBinding {
                    node: n.node.clone(),
                    contact: contact.clone(),
                    binding: first_live.get(contact).copied(),
                },
                signer: person.clone(),
                with: vec![n.node.clone()],
                cites: first_live
                    .get(contact)
                    .copied()
                    .into_iter()
                    .chain(n.bindings.iter().copied())
                    .collect(),
            });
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
        Ok(k) => {
            authors.extend(k);
            note_left_out(dir, person, out).await?;
        }
        Err(AskError::Waiting { lacks, .. }) => out.waiting.extend(lacks),
        Err(e) => soft(out, &format!("keys:{person}"), e)?,
    }
    for author in &authors {
        for id in dir
            .edition2_rows_authored_in_family(&family, author)
            .await?
        {
            let Some(Loaded::Row(r)) = load_soft(dir, &id, out).await? else {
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
            // (CIRISPersist#1331): answered means an acceptance or a
            // decline SIGNED BY THE INVITEE stands (any other row naming it
            // under `answers` is no answer); a proposal withdrawn or expired
            // is ended. Only an open proposal is owed a seal.
            let reading = match crate::ask::replies::proposal_reading(dir, &id).await {
                Ok(r) => r,
                // Only a directory failure fails the person's whole list, as
                // before; a proposal whose reading fails otherwise is skipped.
                Err(PersonError::Directory(e)) => return Err(PersonError::Directory(e)),
                Err(_) => continue,
            };
            out.waiting.extend(reading.waiting.iter().copied());
            if reading.state != crate::ask::replies::ProposalState::Open
                || !reading.waiting.is_empty()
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
                if !d.row_seats {
                    // The identity's own first key: no add seats it, so its
                    // proof of being on the list stays the roster heads
                    // (the founding record); the pair row is cited IN
                    // ADDITION.
                    cites.extend(d.roster_heads.iter().copied());
                }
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

/// The folded wrap set of each room asked about, once per call.
#[derive(Default)]
struct Wraps(BTreeMap<String, Option<Vec<seats::WrapTo>>>);

impl Wraps {
    /// The room's wrap set as grants state it; `None` where the room is not
    /// held or its fold waits (the wait is recorded).
    async fn of<D>(
        &mut self,
        dir: &D,
        community: &str,
        out: &mut OwedReading,
    ) -> Result<Option<&Vec<seats::WrapTo>>, PersonError>
    where
        D: FederationDirectory + ?Sized,
    {
        if !self.0.contains_key(community) {
            let got = match seats::group_id32(community) {
                None => None,
                Some(gid) => match seats::wrap_set_to(dir, &gid).await {
                    Ok(w) => Some(w),
                    Err(AskError::Waiting {
                        lacks,
                        not_presentable,
                    }) => {
                        out.waiting.extend(lacks);
                        out.waiting
                            .extend(not_presentable.into_iter().map(|(i, _)| i));
                        None
                    }
                    Err(AskError::NoRoom) => None,
                    Err(e) => {
                        soft(out, community, e)?;
                        None
                    }
                },
            };
            self.0.insert(community.to_owned(), got);
        }
        Ok(self.0[community].as_ref())
    }
}

/// [`key_grants::unreached_among`] over the folded wrap set, the waits
/// recorded in `out`.
async fn mint_reading<D>(
    dir: &D,
    wraps: &mut Wraps,
    community: &str,
    minter: &Key,
    epoch: u64,
    forward: bool,
    out: &mut OwedReading,
) -> Result<Option<(key_grants::MintReading, Vec<seats::WrapTo>)>, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(wrap) = wraps.of(dir, community, out).await?.cloned() else {
        return Ok(None);
    };
    let r = match key_grants::unreached_among(dir, community, minter, epoch, wrap.clone(), forward)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            soft(out, community, e)?;
            return Ok(None);
        }
    };
    out.waiting.extend(r.waiting.iter().copied());
    out.failed
        .extend(r.failed.iter().map(|(id, t)| (id.hex(), (*t).to_owned())));
    Ok(Some((r, wrap)))
}

/// CC 4.4.3.22 and 4.4.3.16: the minter's own mints. For the minter's CURRENT
/// epoch (the highest of its `(community, minter)`) every key of the wrap set
/// the mint has not reached is owed; for an EARLIER epoch only an unreached
/// key whose voice already holds it through another key (a member's new
/// device), never a new member ("and no earlier epoch's"). A key whose grant
/// waits is not owed.
///
/// "Current" is the highest epoch among the grant rows this node HOLDS: on a
/// partial sync an older epoch may be listed to a new member until the newer
/// one arrives (current as this node holds it).
async fn epoch_grants<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    forward: bool,
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(family) = key_grants::grant_family() else {
        return Ok(());
    };
    // The keys whose authored mints we list, and who signs for each: a key
    // of the person is signed for by the person, a passed voice by itself.
    let mut signs_for: BTreeMap<Key, Key> = BTreeMap::new();
    signs_for.insert(person.clone(), person.clone());
    match seats::person_keys(dir, person).await {
        Ok(k) => {
            signs_for.extend(k.into_iter().map(|k| (k, person.clone())));
            note_left_out(dir, person, out).await?;
        }
        Err(AskError::Waiting { lacks, .. }) => out.waiting.extend(lacks),
        Err(e) => soft(out, &format!("keys:{person}"), e)?,
    }
    signs_for.extend(voices.iter().map(|v| (v.clone(), v.clone())));
    let mut minted: BTreeMap<(String, Key, u64), Key> = BTreeMap::new();
    for (author, signer) in &signs_for {
        for id in dir.edition2_rows_authored_in_family(family, author).await? {
            let Some(Loaded::Row(r)) = load_soft(dir, &id, out).await? else {
                continue;
            };
            if let Some(m) = mint_of(&r).filter(|m| m.1 == *author) {
                minted.insert(m, signer.clone());
            }
        }
    }
    let mut wraps = Wraps::default();
    let current: BTreeMap<(String, Key), u64> =
        minted.keys().fold(BTreeMap::new(), |mut m, (c, k, e)| {
            let slot = m.entry((c.clone(), k.clone())).or_insert(*e);
            *slot = (*slot).max(*e);
            m
        });
    for ((community, minter, epoch), signer) in &minted {
        let Some((r, wrap)) =
            mint_reading(dir, &mut wraps, community, minter, *epoch, forward, out).await?
        else {
            continue;
        };
        let is_current = current.get(&(community.clone(), minter.clone())) == Some(epoch);
        // Voices that hold the mint through a key it reached.
        let unreached_keys: BTreeSet<&Key> = r
            .unreached
            .iter()
            .chain(r.pending.iter())
            .map(|w| &w.key)
            .collect();
        let holding: BTreeSet<&Key> = wrap
            .iter()
            .filter(|w| !unreached_keys.contains(&w.key))
            .map(|w| &w.voice)
            .collect();
        for w in r.unreached.iter() {
            if !is_current && !holding.contains(&w.voice) {
                continue;
            }
            out.owed.push(Owed {
                act: OwedAct::EpochGrant {
                    community: community.clone(),
                    minter: minter.clone(),
                    epoch: *epoch,
                    to: w.clone(),
                },
                signer: signer.clone(),
                with: Vec::new(),
                cites: w.roster_heads.clone(),
            });
        }
    }
    if forward {
        holder_forwards(dir, person, voices, &minted, &mut wraps, forward, out).await
    } else {
        Ok(())
    }
}

/// THE HOLDER'S FORWARD DUTY (one function, one call site; removable). A
/// voice of the caller that holds a concluded grant of a mint owes that mint
/// to each live key of ITS OWN voice the mint has not reached, never to
/// another voice's key. Signed by the voice: any live key of it that holds
/// the grant may discharge it, and `cites` lists the held grants whose
/// recipient key is still live (absent where none is).
async fn holder_forwards<D>(
    dir: &D,
    person: &Key,
    voices: &[Key],
    minted: &BTreeMap<(String, Key, u64), Key>,
    wraps: &mut Wraps,
    forward: bool,
    out: &mut OwedReading,
) -> Result<(), PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut holders: BTreeSet<Key> = voices.iter().cloned().collect();
    holders.insert(person.clone());
    for voice in &holders {
        let got = match key_grants::concluded_grants_to_waiting(dir, voice, forward).await {
            Ok(g) => g,
            Err(AskError::Waiting { lacks, .. }) => {
                out.waiting.extend(lacks);
                continue;
            }
            Err(e) => {
                soft(out, &format!("grants:{voice}"), e)?;
                continue;
            }
        };
        out.waiting.extend(got.waiting);
        out.failed
            .extend(got.failed.iter().map(|(id, t)| (id.hex(), (*t).to_owned())));
        let grants = got.held;
        let mut held: BTreeMap<(String, Key, u64), Vec<(RowId, Key)>> = BTreeMap::new();
        for (row, held_by, _by) in grants {
            let Some(Loaded::Row(r)) = load_soft(dir, &row, out).await? else {
                continue;
            };
            if let Some(m) = mint_of(&r) {
                held.entry(m).or_default().push((row, held_by));
            }
        }
        for ((community, minter, epoch), rows_held) in held {
            // Our own mint was listed by `epoch_grants`.
            if minted.contains_key(&(community.clone(), minter.clone(), epoch)) {
                continue;
            }
            let Some((r, wrap)) =
                mint_reading(dir, wraps, &community, &minter, epoch, forward, out).await?
            else {
                continue;
            };
            let live: BTreeSet<&Key> = wrap
                .iter()
                .filter(|w| w.voice == *voice)
                .map(|w| &w.key)
                .collect();
            let cites: Vec<RowId> = rows_held
                .iter()
                .filter(|(_, k)| live.contains(k))
                .map(|(row, _)| *row)
                .collect();
            // No live key of the voice holds the grant: a duty no key can
            // sign is not listed (as the minter's path lists none).
            if cites.is_empty() {
                continue;
            }
            for w in r.unreached.into_iter().filter(|w| w.voice == *voice) {
                out.owed.push(Owed {
                    act: OwedAct::EpochGrant {
                        community: community.clone(),
                        minter: minter.clone(),
                        epoch,
                        to: w,
                    },
                    signer: voice.clone(),
                    with: Vec::new(),
                    cites: cites.clone(),
                });
            }
        }
    }
    Ok(())
}

/// CC 3.1.3.2: per voice of the caller, per room it is seated in, a further
/// room key is owed when its live room keys are fewer than the person's
/// live devices. With no `voices`, none is listed. The rooms of a voice are
/// found by its room key's own `key:record`, which names the room (the family
/// index by `sub`), so a founder voice is seen as an invitee is; each room
/// folded once.
///
/// The count is of LIVE room keys: a revoked device whose room key the
/// voice's roster has not ended still counts, and masks a new device's
/// missing key until it is ended.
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
    let key_record = family_id("key:record");
    let mut wraps = Wraps::default();
    for voice in voices.iter().collect::<BTreeSet<_>>() {
        // v62.8.0 — what the voice's OWN key roster waits on (a further key
        // it is adding whose record is not held yet) is named here, by the
        // reading asked about the voice. The room's reading leaves such an
        // add out alone and goes on with the keys that stand.
        if let Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) = seats::person_keys(dir, voice).await
        {
            out.waiting.extend(lacks);
            out.waiting
                .extend(not_presentable.into_iter().map(|(i, _)| i));
        }
        note_left_out(dir, voice, out).await?;
        // A room key's own `key:record` names its room (CC 3.3.6.1): the
        // rooms of a voice, founder or invitee, by the family index on `sub`.
        let mut groups: BTreeSet<String> = BTreeSet::new();
        for id in rows::rows_about_in_family(dir, &key_record, voice).await? {
            match load_soft(dir, &id, out).await? {
                None => {}
                Some(Loaded::Row(r)) => {
                    if let Some(g) = r
                        .payload
                        .as_ref()
                        .and_then(|p| p.get_text("room"))
                        .and_then(Value::as_text)
                    {
                        groups.insert(g.to_owned());
                    }
                }
                Some(Loaded::NotPresentable { .. }) => out.waiting.push(id),
                Some(_) => {}
            }
        }
        for group in groups {
            let Some(wrap) = wraps.of(dir, &group, out).await? else {
                continue;
            };
            let mine: Vec<&seats::WrapTo> = wrap.iter().filter(|w| w.voice == *voice).collect();
            // Not seated in the room: no keys.
            if mine.is_empty() {
                continue;
            }
            let keys = mine.len();
            if keys < n {
                let cites: BTreeSet<RowId> = mine
                    .iter()
                    .flat_map(|w| w.roster_heads.iter().copied())
                    .collect();
                out.owed.push(Owed {
                    act: OwedAct::RoomSeat {
                        room: group.clone(),
                        voice: voice.clone(),
                        keys,
                        devices: n,
                    },
                    signer: voice.clone(),
                    with: Vec::new(),
                    cites: cites.into_iter().collect(),
                });
            }
        }
    }
    Ok(())
}
