//! v62.0.3 (pre12) — **the MLS rows** (CC 5.1, CC 3.1.4, CC 5.4.4): the
//! `mls:key_package`, `mls:commit`, `mls:welcome` and `mls:leaf_vouch`
//! drafts. Persist owns the row shape; Edge owns the MLS bytes and signs.
//!
//! Persist reads no MLS byte. A KeyPackage, a Commit and a Welcome arrive as
//! the `message` the transport built, and travel in the row as a byte string,
//! a sealed member, never blind. Where the family's schema reads a member of
//! it (the Welcome's `[enc, ct]` shape, `enc` exactly 1120 bytes) the door
//! reads it, Verify's `check_mls_welcome`.
//!
//! The members and the `refs` roles are those of CC's `family_payloads_v2.cddl`
//! at `v1.0-rc23-pre12` (`mls-key-package`, `mls-commit`, `mls-welcome`,
//! `leaf-vouch`) and of `family_placement.tsv`:
//!
//! | family | placement | signer | `sub` |
//! |---|---|---|---|
//! | `mls:key_package` | `targeted_room` | the member's device key | the member |
//! | `mls:commit` | `targeted_room` | the committing member's device | the committer |
//! | `mls:welcome` | `addressed` (`cohort_scope: self`) | the committer's device | the one member |
//! | `mls:leaf_vouch` | `self_collective \| targeted_room` | the member's device key | the member |
//!
//! The group ids of the MLS groups (`SHA-256(CDE(["CEG-mls-group/3", room,
//! gen]))`, `["CEG-mls-call-group/3", room, call, gen]`) are Verify's
//! ([`mls_group_id`], [`mls_call_group_id`]: thin calls, no second hash).
//! A row carries no MLS group id: it is inside `message`.

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family_shapes::{
    leaf_key_len, LEAF_SUITES, LEAF_SUITE_COMPOSITE, LEAF_VOUCH_MAX_SECS,
};
use ciris_verify_core::edition2::hash_digest_value;
use ciris_verify_core::edition2::leaf_vouch::leaf_vouch_entry_value;
use ciris_verify_core::edition2::Digest32;

use super::{finish, room_placement, t, GroupKind, Pen, Refs, RoomVoice};
use crate::federation::edition2::emit::family_of_dimension;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::names::RowId;
use crate::federation::erasable::{seal_elements, BlindDraft};
use crate::federation::types::attestation_type;
use crate::federation::Error;

/// The family dimension of a KeyPackage row.
pub const DIM_KEY_PACKAGE: &str = "mls:key_package:v1";
/// The family dimension of a Commit row.
pub const DIM_COMMIT: &str = "mls:commit:v1";
/// The family dimension of a Welcome row.
pub const DIM_WELCOME: &str = "mls:welcome:v1";
/// The family dimension of a leaf vouch row.
pub const DIM_LEAF_VOUCH: &str = "mls:leaf_vouch:v1";

/// The id of a room's chat MLS group at generation `gen` (Verify's
/// `room::mls_group_id`; every generation, 0 included, is `/3`).
///
/// # Errors
/// `InvalidArgument` where `room` is not a group reference.
pub fn mls_group_id(room: &str, gen: u64) -> Result<Digest32, Error> {
    ciris_verify_core::edition2::room::mls_group_id(room, gen)
        .map_err(|e| Error::InvalidArgument(format!("mls_group_id: {e:?}")))
}

/// The id of a room's call MLS group at generation `gen` (Verify's
/// `room::mls_call_group_id`).
///
/// # Errors
/// `InvalidArgument` where `room` is not a group reference.
pub fn mls_call_group_id(room: &str, call: &[u8], gen: u64) -> Result<Digest32, Error> {
    ciris_verify_core::edition2::room::mls_call_group_id(room, call, gen)
        .map_err(|e| Error::InvalidArgument(format!("mls_call_group_id: {e:?}")))
}

fn family(dimension: &str) -> Result<String, Error> {
    family_of_dimension(dimension).ok_or_else(|| {
        Error::InvalidArgument(format!("mls: {dimension:?} is no registered family"))
    })
}

/// The two suites an MLS row may state (CC M6): 77 (0x004D, classical) and
/// 61517 (0xF04D, the composite leaf signature). Any other is refused at
/// draft time, as the door refuses it at admission.
fn check_suite(what: &str, suite: u64) -> Result<(), Error> {
    if !LEAF_SUITES.contains(&suite) {
        return Err(Error::InvalidArgument(format!(
            "{what}: suite {suite} is not 77 or 61517"
        )));
    }
    Ok(())
}

fn nonempty(what: &str, message: &[u8]) -> Result<(), Error> {
    if message.is_empty() {
        return Err(Error::InvalidArgument(format!("{what}: message is empty")));
    }
    Ok(())
}

/// The room an MLS row is placed at: its kind and its group id.
#[derive(Clone, Copy, Debug)]
pub struct MlsRoom<'a> {
    /// The room's kind: a family's or a community's.
    pub kind: GroupKind,
    /// The room's group id (`group-…`), as its founding row states it.
    pub group: &'a str,
}

/// A KeyPackage row.
#[derive(Clone, Copy, Debug)]
pub struct KeyPackageFacts<'a> {
    /// The room the row is placed at (`cohort_scope` and `community_id` /
    /// `family_id`).
    pub room: MlsRoom<'a>,
    /// The serialized KeyPackage, signed inside by the leaf key the device's
    /// vouch names. A last-resort one carries RFC 9420's `last_resort`
    /// extension inside it. Sealed, never blind.
    pub message: &'a [u8],
    /// The signer's voice head (`refs.also.voice`): a private room's voice
    /// roster where a room key signs, and, for a device key of a person's self
    /// roster, [`RoomVoice::Roster`] in a room that lists people too. The
    /// KeyPackage names the head alone: the rows a [`RoomVoice::Roster`]
    /// cites with it are not written.
    pub voice: RoomVoice<'a>,
    /// The ciphersuite of the KeyPackage inside `message`: 77 or 61517. REQUIRED
    /// (CC M9: a Commit stands only on KeyPackages whose suite is its own).
    /// The door checks it against the message: persist reads no MLS byte.
    pub suite: u64,
    /// The KeyPackage inside `message` carries RFC 9420's `last_resort`
    /// extension (CC M12): written as `last_resort: true` only when set. The
    /// door checks agreement with the message. A last-resort package is never
    /// spent, and is served while no other package of the device is unspent.
    pub last_resort: bool,
    /// The device's X-Wing KEM public key, exactly [`KEM_XWING_PUBKEY_LEN`]
    /// (1216) bytes: written as the optional extension member
    /// `kem_xwing_pubkey` (the pre12 payload table's open tail,
    /// `* tstr => ceg-value`; CC staged it 12-02, named at the next tag) only
    /// when `Some`. A wrong length is a draft-time `InvalidArgument`. Persist
    /// does not parse the KeyPackage, so it does not check the key against
    /// the KeyPackage's own: that check is the verifier's and Edge's.
    pub kem_xwing_pubkey: Option<&'a [u8]>,
    /// The Commit the signer joined at (CC 5.1): written as the ONE
    /// `refs.also.cites` entry. The Kernel reads it as the device's join row
    /// (its start) and the presentation makes it a parent edge. Persist adds no
    /// refusal for a cite of another family or for an unheld row (the row
    /// waits); two cites are a shape fault Verify's door refuses as
    /// `edition2_payload_invalid:refs`, and this producer cannot write two.
    pub joined_at: Option<&'a Digest32>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// The length of an X-Wing public key (ML-KEM-768's 1184 bytes then
/// X25519's 32).
pub const KEM_XWING_PUBKEY_LEN: usize = 1216;

/// **A KEYPACKAGE** (`mls:key_package:v1`, CC 5.1): authored by the member
/// whose leaf it is under that member's device key; `author`, `iss` and `sub`
/// are `pen.iss`. Type `scores`. It names no row but, for a room key, the head
/// of its voice roster.
///
/// # Errors
/// `InvalidArgument` for an empty `message` or a suite that is not 77 or
/// 61517; `edition2_payload_invalid` where persist's own payload check refuses
/// it.
pub fn key_package(pen: &Pen, f: &KeyPackageFacts<'_>) -> Result<Draft, Error> {
    nonempty("mls:key_package", f.message)?;
    check_suite("mls:key_package", f.suite)?;
    let mut m = vec![
        (t("dimension"), t(DIM_KEY_PACKAGE)),
        (t("author"), t(&pen.iss)),
        (t("message"), Value::Bytes(f.message.to_vec())),
        (t("suite"), Value::Uint(f.suite)),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
    ];
    m.extend(room_placement(f.room.kind, f.room.group));
    if f.last_resort {
        m.push((t("last_resort"), Value::Bool(true)));
    }
    if let Some(k) = f.kem_xwing_pubkey {
        if k.len() != KEM_XWING_PUBKEY_LEN {
            return Err(Error::InvalidArgument(format!(
                "mls:key_package: kem_xwing_pubkey is {} bytes, not {KEM_XWING_PUBKEY_LEN}",
                k.len()
            )));
        }
        m.push((t("kem_xwing_pubkey"), Value::Bytes(k.to_vec())));
    }
    let joined = f.joined_at.map(|c| [*c]);
    // The one cite a KeyPackage takes is the Commit its signer joined at (CC
    // 5.1), so the voice is the head alone: an answer written beside it is
    // refused at the door, or read as that Commit where it is the only cite.
    let voice = f.voice.head_alone();
    if voice.is_some() || joined.is_some() {
        m.push((
            t("refs"),
            Refs {
                voice,
                cites: joined.as_ref().map_or(&[], |c| &c[..]),
                ..Refs::default()
            }
            .value(),
        ));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family(DIM_KEY_PACKAGE)?,
        m,
    )
}

/// A Commit's `mls = {gen, suite}` (CC M5′).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitMls {
    /// The group generation: a higher one is the successor group.
    pub gen: u64,
    /// The ciphersuite: 77 or 61517.
    pub suite: u64,
}

/// A Commit row.
#[derive(Clone, Copy, Debug)]
pub struct CommitFacts<'a> {
    /// The room the row is placed at.
    pub room: MlsRoom<'a>,
    /// The serialized Commit. Sealed, never blind.
    pub message: &'a [u8],
    /// The roster head it realises (`refs.head`): the rule crate's head for
    /// the room. REQUIRED.
    pub head: &'a Digest32,
    /// The other roster versions it realises (`refs.further_heads`, a set):
    /// two member changes at one moment leave two heads, and the Kernel reads a
    /// Commit's members from the heads the row names, so a Commit that holds
    /// both new members names both. The caller picks `head` (Edge: the highest
    /// `gen`, else the smallest row id). Written as given: nothing about `gen`
    /// or `suite` is refused here; the Kernel judges whether the pair fits.
    pub further_heads: &'a [Digest32],
    /// The Commit it extends (`refs.prev`); absent on a group's first.
    pub prev: Option<&'a Digest32>,
    /// The other branches it decides (`refs.further_prev`).
    pub further_prev: &'a [Digest32],
    /// Each KeyPackage ROW it spends (`refs.also.cites`, which holds only
    /// these): the row ids of the `mls:key_package` rows, not the MLS
    /// references. A Commit names no vouch.
    pub spends: &'a [Digest32],
    /// The `withdraws` rows of `mls:leaf_vouch` rows this Commit follows
    /// (CC 5.1), named in the same `refs.also.cites` beside the KeyPackages.
    /// No count bound is stated here (CC: the envelope is the bound). A
    /// producer with more than fits names the OLDEST first
    /// ([`crate::ask::mls::uncited_withdrawals`] answers in that order) and
    /// leaves the rest for the next Commit; nothing a reader checks. Each
    /// is a graph edge, so it is in the Commit's causal past.
    pub follows: &'a [Digest32],
    /// The group generation and suite the Commit states, `mls = {gen, suite}`
    /// (CC M5′): ALWAYS written, and a reader checks it equals the `mls` of
    /// the roster version `refs.head` names. `suite` is 77 or 61517. Persist
    /// does not parse the MLS message, so it does not check the pair against
    /// the message's group id and suite: that check is the member's door's
    /// (Edge's).
    pub mls: CommitMls,
    /// The host-minted call id (32 bytes, CC 2.6.1.11): the payload member
    /// `call`, present EXACTLY on a call group's Commit; `None` is the chat
    /// group. Nothing waits on it.
    pub call: Option<&'a [u8; 32]>,
    /// The tree blob's digest (CC M7), named in `evidence_refs`: allowed ONLY
    /// under suite 61517, where it is exactly one digest. `Some` under 77 is a
    /// draft-time `InvalidArgument`, as admission refuses any entry there.
    pub tree: Option<&'a Digest32>,
    /// A self-roster device key (or a room key) signs: the head of the
    /// signer's voice roster, `refs.also.voice` (CC M10).
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// The rows `refs.also.cites` names on a Commit: the KeyPackages it spends,
/// then the vouch withdrawals it follows (oldest first as given).
fn commit_cites(f: &CommitFacts<'_>) -> Vec<Digest32> {
    f.spends.iter().chain(f.follows).copied().collect()
}

/// The ONE place a Commit's refs are assembled: [`commit`] writes them and
/// [`commit_parents`] reads them back, so the two cannot drift.
fn commit_refs<'a>(f: &CommitFacts<'a>, cites: &'a [Digest32]) -> Refs<'a> {
    Refs {
        head: Some(f.head),
        further_heads: f.further_heads,
        prev: f.prev,
        further_prev: f.further_prev,
        cites,
        voice: f.voice.value(),
        ..Refs::default()
    }
}

/// **Every row the placed Commit will name**, in the order [`commit`] writes
/// them: `head`, `further_heads`, `prev`, `further_prev`, then `refs.also.cites` (the
/// KeyPackages it spends AND the withdrawals it follows), then the signer's
/// voice head (`refs.also.voice`). An author folds a
/// draft's reads (`Engine::mls_vouch_ends_draft`) over exactly these parents;
/// naming fewer reads a past the placed row does not have.
#[must_use]
pub fn commit_parents(f: &CommitFacts<'_>) -> Vec<RowId> {
    let cites = commit_cites(f);
    let r = commit_refs(f, &cites);
    r.head
        .into_iter()
        .chain(r.further_heads)
        .chain(r.prev)
        .chain(r.further_prev)
        .chain(r.cites)
        .chain(f.voice.head())
        .map(|d| RowId(*d))
        .collect()
}

/// **A COMMIT** (`mls:commit:v1`, CC 5.1): authored by one member's device,
/// never counted. `author` and `sub` are `pen.iss`. Type `scores`.
///
/// # Errors
/// `InvalidArgument` for an empty `message`, a suite that is not 77 or
/// 61517, or a `tree` under suite 77; `edition2_payload_invalid` where
/// persist's own payload check refuses it.
pub fn commit(pen: &Pen, f: &CommitFacts<'_>) -> Result<Draft, Error> {
    nonempty("mls:commit", f.message)?;
    check_suite("mls:commit", f.mls.suite)?;
    let cites = commit_cites(f);
    if f.tree.is_some() && f.mls.suite != LEAF_SUITE_COMPOSITE {
        return Err(Error::InvalidArgument(
            "mls:commit: a tree digest (evidence_refs) is allowed only under suite 61517".into(),
        ));
    }
    let mut m = vec![
        (t("dimension"), t(DIM_COMMIT)),
        (t("author"), t(&pen.iss)),
        (t("message"), Value::Bytes(f.message.to_vec())),
        (
            t("mls"),
            crate::federation::edition2::emit::sorted_map(vec![
                (t("gen"), Value::Uint(f.mls.gen)),
                (t("suite"), Value::Uint(f.mls.suite)),
            ]),
        ),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (t("refs"), commit_refs(f, &cites).value()),
    ];
    m.extend(room_placement(f.room.kind, f.room.group));
    if let Some(c) = f.call {
        m.push((t("call"), Value::Bytes(c.to_vec())));
    }
    if let Some(d) = f.tree {
        m.push((t("evidence_refs"), Value::Array(vec![hash_digest_value(d)])));
    }
    finish(
        pen,
        &pen.iss,
        attestation_type::SCORES,
        &family(DIM_COMMIT)?,
        m,
    )
}

/// A Welcome row.
#[derive(Clone, Copy, Debug)]
pub struct WelcomeFacts<'a> {
    /// The one member the Welcome is for: the row's CWT `sub`. It is the
    /// person, the agent, or in a private room the voice, never a device's
    /// key. The row is addressed to it and to the committer's own nodes, no
    /// one else.
    pub member: &'a str,
    /// The deterministic encoding of `[enc, ct]` (CC 5.4.4): `enc` the X-Wing
    /// encapsulation, exactly 1120 bytes, `ct` the AEAD ciphertext. Verify's
    /// `room::seal_mls_welcome` makes it. Sealed, never blind.
    pub message: &'a [u8],
    /// The Commit this Welcome follows (`refs.also.cites`): its row id.
    pub commit: &'a Digest32,
    /// The committer's voice head (`refs.also.voice`, CC M10), beside `cites`.
    /// The Welcome names the head alone: the rows a [`RoomVoice::Roster`]
    /// cites with it are not written.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A WELCOME** (`mls:welcome:v1`, CC 5.1, CC 5.4.4): authored by the
/// committer (`author` is `pen.iss`; the row signature is the Welcome's
/// sender authentication), `sub` the one member. Placed at `self` with the
/// member named: `cohort_scope` is `self`. It names the one Commit it follows
/// under `also.cites` and no head.
///
/// # Errors
/// `InvalidArgument` for an empty `message`; `edition2_payload_invalid` where
/// persist's own payload check refuses it.
pub fn welcome(pen: &Pen, f: &WelcomeFacts<'_>) -> Result<Draft, Error> {
    nonempty("mls:welcome", f.message)?;
    let cites = [*f.commit];
    let m = vec![
        (t("dimension"), t(DIM_WELCOME)),
        (t("author"), t(&pen.iss)),
        (t("message"), Value::Bytes(f.message.to_vec())),
        (t("cohort_scope"), t("self")),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                cites: &cites,
                // the one cite is the Commit (CC 5.1): the voice head alone
                voice: f.voice.head_alone(),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    finish(
        pen,
        f.member,
        attestation_type::SCORES,
        &family(DIM_WELCOME)?,
        m,
    )
}

/// Where a leaf vouch is placed: `self_collective | targeted_room`.
#[derive(Clone, Copy, Debug)]
pub enum VouchPlacement<'a> {
    /// The member's own self (a device vouching for its leaf in rooms): no
    /// room is named in the placement; each room is a blinded entry.
    SelfCollective,
    /// A private room's vouch, signed by a room key: placed at that room.
    Room(MlsRoom<'a>),
}

/// A leaf vouch row.
#[derive(Clone, Copy, Debug)]
pub struct LeafVouchFacts<'a> {
    /// The suite the vouch states, 77 or 61517 (CC M6): each entry names it.
    pub suite: u64,
    /// One entry per room vouched for: the leaf's public key (the key the MLS
    /// leaf signs under: 32 bytes under 77, the composite's width under
    /// 61517, [`leaf_key_len`]) and the room's group id. Between 1 and 32; the
    /// array is padded with random digests to exactly 1, 8 or 32. A vouch
    /// signed by a room key ([`RoomVoice::Private`]) names exactly one room.
    pub rooms: &'a [(&'a [u8], &'a str)],
    /// `valid_from`, POSIX milliseconds.
    pub valid_from_ms: u64,
    /// `valid_until`, POSIX milliseconds: later than `valid_from_ms` and at
    /// most `leaf_vouch_max_secs` (30 days) after it.
    pub valid_until_ms: u64,
    /// Where the row is placed.
    pub placement: VouchPlacement<'a>,
    /// The signer's voice head (`refs.also.voice`): a private room's voice
    /// roster where a room key signs, and, for a device key of a person's self
    /// roster, [`RoomVoice::Roster`] in a room that lists people too. The
    /// vouch names the head alone: the rows a [`RoomVoice::Roster`] cites
    /// with it are not written.
    pub voice: RoomVoice<'a>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A LEAF VOUCH** (`mls:leaf_vouch:v1`, CC 5.1, CC 3.1.4): authored by the
/// member whose leaf it is and signed under the member's DEVICE key (the
/// Kernel reads the row's signer as the device and `author` as the member;
/// `author`, `iss` and `sub` are `pen.iss`). Type `scores`.
///
/// `leaves` is one blinded element per room, each disclosing
/// `[leaf_key, room, suite]`, padded with random digests to exactly 1, 8 or 32,
/// the slots shuffled. The elements are minted through the same blind path as
/// every blind member ([`seal_elements`]); the disclosures come back in the
/// [`BlindDraft`] to be presented beside the statement and held on the bytes
/// plane. A presentation discloses ONE entry.
///
/// # Errors
/// `InvalidArgument` for no room, more than 32, a repeated room, a room that
/// is not a group reference, a suite that is not 77 or 61517, a leaf key not
/// the suite's width, a room key vouching for other than one room, or a
/// term not within `(valid_from, valid_from + 30 days]`.
pub fn leaf_vouch(pen: &Pen, f: &LeafVouchFacts<'_>) -> Result<BlindDraft, Error> {
    let bad = |why: String| Error::InvalidArgument(format!("mls:leaf_vouch: {why}"));
    check_suite("mls:leaf_vouch", f.suite)?;
    let width = leaf_key_len(f.suite).unwrap_or(0);
    if let Some((k, _)) = f.rooms.iter().find(|(k, _)| k.len() != width) {
        return Err(bad(format!(
            "a leaf key is {} bytes; suite {} states {width}",
            k.len(),
            f.suite
        )));
    }
    let n = f.rooms.len();
    if n == 0 || n > 32 {
        return Err(bad(format!("{n} rooms: between 1 and 32")));
    }
    let mut seen: Vec<&str> = Vec::new();
    for (_, room) in f.rooms {
        if !room.starts_with("group-") || seen.contains(room) {
            return Err(bad(format!("{room:?} is not a distinct group reference")));
        }
        seen.push(room);
    }
    if f.valid_until_ms <= f.valid_from_ms
        || f.valid_until_ms > f.valid_from_ms.saturating_add(LEAF_VOUCH_MAX_SECS * 1000)
    {
        return Err(bad(
            "valid_until outside (valid_from, valid_from + 30 days]".into(),
        ));
    }
    let room_key = matches!(f.voice, RoomVoice::Private(_));
    if room_key && n != 1 {
        return Err(bad("a room key's vouch names exactly one room".into()));
    }
    let slots = [1usize, 8, 32].into_iter().find(|s| *s >= n).unwrap_or(32);
    // The placeholder array holds the right shape for `seal_elements` to
    // replace; the elements are minted blind.
    let mut m = vec![
        (t("dimension"), t(DIM_LEAF_VOUCH)),
        (t("author"), t(&pen.iss)),
        (t("suite"), Value::Uint(f.suite)),
        (t("leaves"), Value::Array(Vec::new())),
        (t("valid_from"), Value::Uint(f.valid_from_ms)),
        (t("valid_until"), Value::Uint(f.valid_until_ms)),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
    ];
    // A vouch's `refs` is the one role `also.voice` (CC 5.1): it names the
    // head alone. The answers a [`RoomVoice::Roster`] voice carries are for
    // the rows that cite them, and a vouch written with them is refused at
    // the door as malformed.
    if let Some(voice) = f.voice.head_alone() {
        m.push((
            t("refs"),
            Refs {
                voice: Some(voice),
                ..Refs::default()
            }
            .value(),
        ));
    }
    if let VouchPlacement::Room(r) = f.placement {
        m.extend(room_placement(r.kind, r.group));
    } else {
        m.push((t("cohort_scope"), t("self")));
    }
    let payload = crate::federation::edition2::emit::sorted_map(m);
    let entries: Vec<Value> = f
        .rooms
        .iter()
        .map(|(k, room)| leaf_vouch_entry_value(k, room, f.suite))
        .collect();
    let (sealed, disclosures) = seal_elements(&payload, "leaves", entries, slots - n)?;
    let draft = crate::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        attestation_type::SCORES,
        &family(DIM_LEAF_VOUCH)?,
        &sealed,
    )
    .map_err(|e| crate::federation::edition2::emit::produce_error("produce", e))?;
    Ok(BlindDraft { draft, disclosures })
}

/// **A WITHDRAWAL OF A LEAF VOUCH, placed at a room's scope** (CC pre17, CC
/// 2.4.1.1): a `withdraws` of the vouch `vouch` (its statement), authored by the
/// vouch's member, whose placement (`cohort_scope` and the room member) names
/// `room`. A vouch for several rooms is placed at `self`; a withdrawal ends it
/// only for the room whose scope it is placed at, which a reader reads from
/// this row alone.
///
/// This form checks the target's family and no author: the Kernel's
/// `withdraws::admits` decides whether it ends the vouch (a withdrawal by any
/// other signer ends nothing). [`leaf_vouch_withdrawal`] refuses a non-author
/// before signing.
///
/// # Errors
/// `InvalidArgument` for a `vouch` that is no `mls:leaf_vouch` row statement;
/// `edition2_payload_invalid` where persist's own payload check refuses it.
pub fn leaf_vouch_withdraw(
    pen: &Pen,
    vouch: &[u8],
    room: MlsRoom<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let family = family(DIM_LEAF_VOUCH)?;
    let target = super::TargetRow::read_of(vouch, &family)?;
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (
            t("refs"),
            Refs {
                target: Some(&target.id),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    m.extend(room_placement(room.kind, room.group));
    finish(pen, &pen.iss, attestation_type::WITHDRAWS, &family, m)
}

/// **A DEVICE'S WITHDRAWAL OF ITS LEAF VOUCH** (CC 5.1): a `withdraws` of an
/// `mls:leaf_vouch` row, signed by the vouch's author (the device), its
/// target the vouch row (`refs.target`), placed at the ROOM's scope
/// (`cohort_scope` and the room's id member): one row per room. The family
/// and `sub` are the vouch's own; there is no `dimension` (a `withdraws` is a
/// composer over its target, CC 2.4.1). A Commit follows it by citing it
/// ([`CommitFacts::follows`]).
///
/// This draft does not read the store: whether the signer already has an
/// UNANSWERED withdrawal in the room is
/// [`crate::Engine::mls_leaf_vouch_withdrawal`]'s refusal.
///
/// # Errors
/// `InvalidArgument` for a statement that is not an `mls:leaf_vouch` row, a
/// target that is itself a withdrawal, or a signer that is not the vouch's
/// author.
pub fn leaf_vouch_withdrawal(
    pen: &Pen,
    vouch_statement: &[u8],
    room: MlsRoom<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let bad = |why: &str| Error::InvalidArgument(format!("mls:leaf_vouch withdrawal: {why}"));
    let target = super::TargetRow::read(vouch_statement)?;
    if target.family != family(DIM_LEAF_VOUCH)? {
        return Err(bad("the target is not an mls:leaf_vouch row"));
    }
    if matches!(target.row_type.as_str(), "withdraws" | "recants") {
        return Err(bad("the target is a withdrawal, not a vouch"));
    }
    target.require_author(pen)?;
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
    ];
    m.extend(room_placement(room.kind, room.group));
    m.push((
        t("refs"),
        Refs {
            target: Some(&target.id),
            ..Refs::default()
        }
        .value(),
    ));
    finish(
        pen,
        &target.sub,
        attestation_type::WITHDRAWS,
        &target.family,
        m,
    )
}
