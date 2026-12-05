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
//! | `mls:welcome` | `addressed` (`cohort_scope: self`) | the committer's device | the one joiner |
//! | `mls:leaf_vouch` | `self_collective \| targeted_room` | the member's device key | the member |
//!
//! The group ids of the MLS groups (`SHA-256(CDE(["CEG-mls-group/2", room]))`,
//! `["CEG-mls-call-group/2", room, call]`) are Verify's
//! ([`mls_group_id`], [`mls_call_group_id`]: thin calls, no second hash).
//! A row carries no MLS group id: it is inside `message`.

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::family_shapes::{LEAF_VOUCH_MAX_SECS, LEAF_VOUCH_SUITE};
use ciris_verify_core::edition2::leaf_vouch::leaf_vouch_entry_value;
use ciris_verify_core::edition2::Digest32;

use super::{finish, room_placement, t, GroupKind, Pen, Refs, RoomVoice};
use crate::federation::edition2::emit::family_of_dimension;
use crate::federation::edition2::emit::Draft;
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

/// The id of a room's chat MLS group (Verify's `room::mls_group_id`).
///
/// # Errors
/// `InvalidArgument` where `room` is not a group reference.
pub fn mls_group_id(room: &str) -> Result<Digest32, Error> {
    ciris_verify_core::edition2::room::mls_group_id(room)
        .map_err(|e| Error::InvalidArgument(format!("mls_group_id: {e:?}")))
}

/// The id of a room's call MLS group (Verify's `room::mls_call_group_id`).
///
/// # Errors
/// `InvalidArgument` where `room` is not a group reference.
pub fn mls_call_group_id(room: &str, call: &[u8]) -> Result<Digest32, Error> {
    ciris_verify_core::edition2::room::mls_call_group_id(room, call)
        .map_err(|e| Error::InvalidArgument(format!("mls_call_group_id: {e:?}")))
}

fn family(dimension: &str) -> Result<String, Error> {
    family_of_dimension(dimension).ok_or_else(|| {
        Error::InvalidArgument(format!("mls: {dimension:?} is no registered family"))
    })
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
    /// Private room: the head of the signer's voice roster
    /// (`refs.also.voice`), where a room key signs.
    pub voice: RoomVoice<'a>,
    /// The device's X-Wing KEM public key, exactly [`KEM_XWING_PUBKEY_LEN`]
    /// (1216) bytes: written as the optional extension member
    /// `kem_xwing_pubkey` (the pre12 payload table's open tail,
    /// `* tstr => ceg-value`; CC staged it 12-02, named at the next tag) only
    /// when `Some`. A wrong length is a draft-time `InvalidArgument`. Persist
    /// does not parse the KeyPackage, so it does not check the key against
    /// the KeyPackage's own: that check is the verifier's and Edge's.
    pub kem_xwing_pubkey: Option<&'a [u8]>,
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
/// `InvalidArgument` for an empty `message`; `edition2_payload_invalid` where
/// persist's own payload check refuses it.
pub fn key_package(pen: &Pen, f: &KeyPackageFacts<'_>) -> Result<Draft, Error> {
    nonempty("mls:key_package", f.message)?;
    let mut m = vec![
        (t("dimension"), t(DIM_KEY_PACKAGE)),
        (t("author"), t(&pen.iss)),
        (t("message"), Value::Bytes(f.message.to_vec())),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
    ];
    m.extend(room_placement(f.room.kind, f.room.group));
    if let Some(k) = f.kem_xwing_pubkey {
        if k.len() != KEM_XWING_PUBKEY_LEN {
            return Err(Error::InvalidArgument(format!(
                "mls:key_package: kem_xwing_pubkey is {} bytes, not {KEM_XWING_PUBKEY_LEN}",
                k.len()
            )));
        }
        m.push((t("kem_xwing_pubkey"), Value::Bytes(k.to_vec())));
    }
    if let Some(voice) = f.voice.value() {
        m.push((
            t("refs"),
            Refs {
                voice: Some(voice),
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
    /// The Commit it extends (`refs.prev`); absent on a group's first.
    pub prev: Option<&'a Digest32>,
    /// The other branches it decides (`refs.further_prev`).
    pub further_prev: &'a [Digest32],
    /// Each KeyPackage ROW it spends (`refs.also.cites`, which holds only
    /// these): the row ids of the `mls:key_package` rows, not the MLS
    /// references. A Commit names no vouch.
    pub spends: &'a [Digest32],
    /// The MLS group id, exactly 32 bytes: written as the optional extension
    /// member `group` (the pre12 payload table's open tail,
    /// `* tstr => ceg-value`; CC staged it 12-02, named at the next tag) only
    /// when `Some`; absent means the chat group, so nothing is written.
    /// Persist does not parse the MLS message, so it does not check `group`
    /// against the message's own group id: that check is the verifier's and
    /// Edge's.
    pub group: Option<&'a [u8; 32]>,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A COMMIT** (`mls:commit:v1`, CC 5.1): authored by one member's device,
/// never counted. `author` and `sub` are `pen.iss`. Type `scores`.
///
/// # Errors
/// `InvalidArgument` for an empty `message`; `edition2_payload_invalid` where
/// persist's own payload check refuses it.
pub fn commit(pen: &Pen, f: &CommitFacts<'_>) -> Result<Draft, Error> {
    nonempty("mls:commit", f.message)?;
    let mut m = vec![
        (t("dimension"), t(DIM_COMMIT)),
        (t("author"), t(&pen.iss)),
        (t("message"), Value::Bytes(f.message.to_vec())),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
        (
            t("refs"),
            Refs {
                head: Some(f.head),
                prev: f.prev,
                further_prev: f.further_prev,
                cites: f.spends,
                ..Refs::default()
            }
            .value(),
        ),
    ];
    m.extend(room_placement(f.room.kind, f.room.group));
    if let Some(g) = f.group {
        m.push((t("group"), Value::Bytes(g.to_vec())));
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
    /// The one joiner's identity reference: the row's CWT `sub`. The row is
    /// addressed to it and to the committer's own nodes, no one else.
    pub joiner: &'a str,
    /// The deterministic encoding of `[enc, ct]` (CC 5.4.4): `enc` the X-Wing
    /// encapsulation, exactly 1120 bytes, `ct` the AEAD ciphertext. Verify's
    /// `room::seal_mls_welcome` makes it. Sealed, never blind.
    pub message: &'a [u8],
    /// The Commit this Welcome follows (`refs.also.cites`): its row id.
    pub commit: &'a Digest32,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at_ms: u64,
}

/// **A WELCOME** (`mls:welcome:v1`, CC 5.1, CC 5.4.4): authored by the
/// committer (`author` is `pen.iss`; the row signature is the Welcome's
/// sender authentication), `sub` the one joiner. Placed at `self` with the
/// joiner named: `cohort_scope` is `self`. It names the one Commit it follows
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
                ..Refs::default()
            }
            .value(),
        ),
    ];
    finish(
        pen,
        f.joiner,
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
    /// One entry per room vouched for: the leaf's Ed25519 public key (the
    /// 32 bytes the MLS leaf signs under) and the room's group id. Between 1
    /// and 32; the array is padded with random digests to exactly 1, 8 or 32.
    /// A vouch signed by a room key ([`RoomVoice::Private`]) names exactly
    /// one room.
    pub rooms: &'a [([u8; 32], &'a str)],
    /// `valid_from`, POSIX milliseconds.
    pub valid_from_ms: u64,
    /// `valid_until`, POSIX milliseconds: later than `valid_from_ms` and at
    /// most `leaf_vouch_max_secs` (30 days) after it.
    pub valid_until_ms: u64,
    /// Where the row is placed.
    pub placement: VouchPlacement<'a>,
    /// Private room: the head of the signer's voice roster
    /// (`refs.also.voice`), where a room key signs.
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
/// `[leaf_key, room, 77]`, padded with random digests to exactly 1, 8 or 32,
/// the slots shuffled. The elements are minted through the same blind path as
/// every blind member ([`seal_elements`]); the disclosures come back in the
/// [`BlindDraft`] to be presented beside the statement and held on the bytes
/// plane. A presentation discloses ONE entry.
///
/// # Errors
/// `InvalidArgument` for no room, more than 32, a repeated room, a room that
/// is not a group reference, a room key vouching for other than one room, or a
/// term not within `(valid_from, valid_from + 30 days]`.
pub fn leaf_vouch(pen: &Pen, f: &LeafVouchFacts<'_>) -> Result<BlindDraft, Error> {
    let bad = |why: String| Error::InvalidArgument(format!("mls:leaf_vouch: {why}"));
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
        (t("suite"), Value::Uint(LEAF_VOUCH_SUITE)),
        (t("leaves"), Value::Array(Vec::new())),
        (t("valid_from"), Value::Uint(f.valid_from_ms)),
        (t("valid_until"), Value::Uint(f.valid_until_ms)),
        (t("asserted_at"), Value::Uint(f.asserted_at_ms)),
    ];
    if let Some(voice) = f.voice.value() {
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
        .map(|(k, room)| leaf_vouch_entry_value(k, room))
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
/// 2.4.1.1): a `withdraws` of the vouch `vouch` (its row id), authored by the
/// vouch's member, whose placement (`cohort_scope` and the room member) names
/// `room`. A vouch for several rooms is placed at `self`; a withdrawal ends it
/// only for the room whose scope it is placed at, which a reader reads from
/// this row alone.
///
/// # Errors
/// `edition2_payload_invalid` where persist's own payload check refuses it.
pub fn leaf_vouch_withdraw(
    pen: &Pen,
    vouch: &Digest32,
    room: MlsRoom<'_>,
    asserted_at_ms: u64,
) -> Result<Draft, Error> {
    let mut m = vec![
        (t("author"), t(&pen.iss)),
        (t("asserted_at"), Value::Uint(asserted_at_ms)),
        (
            t("refs"),
            Refs {
                target: Some(vouch),
                ..Refs::default()
            }
            .value(),
        ),
    ];
    m.extend(room_placement(room.kind, room.group));
    finish(
        pen,
        &pen.iss,
        attestation_type::WITHDRAWS,
        &family(DIM_LEAF_VOUCH)?,
        m,
    )
}
