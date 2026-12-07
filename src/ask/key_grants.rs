//! v62.3.0 (CIRISPersist#1323; CIRISConstitution#262, CC rc23 3.3.2,
//! 4.4.3.16, 4.4.3.22) — **a key grant is addressed to a VOICE**: does a
//! held `key_grant:{axis}:v1` row conclude?
//!
//! One row per recipient KEY. Its `sub` is the voice (the person where a
//! roster seats identity keys; in a private room the seated room voice), and
//! `recipient_key` (an identity-ref, REQUIRED on every axis, refused at the
//! door without it) names the one key of that voice the wrap is made to. Two
//! readings void a grant; each reads the roster, so each is a void under CC
//! 2.7.3 (the row concludes nothing), never a door refusal:
//!
//! - `key_grant_recipient_not_seat`: `sub` is not on the room's roster at the
//!   heads the row names (`refs.head`; the Kernel's `seat::members_at_row`,
//!   read off the PRESENTED row, whose seat facts a bare `load_row` lacks).
//!   At `self` the only voice is the person whose content it is (`owner`).
//! - `key_grant_key_not_of_voice`: `recipient_key` is not a live key of that
//!   voice in the row's causal past (the Kernel's `seat::person_at` at the
//!   row: the person whose self roster, or the voice whose room-key roster,
//!   has the key live there; [`seats::key_of_voice_at`]). A seated key of no
//!   roster (an agent, a node) is its own voice: its one key is itself. The
//!   grant CITES the heads of the voice's key roster (`refs.also.cites`, the
//!   Constitution's ruling of 2026-12-07; read them with
//!   [`seats::wrap_set_to`]), so the key's seating is in its past; a rostered
//!   key cited by no such head is `key_grant_key_not_of_voice`.
//!
//! Grants in the earlier shape (no `recipient_key`) are not read
//! ([`GrantReading::EarlierShape`]): they are re-issued.
//!
//! Who decides what: the Kernel decides who is seated at a row's heads
//! (`seat::members_at_row`) and whose key a key is at a row
//! (`seat::person_at`, `seat::author_person_at`); persist compares the row's
//! two names to those answers.

use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::seat::{self as kseat, Obj};
use crate::present::k5::Wait;
use crate::present::kind::text_of;
use crate::present::{Key, PRow};

/// The void token of a grant whose `sub` is not a seated voice.
pub const KEY_GRANT_RECIPIENT_NOT_SEAT: &str = "key_grant_recipient_not_seat";

/// The void token of a grant whose `recipient_key` is not a live key of its
/// voice.
pub const KEY_GRANT_KEY_NOT_OF_VOICE: &str = "key_grant_key_not_of_voice";

/// What a held key-grant row is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantReading {
    /// The row concludes: `voice` is a seated voice of its placement and
    /// `key` a live key of it in the row's past. The wrap is to `key`.
    Concludes {
        /// The row's `sub`.
        voice: Key,
        /// The row's `recipient_key`.
        key: Key,
    },
    /// `key_grant_recipient_not_seat`: concludes nothing.
    NotSeat,
    /// `key_grant_key_not_of_voice`: concludes nothing.
    KeyNotOfVoice,
    /// A grant of the earlier shape (no `recipient_key`): not read.
    EarlierShape,
    /// Not a held key-grant row.
    NotAGrant,
}

impl GrantReading {
    /// The void token, where the reading is a void.
    #[must_use]
    pub fn void_token(&self) -> Option<&'static str> {
        match self {
            Self::NotSeat => Some(KEY_GRANT_RECIPIENT_NOT_SEAT),
            Self::KeyNotOfVoice => Some(KEY_GRANT_KEY_NOT_OF_VOICE),
            _ => None,
        }
    }
}

/// **Does the held key-grant row `row` conclude?** ([`GrantReading`]).
///
/// # Errors
/// [`AskError`]: a wait on rows not held (the room, the rosters, the row's
/// past), or a room the Kernel does not answer for.
pub async fn grant_reading<D>(dir: &D, row: &RowId) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match rows::load_row(dir, row).await? {
        Loaded::Row(p) => grant_reading_of(dir, &p).await,
        _ => Ok(GrantReading::NotAGrant),
    }
}

/// [`grant_reading`] of a row already loaded.
///
/// # Errors
/// As [`grant_reading`].
pub async fn grant_reading_of<D>(dir: &D, p: &PRow) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = p.payload.as_ref() else {
        return Ok(GrantReading::NotAGrant);
    };
    if !text_of(payload, "dimension").is_some_and(|d| d.starts_with("key_grant:")) {
        return Ok(GrantReading::NotAGrant);
    }
    let Some(key) = text_of(payload, "recipient_key").map(str::to_owned) else {
        return Ok(GrantReading::EarlierShape);
    };
    let voice = p.sub.clone();
    let ok = match text_of(payload, "cohort_scope") {
        // At `self` the one voice is the person whose content or stream it is.
        Some("self") => {
            if text_of(payload, "owner") != Some(voice.as_str()) {
                return Ok(GrantReading::NotSeat);
            }
            seats::key_of_voice_at_row(dir, &key, &voice, &p.id).await?
        }
        Some(_) => {
            let group = text_of(payload, "community_id").or_else(|| text_of(payload, "family_id"));
            let Some(gid) = group.and_then(seats::group_id32) else {
                return Ok(GrantReading::NotSeat);
            };
            match room_reading(dir, p.id, &gid, &voice, &key).await? {
                None => return Ok(GrantReading::NotSeat),
                Some(ok) => ok,
            }
        }
        None => return Ok(GrantReading::NotSeat),
    };
    Ok(if ok {
        GrantReading::Concludes { voice, key }
    } else {
        GrantReading::KeyNotOfVoice
    })
}

/// A grant at a room (family or community, identity or private): `None` where
/// the voice is not on the room's roster at the heads the row names (the
/// Kernel's `seat::members_at_row`), else whether the key is the voice's in
/// the row's past ([`seats::key_of_voice_at`]).
async fn room_reading<D>(
    dir: &D,
    id: RowId,
    gid: &seats::GroupId32,
    voice: &Key,
    key: &Key,
) -> Result<Option<bool>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = seats::concluded_room_with(dir, gid, vec![id]).await?;
    let room: Obj<RowId, Key> = Obj::Row(cr.room());
    let read = cr.ask(|c, spec, law| {
        let seated = kseat::members_at_row(c, law, spec, &id, &room)?;
        let x = c.g.idx(&id).ok_or(Wait(id))?;
        Ok(seated
            .contains(voice)
            .then(|| seats::key_of_voice_at(c, x, law, spec, key, voice)))
    });
    read.map_err(|w: Wait<RowId>| AskError::Waiting {
        lacks: vec![w.0],
        not_presentable: Vec::new(),
    })
}
