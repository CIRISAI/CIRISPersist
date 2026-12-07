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
//! - `key_grant_recipient_not_seat`: `sub` is not a seated voice of the
//!   placement the row states, read at the roster heads the row names
//!   (`refs.head`). At `self` the only voice is the person whose content it
//!   is (the content's `owner`).
//! - `key_grant_key_not_of_voice`: `recipient_key` is not a live key of that
//!   voice in the row's causal past (the Kernel's `seat::person_at` at the
//!   row: the person whose self roster, or the voice whose room-key roster,
//!   has the key live there). A seated key of no roster (an agent, a node) is
//!   its own voice: its one key is itself. The grant CITES the head of the
//!   voice's key roster that seats the key (`refs.also.cites`, the
//!   Constitution's ruling of 2026-12-07), so that head is in its past; a
//!   rostered key cited by no such head is `key_grant_key_not_of_voice`.
//!
//! Grants in the earlier shape (no `recipient_key`) are not read
//! ([`GrantReading::EarlierShape`]): they are re-issued.
//!
//! Who decides what: the Kernel decides who is seated at a head
//! (`seat::members_at`) and whose key a key is at a row (`seat::person_at`);
//! persist compares the row's two names to those answers.

use ciris_verify_core::cde::Value;

use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::layers::Past;
use crate::present::k5::seat::{self as kseat, Obj};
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

fn text<'a>(p: &'a Value, m: &str) -> Option<&'a str> {
    p.get_text(m).and_then(Value::as_text)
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
    let p = match rows::load_row(dir, row).await? {
        Loaded::Row(p) => p,
        _ => return Ok(GrantReading::NotAGrant),
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(GrantReading::NotAGrant);
    };
    if !text(payload, "dimension").is_some_and(|d| d.starts_with("key_grant:")) {
        return Ok(GrantReading::NotAGrant);
    }
    let Some(key) = text(payload, "recipient_key").map(str::to_owned) else {
        return Ok(GrantReading::EarlierShape);
    };
    let voice = p.sub.clone();
    match text(payload, "cohort_scope") {
        Some("self") => self_reading(dir, &p, payload, voice, key).await,
        Some(_) => {
            let group = text(payload, "community_id").or_else(|| text(payload, "family_id"));
            let Some(gid) = group.and_then(seats::group_id32) else {
                return Ok(GrantReading::NotSeat);
            };
            room_reading(dir, &p, &gid, voice, key).await
        }
        None => Ok(GrantReading::NotSeat),
    }
}

/// A grant at `self`: the voice is the person whose content it is.
async fn self_reading<D>(
    dir: &D,
    p: &PRow,
    payload: &Value,
    voice: Key,
    key: Key,
) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if text(payload, "owner") != Some(voice.as_str()) {
        return Ok(GrantReading::NotSeat);
    }
    let (of, speaks_as) = seats::key_voice_at(dir, &key, &p.id).await?;
    Ok(judge(of, speaks_as, voice, key))
}

/// A grant at a room (family or community, identity or private): the voice
/// is seated at the roster heads the row names; the key is the voice's at
/// the row.
async fn room_reading<D>(
    dir: &D,
    p: &PRow,
    gid: &seats::GroupId32,
    voice: Key,
    key: Key,
) -> Result<GrantReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let heads = p.seat.head.clone();
    if heads.is_empty() {
        return Ok(GrantReading::NotSeat);
    }
    let cr = seats::concluded_room_with(dir, gid, vec![p.id]).await?;
    if !cr.presented().rows().iter().any(|r| r.id == p.id) {
        return Err(AskError::Waiting {
            lacks: vec![p.id],
            not_presentable: Vec::new(),
        });
    }
    let room_obj: Obj<RowId, Key> = Obj::Row(cr.room());
    let (seated, of, speaks_as) = cr.ask(|c, spec, law| {
        let Some(x) = c.g.idx(&p.id) else {
            return (false, None, None);
        };
        let anc: Vec<usize> = c
            .cs()
            .iter()
            .copied()
            .filter(|&q| c.g.in_past(q, x))
            .collect();
        let past = Past::new(&c.g, x, &anc);
        let seated =
            kseat::members_at(&past, law, spec, &room_obj, &heads, "member").contains(&voice);
        (
            seated,
            kseat::person_at(c, x, law, spec, &key),
            kseat::author_person_at(c, x, law, spec, &key),
        )
    });
    if !seated {
        return Ok(GrantReading::NotSeat);
    }
    Ok(judge(of, speaks_as, voice, key))
}

/// The key's voice at the row against the row's `sub`: the person or room
/// voice whose roster has it live there (`person_at`); where no roster has it
/// live, the voice it speaks as (`author_person_at`), which is the key itself
/// only for a key of no roster (an agent's, a node's seat) and nothing for a
/// key revoked or evicted in that past.
fn judge(
    of: Option<Obj<RowId, Key>>,
    speaks_as: Option<Key>,
    voice: Key,
    key: Key,
) -> GrantReading {
    let ok = match of {
        Some(Obj::Key(v)) => v == voice,
        Some(_) => false,
        None => key == voice && speaks_as.as_ref() == Some(&key),
    };
    if ok {
        GrantReading::Concludes { voice, key }
    } else {
        GrantReading::KeyNotOfVoice
    }
}
