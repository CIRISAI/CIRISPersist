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

/// The `key_grant:{axis}` family id, as rows are stored under it.
pub(crate) fn grant_family() -> Option<&'static str> {
    static F: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    F.get_or_init(|| crate::federation::edition2::emit::family_of_dimension("key_grant:epoch:v1"))
        .as_deref()
}

/// **The grants to `voice` that conclude** (CC rc23 3.3.2): every held
/// `key_grant:*` row whose `sub` is `voice` (the indexed read by family and
/// `sub`), kept where [`grant_reading_of`] reads `Concludes`, as `(row, the
/// key the wrap is made to)`. A node installs the ones whose key is its own.
/// A row whose reading waits is left out (it is not yet a grant).
///
/// # Errors
/// A row read, or a reading that fails other than by waiting.
pub async fn concluded_grants_to<D>(dir: &D, voice: &Key) -> Result<Vec<(RowId, Key)>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(concluded_grants_to_waiting(dir, voice).await?.held)
}

/// What [`concluded_grants_to_waiting`] found (v62.8.0).
#[derive(Clone, Debug, Default)]
pub struct GrantsHeld {
    /// The concluding grants, `(row, the key the wrap is made to)`.
    pub held: Vec<(RowId, Key)>,
    /// Rows whose reading waits: not yet a grant, and not absent either.
    pub waiting: Vec<RowId>,
    /// Rows the Kernel could not judge (rivals, undecided, ...), with a
    /// token: the fold went on without them.
    pub failed: Vec<(RowId, &'static str)>,
}

/// The token a per-row judgement error is reported under.
#[must_use]
pub fn failure_token(e: &AskError) -> &'static str {
    match e {
        AskError::Rivals(_) => "rivals",
        AskError::Undecided { .. } | AskError::UndecidedAt { .. } => "undecided",
        AskError::Present { .. } => "present",
        AskError::NoRoom => "no_room",
        AskError::Law(_) => "law",
        AskError::Gather(g) => rows_failure_token(g),
        _ => "error",
    }
}

/// The token a per-row gather error is reported under.
#[must_use]
pub fn rows_failure_token(e: &rows::Error) -> &'static str {
    match e {
        rows::Error::Undecodable { .. } => "undecodable",
        rows::Error::NotARowStatement => "not_a_row",
        rows::Error::LaneLimit { .. } => "lane_limit",
        rows::Error::PastLimit { .. } => "past_limit",
        _ => "error",
    }
}

/// Whether the error is a STORAGE failure (a directory read) rather than a judgement about one row or room.
#[must_use]
pub fn is_storage_failure(e: &AskError) -> bool {
    matches!(
        e,
        AskError::Directory(_) | AskError::Gather(rows::Error::Directory(_))
    )
}

/// [`concluded_grants_to`], and the rows whose reading waits or fails
/// (v62.8.0): a grant that waits is not yet a grant, and is not absent
/// either. Only a storage failure is an error.
///
/// # Errors
/// A row read, or a storage failure.
pub async fn concluded_grants_to_waiting<D>(dir: &D, voice: &Key) -> Result<GrantsHeld, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = GrantsHeld::default();
    let Some(family) = grant_family() else {
        return Ok(out);
    };
    for id in rows::rows_about_in_family(dir, family, voice).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        match grant_reading_of(dir, &p).await {
            Ok(GrantReading::Concludes { key, .. }) => out.held.push((id, key)),
            Ok(_) => {}
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                out.waiting.push(id);
                out.waiting.extend(lacks);
                out.waiting
                    .extend(not_presentable.into_iter().map(|(i, _)| i));
            }
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(e) => out.failed.push((id, failure_token(&e))),
        }
    }
    Ok(out)
}

/// **The keys a mint has not reached** (CC 4.4.3.22: a mint reached key K
/// exactly when a row of the mint names K in `recipient_key`; only rows that
/// conclude count). The room's wrap set as grants state it
/// ([`seats::ConcludedRoom::wrap_to`]) less every key a concluding
/// `key_grant:epoch:v1` row of `(community, minter, epoch)` names: the
/// minter's work list, at an admission (the current epoch) and in the sweep
/// that re-grants earlier-shape mints (every live epoch). The mint's rows are
/// one indexed read ([`crate::federation::edition2::store::mint_address`]);
/// a row held before the index is read too, and its members are checked.
///
/// # Errors
/// As [`seats::concluded_room`]; a row read.
pub async fn unreached<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
) -> Result<Vec<seats::WrapTo>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = seats::group_id32(community) else {
        return Ok(Vec::new());
    };
    let wrap = seats::concluded_room(dir, &gid).await?.wrap_to();
    let r = unreached_among(dir, community, minter, epoch, wrap).await?;
    // The earlier answer: a grant that waits reached nothing yet.
    let mut all = r.unreached;
    all.extend(r.pending);
    Ok(all)
}

/// What [`unreached_among`] found.
#[derive(Clone, Debug, Default)]
pub struct MintReading {
    /// The wrap set less every key a concluding row of the mint names and
    /// every key whose grant waits.
    pub unreached: Vec<seats::WrapTo>,
    /// Keys a grant row of the mint names whose reading waits: not reached,
    /// not owed (the minter would wrap them twice).
    pub pending: Vec<seats::WrapTo>,
    /// The rows those readings wait on.
    pub waiting: Vec<RowId>,
    /// Grant rows the Kernel could not judge (rivals, undecided, ...): their
    /// keys are neither reached nor owed.
    pub failed: Vec<(RowId, &'static str)>,
}

/// v62.8.0 — [`unreached`] over a wrap set the caller already folded (one
/// fold of the room per call), reporting the grants whose reading waits.
///
/// # Errors
/// A row read, or a reading that fails other than by waiting.
pub async fn unreached_among<D>(
    dir: &D,
    community: &str,
    minter: &Key,
    epoch: u64,
    wrap: Vec<seats::WrapTo>,
) -> Result<MintReading, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(family) = grant_family() else {
        return Ok(MintReading {
            unreached: wrap,
            ..MintReading::default()
        });
    };
    let address = crate::federation::edition2::store::mint_address(community, minter, epoch);
    let mut reached: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut pending_keys: std::collections::BTreeSet<Key> = std::collections::BTreeSet::new();
    let mut waiting = Vec::new();
    let mut failed = Vec::new();
    for id in rows::rows_at_address(dir, family, &address).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(payload) = p.payload.as_ref() else {
            continue;
        };
        let of_mint = text_of(payload, "community") == Some(community)
            && text_of(payload, "minter") == Some(minter.as_str())
            && payload.get_text("epoch") == Some(&ciris_verify_core::cde::Value::Uint(epoch));
        if !of_mint {
            continue;
        }
        match grant_reading_of(dir, &p).await {
            Ok(GrantReading::Concludes { key, .. }) => {
                reached.insert(key);
            }
            Ok(_) => {}
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => {
                waiting.push(id);
                waiting.extend(lacks);
                waiting.extend(not_presentable.into_iter().map(|(i, _)| i));
                if let Some(k) = text_of(payload, "recipient_key") {
                    pending_keys.insert(k.to_owned());
                }
            }
            Err(e) if is_storage_failure(&e) => return Err(e),
            Err(e) => {
                failed.push((id, failure_token(&e)));
                if let Some(k) = text_of(payload, "recipient_key") {
                    pending_keys.insert(k.to_owned());
                }
            }
        }
    }
    let (mut unreached, mut pending) = (Vec::new(), Vec::new());
    for w in wrap {
        if reached.contains(&w.key) {
            continue;
        }
        if pending_keys.contains(&w.key) {
            pending.push(w);
        } else {
            unreached.push(w);
        }
    }
    Ok(MintReading {
        unreached,
        pending,
        waiting,
        failed,
    })
}
