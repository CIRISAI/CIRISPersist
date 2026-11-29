//! [`PRow`]: one held row, every verified statement over its payload, as the
//! crate's `Row` and `Dated` (`WIRE_MAP.md` sections 1 to 5 and 7.1).

use super::{Id, Key, Ms};
use crate::federation::edition2::names::Name;
use ciris_verify_core::cde::Value;

/// One verified statement over a row's payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PVoice {
    /// The statement id (one voice).
    pub statement_id: [u8; 32],
    /// The signing key (`kid`), as an identity reference.
    pub key: Key,
    /// The CWT `iss`, as written.
    pub iss: String,
    /// The CWT `iat`, seconds, where the statement carries one.
    pub iat: Option<u64>,
    /// The instant THIS node first held the statement, µs (store-local).
    pub first_held_us: Option<i64>,
}

/// One held row as presented to the crate. Built by [`PRow::from_voices`];
/// the per-view facts are filled by each view's `derive`.
#[derive(Clone, Debug)]
pub struct PRow {
    /// The row id (the object id for a signed object that is not a row).
    pub id: Id,
    /// `Row::signer`: the key of the presenting statement (`WIRE_MAP.md`
    /// section 1: on a counted row, the statement of least statement id).
    pub signer: Key,
    /// Every row id and object id the payload names, flattened.
    pub names: Vec<Id>,
    /// The same, with the `refs` member each stands under.
    pub refs: Vec<Name>,
    /// Row type (label -70001).
    pub row_type: String,
    /// Family id (label -70002), as written.
    pub family: String,
    /// The CWT `sub`.
    pub sub: String,
    /// The payload's `author`; `None` on a counted row.
    pub author: Option<String>,
    /// The payload's `asserted_at`, ms.
    pub asserted_at_ms: Ms,
    /// The decoded payload.
    pub payload: Option<Value>,
    /// Every verified statement over the payload, presenting one first.
    pub voices: Vec<PVoice>,
    /// Seat view facts ([`super::seat`]).
    pub seat: super::seat::SeatFacts,
    /// Window view facts ([`super::window`]).
    pub win: super::window::WinFacts,
    /// Key-lane facts ([`super::keys`]).
    pub key: super::keys::KeyFacts,
    /// Content view facts ([`super::content`]).
    pub content: super::content::ContentFacts,
    /// Audience view facts ([`super::audience`]).
    pub aud: super::audience::AudFacts,
    /// Conferral and standing facts ([`super::standing`]).
    pub standing: super::standing::StandingFacts,
}

impl super::k5::Row for PRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn names(&self) -> &[Id] {
        &self.names
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
}

impl super::k5::Dated for PRow {
    type Instant = Ms;
    fn asserted_at(&self) -> Option<Ms> {
        Some(self.asserted_at_ms)
    }
}
