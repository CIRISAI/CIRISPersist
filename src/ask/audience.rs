//! May a peer be served a row? The NARROW first read.
//!
//! The transport must not send a row to a peer unless the rule crate says
//! the peer may be served it. This read answers YES only where the crate
//! places the row at COMMONS (`audience::Placement::Commons`, audience
//! `Everyone`); every other answer of the crate is `Undecided` here. It never
//! answers yes by a rule of persist's, and there is deliberately NO `No`
//! variant: a "no" for a room row needs the room's roster, which this read
//! does not take.
//!
//! The row is presented through [`crate::present::audience`] and placed by
//! `audience::place` over the crate's own `FAMILIES` table, and the crate's
//! value is returned unchanged by [`placement_of`].
//!
//! The closures `place` takes (roster, persons, joins) are EMPTY here. For a
//! commons placement `place` returns before it reads any of them (the crate:
//! `Placement::Commons => return Placed::Placed(placement, Audience::Everyone)`
//! ahead of the match that reads the roster), so they cannot change a
//! `Yes`. For any other placement the audience they would have produced is
//! WRONG (an empty roster), so [`placement_of`]'s value for a non-commons row
//! must not be read for its audience; [`may_receive`] never does.
//!
//! The context the presentation takes ([`AudCtx`]) is what this read cannot
//! resolve from the row itself: a room's founding row (`room_of_group`), the
//! scope of the row a `follows` family follows, a custody report's content
//! row, a stream head's stream. None is invented: a row that names a room is
//! [`AudienceError::RoomUnresolved`], and the other three are absent, so a
//! `follows` row with no scope of its own has an empty scope and the crate
//! refuses it (`ScopeUnknown`), which is `Undecided` here.
//!
//! A SIGNED OBJECT (a genesis bundle) is not a row and has no placement cell.
//! No ruling read states that a bundle may be served to anyone
//! (`CALLER_DUTIES.md`: "the accord set" is OWED and not built, and says what
//! a stranger must be handed, not that the bundle is public;
//! `KERNEL_ANSWERS_SEAT.md` sections 15 to 17 read no serving rule), so
//! [`may_receive`] answers `Undecided { why: "no rule read for a signed
//! object" }`. NEEDS A RULE.

use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::audience::{derive, AudCtx};
use crate::present::content::ContentError;
use crate::present::k5::audience::{place, Audience, Joins, PersonsOf, Placed, Placement};
use crate::present::{Id, Key};
use std::collections::BTreeSet;

/// Why a placement could not be read.
#[derive(Debug, thiserror::Error)]
pub enum AudienceError {
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(rows::Error),
    /// The row is not held, or held and not presentable yet (a voice is
    /// missing): it waits on these rows.
    #[error("waiting on {lacks:?}")]
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
    /// The row is a signed object (a genesis bundle), not a row: it has no
    /// placement.
    #[error("row {0:?} is a signed object, not a row")]
    SignedObject(RowId),
    /// The row names a room (a group id) this read does not resolve to a
    /// founding row.
    #[error("row {row:?} names room {room:?}, which this read does not resolve")]
    RoomUnresolved {
        /// The row.
        row: RowId,
        /// The group id it names.
        room: String,
    },
}

impl From<rows::Error> for AudienceError {
    fn from(e: rows::Error) -> Self {
        AudienceError::Gather(e)
    }
}

/// The crate's placement of one held row, unchanged (`audience::place` over
/// `FAMILIES`). A refused or undecided placement is the crate's value, not an
/// error. See the module doc for the closures: do not read the AUDIENCE of a
/// placement other than commons from this value.
///
/// # Errors
/// [`AudienceError::Waiting`] for a row not held or not yet presentable;
/// [`AudienceError::SignedObject`]; [`AudienceError::RoomUnresolved`];
/// [`AudienceError::Gather`].
pub async fn placement_of<D>(dir: &D, row: &RowId) -> Result<Placed<Key>, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let mut p = match rows::load_row(dir, row).await? {
        Loaded::Row(p) => *p,
        Loaded::Absent | Loaded::NotPresentable { .. } => {
            return Err(AudienceError::Waiting { lacks: vec![*row] })
        }
        Loaded::Object { .. } => return Err(AudienceError::SignedObject(*row)),
    };
    let no_room = |_: &str| -> Option<Id> { None };
    let ctx = AudCtx {
        room_of_group: &no_room,
        placed_scope: None,
        // `place` does not read it (it is read by `carried`).
        concluded: false,
        evidence: None,
        stream: None,
    };
    derive(&mut p, &ctx).map_err(|e| match e {
        ContentError::RoomUnresolved(room) => AudienceError::RoomUnresolved { row: *row, room },
    })?;
    let roster = |_: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let voice = |_: &Key| -> Option<Key> { None };
    let keys = |_: &Key| -> BTreeSet<Key> { BTreeSet::new() };
    let person = PersonsOf {
        voice: &voice,
        keys: &keys,
    };
    let history = |_: &Id| None;
    let at_head = |_: &Id, _: &Id| -> BTreeSet<Key> { BTreeSet::new() };
    let joins = Joins {
        history: &history,
        at_head: &at_head,
    };
    Ok(place(&p, &roster, &person, &joins))
}

/// The answer of [`may_receive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayReceive {
    /// The crate places the row at commons, for everyone.
    Yes,
    /// This read does not answer: the crate placed the row elsewhere,
    /// refused or left it undecided, or the row cannot be read here. There is
    /// no `No` in this version.
    Undecided {
        /// Why.
        why: &'static str,
    },
    /// The row is not held, or not yet presentable: it waits on these rows.
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
}

/// Why a non-commons placement is not answered.
pub const ONLY_COMMONS: &str = "only commons-placed rows are answered by this read";
/// Why a signed object is not answered.
pub const NO_RULE_FOR_OBJECT: &str = "no rule read for a signed object";
/// Why a row naming a room is not answered.
pub const ROOM_NOT_RESOLVED: &str = "the row names a room this read does not resolve";

/// May `peer` be served `row`? `Yes` iff the crate places the row at
/// `Placement::Commons` with `Audience::Everyone`. `peer` is accepted and
/// UNUSED in this version: a commons row is for everyone, and nothing else is
/// answered.
///
/// # Errors
/// [`AudienceError::Gather`] only; every other case is a [`MayReceive`].
pub async fn may_receive<D>(dir: &D, row: &RowId, peer: &Key) -> Result<MayReceive, AudienceError>
where
    D: FederationDirectory + ?Sized,
{
    let _ = peer;
    Ok(match placement_of(dir, row).await {
        Ok(Placed::Placed(Placement::Commons, Audience::Everyone)) => MayReceive::Yes,
        Ok(_) => MayReceive::Undecided { why: ONLY_COMMONS },
        Err(AudienceError::Waiting { lacks }) => MayReceive::Waiting { lacks },
        Err(AudienceError::SignedObject(_)) => MayReceive::Undecided {
            why: NO_RULE_FOR_OBJECT,
        },
        Err(AudienceError::RoomUnresolved { .. }) => MayReceive::Undecided {
            why: ROOM_NOT_RESOLVED,
        },
        Err(e @ AudienceError::Gather(_)) => return Err(e),
    })
}
