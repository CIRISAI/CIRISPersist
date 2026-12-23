//! `key_grant::KeyGrantRow` for [`PRow`] (Kernel 0.9.0; CC 3.3.2). Lane KEYS.
//!
//! The facts that name a room resolve a group id text to the room's founding
//! row, so the ask layer fills [`GrantView`] on the rows it presents; nothing
//! is decided here.

use super::k5::key_grant::{Axis, GrantFacts, KeyGrantRow};
use super::k5::seat::Obj;
use super::{Id, Key, PRow};

/// What a key grant, or a row that sealed content, states.
#[derive(Clone, Debug)]
pub struct GrantView {
    /// The axis; `None` on a row that is no key grant.
    pub axis: Option<Axis>,
    /// `recipient_key`.
    pub recipient_key: Option<Key>,
    /// `owner`.
    pub owner: Option<Obj<Id, Key>>,
    /// The room the grant is placed in; `None` at `self`.
    pub room: Option<Obj<Id, Key>>,
    /// `minter`.
    pub minter: Option<Key>,
    /// `epoch`.
    pub epoch: u64,
    /// `at_rest_sha256`.
    pub at_rest: Option<[u8; 32]>,
    /// `refs.also.cites`.
    pub cites: Vec<Id>,
    /// The digest the row sealed.
    pub seals: Option<[u8; 32]>,
}

impl KeyGrantRow for PRow {
    type Digest = [u8; 32];

    fn grant(&self) -> Option<GrantFacts<'_, Self>> {
        let g = self.grant.as_deref()?;
        Some(GrantFacts {
            axis: g.axis?,
            sub: Some(&self.sub),
            recipient_key: g.recipient_key.as_ref(),
            owner: g.owner.as_ref(),
            room: g.room.as_ref(),
            minter: g.minter.as_ref(),
            epoch: g.epoch,
            at_rest: g.at_rest.as_ref(),
            cites: &g.cites,
        })
    }

    fn seals(&self) -> Option<&[u8; 32]> {
        self.grant.as_deref()?.seals.as_ref()
    }
}
