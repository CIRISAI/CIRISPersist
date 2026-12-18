//! The route view: an `identity:occurrence` row (or a row that withdraws one)
//! as the crate's `route::RouteRow` (`WIRE_MAP.md` section 7.14, route,
//! 0.5.2). Lane READS, round 3.
//!
//! The rule is the crate's: `route::in_force` says which of a node key's
//! bindings is in force. This file maps wire members to accessors and
//! decides nothing over more than one row.
//!
//! The recognition of what a row is to a route is [`crate::ask::route`]'s
//! ([`route_of`], [`route_change`]); there is no second recogniser here.
//!
//! ACCESSOR -> WIRE SOURCE
//!
//! - `id`: the row id. `signer`: the presenting statement's key ([`PRow::signer`]).
//! - `voices`: the key of EVERY verified statement on the row
//!   ([`PRow::voices`], identity references).
//! - `of`: `occurrence_key_id` (equal to the CWT `sub`) on an occurrence that
//!   carries `transport_destination` ([`NodeRoute::node_key`]); on an owner
//!   binding the node it binds (the CWT `sub`); `None` on any other row.
//! - `self_scoped`: the stated `cohort_scope` is `self`, on a binding and on
//!   an owner binding (CC 5.4.6: an owner binding at any other scope is the
//!   node's announcement).
//! - `kind`: [`route_change`] over the row: a published occurrence is `Route`,
//!   a `supersedes` that carries a route is `Supersedes(refs.target)`, a
//!   `withdraws` of the occurrence family is `Withdraws(refs.target)`; an
//!   owner binding (a row of the ownership family that is not the withdrawal
//!   of one, [`crate::present::row::is_owner_binding`]) is `OwnerBinding`;
//!   anything else is `Other`.
//! - `names`: every row id the payload names ([`PRow::names`]).
//! - `expired`: payload `valid_until` at or before the instant the CALLER
//!   states ([`PRoute::new`]'s `now_ms`); never the host clock. On a binding
//!   only.
//! - `concludes`: supplied by the caller ([`PRoute::new`]'s `concludes`),
//!   default false: whether a withdrawal signed by a key that is no voice of
//!   its target is admitted and concluded reads other rows (a self-roster
//!   count) and is not decided here.
//!
//! NOT MAPPED: a concluded eviction of the occurrence by the self roster
//! (`identity:occurrence_revocation` naming the binding, `Withdraws(binding)`)
//! is marked GUESSED in `WIRE_MAP.md` 7.14 and `ask::route` does not
//! recognise it; it reads as `Other`.

use super::{Id, Key, Ms, PRow};
use crate::ask::route::{route_change, route_of, NodeRoute, RouteChange, RouteError};
use ciris_kernel5::route::{Kind, RouteRow};

/// What the row is to a route, owning its target.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owned {
    Route,
    Supersedes(Id),
    Withdraws(Id),
    OwnerBinding,
    Other,
}

/// One row, read as the crate's `RouteRow`.
#[derive(Clone, Debug)]
pub struct PRoute {
    row: PRow,
    route: Option<NodeRoute>,
    kind: Owned,
    of: Option<Key>,
    voices: Vec<Key>,
    expired: bool,
    concludes: bool,
    self_scoped: bool,
}

impl PRoute {
    /// Present one row.
    ///
    /// `now_ms`: the instant `expired` is read at, POSIX ms, STATED by the
    /// caller (the store's present for a node-local reading). `concludes`:
    /// the caller says this withdrawal is admitted and concluded (an
    /// eviction landed under the self roster's count, a delegate's); `false`
    /// where it does not say.
    ///
    /// # Errors
    /// [`RouteError`] for an occurrence row that carries a route that does
    /// not read.
    pub fn new(row: PRow, now_ms: Ms, concludes: bool) -> Result<Self, RouteError> {
        let route = route_of(&row)?;
        let kind = match (route.is_some(), route_change(&row)) {
            (true, Some(RouteChange::Published { .. })) => Owned::Route,
            (true, Some(RouteChange::Superseded { previous, .. })) => Owned::Supersedes(previous),
            (_, Some(RouteChange::Withdrawn { target, .. })) => Owned::Withdraws(target),
            (false, None) if crate::present::row::is_owner_binding(&row.row_type, &row.family) => {
                Owned::OwnerBinding
            }
            _ => Owned::Other,
        };
        let owner_binding = kind == Owned::OwnerBinding;
        let of = route
            .as_ref()
            .map(|r| r.node_key.clone())
            .or_else(|| owner_binding.then(|| row.sub.clone()));
        let expired = route
            .as_ref()
            .and_then(|r| r.valid_until_ms)
            .is_some_and(|u| u <= now_ms);
        // kernel 0.6.27 (`RouteRow::self_scoped`): the binding's stated
        // `cohort_scope` is `self`; a row that states none is read at
        // `federation` (as the door reads it), so it announces.
        let self_scoped = (route.is_some() || owner_binding)
            && row
                .payload
                .as_ref()
                .and_then(|p| p.get_text("cohort_scope"))
                .and_then(ciris_verify_core::cde::Value::as_text)
                == Some(crate::federation::types::cohort_scope::SELF);
        let voices = row.voices.iter().map(|v| v.key.clone()).collect();
        Ok(PRoute {
            row,
            route,
            kind,
            of,
            voices,
            expired,
            concludes,
            self_scoped,
        })
    }

    /// The presented row.
    #[must_use]
    pub fn row(&self) -> &PRow {
        &self.row
    }

    /// The route the row states, where it carries one.
    #[must_use]
    pub fn route(&self) -> Option<&NodeRoute> {
        self.route.as_ref()
    }
}

impl RouteRow for PRoute {
    type Id = Id;
    type Key = Key;

    fn id(&self) -> &Id {
        &self.row.id
    }
    fn signer(&self) -> &Key {
        &self.row.signer
    }
    fn voices(&self) -> &[Key] {
        &self.voices
    }
    fn of(&self) -> Option<&Key> {
        self.of.as_ref()
    }
    fn kind(&self) -> Kind<&Id> {
        match &self.kind {
            Owned::Route => Kind::Route,
            Owned::Supersedes(t) => Kind::Supersedes(t),
            Owned::Withdraws(t) => Kind::Withdraws(t),
            Owned::OwnerBinding => Kind::OwnerBinding,
            Owned::Other => Kind::Other,
        }
    }
    fn names(&self) -> &[Id] {
        &self.row.names
    }
    fn expired(&self) -> bool {
        self.expired
    }
    fn concludes(&self) -> bool {
        self.concludes
    }
    fn self_scoped(&self) -> bool {
        self.self_scoped
    }
}
