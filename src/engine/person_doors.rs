//! v62.0.3 — **two reads about one person**, for Edge: the Engine's verbs
//! over [`crate::ask::person`], run on the Engine's one backend; v62.5.0 adds
//! whether a node's address may be shown to a peer.

use super::{BackendDispatch, Engine};
use crate::ask::person::{self, PersonDirectory, PersonError, PersonPage};
use crate::federation::edition2::names::RowId;
use crate::present::Key;

macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

impl Engine {
    /// **The row ids held about `identity` that `peer` may receive**: one
    /// page, ascending by row id, at most 256 (`limit` is capped), after
    /// `cursor`. Each row carries its statement ids and feed class;
    /// `next` is the last id of a full page, `None` once the rows are
    /// exhausted; `work` is what the call cost (equal for an unknown identity
    /// and one holding only self-placed rows, for a stranger peer).
    /// Filtered by `ask::audience::may_receive_in`, the one function every
    /// serve path asks.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn person_rows(
        &self,
        identity: &Key,
        peer: &Key,
        limit: usize,
        cursor: Option<&RowId>,
    ) -> Result<PersonPage, PersonError> {
        on_backend!(self, b => person::person_rows(b, identity, peer, limit, cursor).await)
    }

    /// **The person's directory entry**: current key record, live devices
    /// (with occurrence rows and scopes), owned nodes (live bindings only) and
    /// routes (the live occurrences' transport and dial hints).
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn person_directory(&self, identity: &Key) -> Result<PersonDirectory, PersonError> {
        on_backend!(self, b => person::person_directory(b, identity).await)
    }

    /// v62.7.0 — **what `person` owes, and what the caller's own `voices`
    /// owe as inviters**, from the rows held
    /// ([`crate::ask::owed::owed_by`]): one list for every kind of state a
    /// later device or contact must be brought.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn owed_by(
        &self,
        person: &Key,
        voices: &[Key],
    ) -> Result<crate::ask::owed::OwedReading, PersonError> {
        on_backend!(self, b => crate::ask::owed::owed_by(b, person, voices).await)
    }

    /// v62.8.0 — **the content wraps `person` owes** at `self`
    /// ([`crate::ask::owed::owed_rewraps`]): a separate read, for login and
    /// a device's admission, never after every sync.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn owed_rewraps(
        &self,
        person: &Key,
    ) -> Result<crate::ask::owed::OwedReading, PersonError> {
        on_backend!(self, b => crate::ask::owed::owed_rewraps(b, person).await)
    }

    /// **Does `node` answer for `key`, as this store can say?** See
    /// [`crate::ask::person::node_answers_for`] (v62.6.0).
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn node_answers_for(
        &self,
        node: &Key,
        key: &Key,
    ) -> Result<person::NodeAnswersFor, PersonError> {
        on_backend!(self, b => person::node_answers_for(b, node, key).await)
    }

    /// **May `me`'s address be shown to `peer`** (the gate on a direct
    /// link)? `Yes` where `peer` is a node of `me`'s own person, or `me`'s
    /// person addressed a live owner binding to `peer`, or a route row of
    /// `me` names an audience `peer` is in; a public route does not count.
    /// See [`crate::ask::reads::may_show_address`] (v62.5.2).
    ///
    /// # Errors
    /// [`crate::ask::reads::ShowError`].
    pub async fn may_show_address(
        &self,
        me: &Key,
        peer: &Key,
    ) -> Result<crate::ask::audience::MayReceive, crate::ask::reads::ShowError> {
        on_backend!(self, b => {
            let ctx = crate::ask::audience::AudienceContext::load(b).await?;
            crate::ask::reads::may_show_address(b, &ctx, me, peer).await
        })
    }

    /// **May `me`'s ROUTE rows be shown to `peer`?** `Yes` where `peer` may
    /// receive one of `me`'s standing route rows (CC 5.4.6), over a fresh
    /// audience context; see [`crate::ask::reads::may_show_route`]. Not the
    /// gate on a direct link: [`Self::may_show_address`] is.
    ///
    /// # Errors
    /// [`crate::ask::reads::ShowError`].
    pub async fn may_show_route(
        &self,
        me: &Key,
        peer: &Key,
    ) -> Result<crate::ask::audience::MayReceive, crate::ask::reads::ShowError> {
        on_backend!(self, b => {
            let ctx = crate::ask::audience::AudienceContext::load(b).await?;
            crate::ask::reads::may_show_route(b, &ctx, me, peer).await
        })
    }
}
