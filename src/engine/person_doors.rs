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
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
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
    /// later device or contact must be brought. `contacts` are the contacts
    /// the caller accepted, each with the instant it accepted it (POSIX ms):
    /// an acceptance is no signed row, so the caller states it. An empty list
    /// owes no owner binding. A contact the owner ended after that instant
    /// (a withdrawal or the owner's revocation of a binding addressed to it,
    /// on any node of the person) owes none either, until it is accepted
    /// again ([`Self::contact_ends`]).
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn owed_by(
        &self,
        person: &Key,
        voices: &[Key],
        contacts: &[(Key, u64)],
    ) -> Result<crate::ask::owed::OwedReading, PersonError> {
        on_backend!(self, b => crate::ask::owed::owed_by(b, person, voices, contacts).await)
    }

    /// v63.4.0 — **the contacts `person` ended, and when**: each binding of
    /// one of the person's nodes that was addressed to a contact and that its
    /// owner ended, by a withdrawal or by the owner's revocation, with the
    /// instant the ending row states
    /// ([`crate::ask::person::contact_ends`]). A host compares
    /// [`crate::ask::person::ContactEnds::latest`] with the instant it
    /// accepted each contact: a contact ended since is dropped, and nothing
    /// new is signed for it.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn contact_ends(&self, person: &Key) -> Result<person::ContactEnds, PersonError> {
        on_backend!(self, b => person::contact_ends(b, person).await)
    }

    /// (CIRISPersist#1331) — **how a room invitation stands** over
    /// the rows held: open, accepted, declined, contested, withdrawn or
    /// expired, with the rows it rests on ([`crate::ask::replies`]).
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn proposal_reading(
        &self,
        proposal: &RowId,
    ) -> Result<crate::ask::replies::ProposalReading, PersonError> {
        on_backend!(self, b => crate::ask::replies::proposal_reading(b, proposal).await)
    }

    /// **draft a widening** after the signer's duty: refused with
    /// `membership_declined` / `membership_reply_conflict` while this node
    /// holds an unwithdrawn decline by the invitee to the proposal the cited
    /// acceptance answers, or both replies.
    ///
    /// # Errors
    /// [`crate::ask::replies::WideningError`].
    pub async fn widening_draft(
        &self,
        pen: &crate::ask::produce::Pen,
        change: &crate::ask::produce::Change<'_>,
        acceptance: &RowId,
        role: Option<&str>,
        joined_at_ms: u64,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::ask::replies::WideningError> {
        on_backend!(self, b => crate::ask::replies::draft_widening(
            b, pen, change, acceptance, role, joined_at_ms
        ).await)
    }

    /// **cosign a widening** (the further voice over `statement`)
    /// after the same duty.
    ///
    /// # Errors
    /// [`crate::ask::replies::WideningError`].
    pub async fn widening_cosign(
        &self,
        pen: &crate::ask::produce::Pen,
        statement: &[u8],
    ) -> Result<crate::federation::edition2::emit::Draft, crate::ask::replies::WideningError> {
        on_backend!(self, b => crate::ask::replies::cosign_widening(b, pen, statement).await)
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

    /// **Was `key` ever bound?** (kernel 0.6.27 `route::ever_bound`;
    /// CC 5.4.6 item 1.) True where a held binding of the key states a scope
    /// other than `self`, whatever has since ended or replaced it; the key's own
    /// state is not read. Persist adds no rule. The check at a key's first
    /// entry asks this and [`Self::key_linked_bound`]; after, only this.
    ///
    /// # Errors
    /// [`crate::ask::reads::ReadError`].
    pub async fn key_ever_bound(&self, key: &Key) -> Result<bool, crate::ask::reads::ReadError> {
        on_backend!(self, b => crate::ask::reads::key_ever_bound(b, key).await)
    }

    /// **Is `key` linked to a key that was ever bound?** (kernel 0.6.27
    /// `route::linked_bound` over `seat::linked_keys`.) The links are
    /// its owners by an owner binding (live or ended), the keys of a self
    /// roster it is or was seated in, and the keys of its person, followed to
    /// their end. A key that only cosigned a statement is no link.
    ///
    /// # Errors
    /// [`crate::ask::reads::BoundError`].
    pub async fn key_linked_bound(&self, key: &Key) -> Result<bool, crate::ask::reads::BoundError> {
        on_backend!(self, b => crate::ask::reads::key_linked_bound(b, key).await)
    }
}
