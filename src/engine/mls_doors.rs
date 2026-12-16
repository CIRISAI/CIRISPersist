//! v62.0.3 (pre12) — **the MLS reads**, for Edge: the Engine's verbs over
//! [`crate::ask::mls`], run on the Engine's one backend. The drafts are
//! [`crate::ask::produce::mls`]'s (pure; Edge signs).

use std::collections::BTreeSet;

use super::{BackendDispatch, Engine};
use crate::ask::mls::{self, LeafVouchAt, MlsError, PresentedVouch, Trees, VouchEnd};
use crate::ask::seats::GroupId32;
use crate::federation::edition2::names::RowId;
use crate::present::k5::mls::{CommitHead, Delta};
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
    /// **The current Commit head of a group** (the Kernel's
    /// `mls::commit_head_from`): `Empty`, `One`, or a `Fork` of undecided
    /// branches; `Waits` on a row not held. `me` is ALL of this node's device
    /// keys, in one call (a joiner node reads from the Welcomes it holds; with
    /// none it reads the plain head). `trees` is the caller's reading of the
    /// MLS group at each Commit ([`Trees`]).
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_commit_head(
        &self,
        room: &GroupId32,
        me: &[Key],
        group: mls::MlsGroup<'_>,
        trees: Trees<'_>,
    ) -> Result<CommitHead<RowId>, MlsError> {
        on_backend!(self, b => mls::commit_head(b, room, me, group, trees).await)
    }

    /// **Whether a Commit stands** (`mls::branch_standing_from`): a call key
    /// is derived only from a standing branch. `me` is ALL of this node's
    /// device keys, in one call.
    ///
    /// # Errors
    /// [`MlsError::Waiting`] on a row not held; [`MlsError`].
    pub async fn mls_branch_standing(
        &self,
        room: &GroupId32,
        me: &[Key],
        commit: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::branch_standing(b, room, me, commit, trees).await)
    }

    /// **The device keys a Commit adds and removes**
    /// (`mls::commit_delta_from`). `me` is ALL of this node's device keys, in
    /// one call.
    ///
    /// # Errors
    /// [`MlsError::Waiting`] on a row not held; [`MlsError`].
    pub async fn mls_commit_delta(
        &self,
        room: &GroupId32,
        me: &[Key],
        commit: &RowId,
        trees: Trees<'_>,
    ) -> Result<Delta<Key>, MlsError> {
        on_backend!(self, b => mls::commit_delta(b, room, me, commit, trees).await)
    }

    /// **The standing Commits that spend a KeyPackage row**
    /// (`mls::key_package_spent_by`); empty is unspent. A spent KeyPackage is
    /// not served ([`crate::ask::audience::may_receive`] answers `No`).
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_key_package_spent_by(
        &self,
        room: &GroupId32,
        package: &RowId,
        trees: Trees<'_>,
    ) -> Result<BTreeSet<RowId>, MlsError> {
        on_backend!(self, b => mls::key_package_spent_by(b, room, package, trees).await)
    }

    /// **Whether a KeyPackage row is spent** (`mls::key_package_spent`).
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_key_package_spent(
        &self,
        room: &GroupId32,
        package: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::key_package_spent(b, room, package, trees).await)
    }

    /// **May a KeyPackage row be served?** The Kernel's
    /// `mls::key_package_served` (CC 5.1 consume-once, CC M12): `false` where a
    /// standing Commit of its room spends it, or where it is `last_resort` and
    /// another KeyPackage of the same device is unspent. A host's serve path
    /// asks this beside [`crate::ask::audience::may_receive`]. With
    /// [`Trees::Unstated`] no Commit stands, so a plain package is `true`: a
    /// keyless node may serve a used package.
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_key_package_servable(
        &self,
        package: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::withheld_package(b, package, trees).await).map(|w| w.is_none())
    }

    /// v62.0.5 (CC M13) — **whether a Welcome counts** (the Kernel's
    /// `mls::welcome_counts`): a Welcome that arrives before its Commit
    /// waits ([`MlsError::Waiting`]). See [`mls::welcome_counts`].
    ///
    /// # Errors
    /// [`MlsError::Waiting`] where the Welcome, its Commit or a row they name
    /// is not held; [`MlsError`].
    pub async fn mls_welcome_counts(
        &self,
        welcome: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::welcome_counts(b, welcome, trees).await)
    }

    /// v62.0.5 (CC M10) — **the voice head an MLS row of `signer` names**
    /// (`refs.also.voice`): the newest head of the signer's self key roster
    /// in which the signer is seated, the computation `consent_refs` makes
    /// (`ask::consent`), so no host assembles it. Pass it as
    /// [`crate::ask::produce::RoomVoice::Roster`] to the `mls:key_package`,
    /// `mls:commit`, `mls:welcome` and `mls:leaf_vouch` drafts. `None` for a
    /// key in no roster (an agent): the row names none, and an agent key speaks
    /// for itself (CC 5.1; [`Engine::mls_row_voice`]). A room key's voice is its voice roster's head
    /// ([`crate::ask::produce::RoomVoice::Private`]).
    ///
    /// # Errors
    /// As [`crate::ask::consent::consent_refs`].
    pub async fn mls_signer_voice(
        &self,
        signer: &Key,
    ) -> Result<Option<RowId>, crate::ask::seats::AskError> {
        Ok(
            crate::ask::consent::consent_refs(self.federation_directory().as_ref(), signer, signer)
                .await?
                .voice,
        )
    }

    /// v63.2.0 (CC 5.1) — **what the signer of an `mls:*` row speaks for at
    /// that row** (the Kernel's `seat::statement_voice_at` over the row's own
    /// causal past). A person's roster key whose row names the roster head
    /// that seats it speaks for that person; an agent key, naming none,
    /// speaks for itself; a roster key whose row names no head speaks for no
    /// party ([`crate::ask::mls_voice::MlsRowVoice::NoParty`]) and the row is
    /// refused. See [`crate::ask::mls_voice::row_voice`].
    ///
    /// # Errors
    /// [`MlsError::Waiting`] where the row or a row its past names is not
    /// held; [`MlsError::NotRow`] for a row that is not an `mls:*` row.
    pub async fn mls_row_voice(
        &self,
        row: &RowId,
    ) -> Result<crate::ask::mls_voice::MlsRowVoice, MlsError> {
        crate::ask::mls_voice::row_voice(self.federation_directory().as_ref(), row).await
    }

    /// v62.0.5 — **the presented vouches of a leaf key in a room, read at the
    /// held row `at`** (CC 5.1, pre17): each with its [`mls::VouchStatus`],
    /// sorted by row id, none picked. A vouch's room is read only from the
    /// presented leaf credentials. See [`mls::leaf_vouches_at`].
    ///
    /// # Errors
    /// [`MlsError::LeafKeyWidth`], [`MlsError::PresentedVouch`],
    /// [`MlsError::Waiting`] (the row named); [`MlsError`].
    pub async fn mls_leaf_vouches(
        &self,
        room: &GroupId32,
        leaf_key: &[u8],
        at: &RowId,
        presented: &[PresentedVouch],
    ) -> Result<Vec<LeafVouchAt>, MlsError> {
        on_backend!(self, b => mls::leaf_vouches_at(b, room, leaf_key, at, presented).await)
    }

    /// v62.0.5 — **the ends of the presented vouches of a room at the held row
    /// `at`**, every leaf in one pass: `Withdrawn` (an admitted withdrawal
    /// placed at the room's scope, in `at`'s causal past) or `Lapsed` (its term
    /// is over at `at`'s instant). See [`mls::mls_vouch_ends`].
    ///
    /// # Errors
    /// As [`Engine::mls_leaf_vouches`].
    pub async fn mls_vouch_ends(
        &self,
        room: &GroupId32,
        at: &RowId,
        presented: &[PresentedVouch],
    ) -> Result<Vec<VouchEnd>, MlsError> {
        on_backend!(self, b => mls::mls_vouch_ends(b, room, at, presented).await)
    }

    /// v62.0.5 — **the ends a Commit not yet placed would stand over**: as
    /// [`Engine::mls_vouch_ends`] for a virtual row naming `parents` at
    /// `at_ms`, through the same fold. See [`mls::mls_vouch_ends_draft`].
    ///
    /// # Errors
    /// As [`Engine::mls_leaf_vouches`]; [`MlsError::Waiting`] where a parent
    /// is not held.
    pub async fn mls_vouch_ends_draft(
        &self,
        room: &GroupId32,
        parents: &[RowId],
        at_ms: i64,
        presented: &[PresentedVouch],
    ) -> Result<Vec<VouchEnd>, MlsError> {
        on_backend!(self, b => mls::mls_vouch_ends_draft(b, room, parents, at_ms, presented).await)
    }
    /// **The withdrawals a committer has yet to cite** (CC 5.1; see
    /// [`mls::uncited_withdrawals`]): the held withdrawals of leaf vouches of
    /// devices in the group's tree or in `adds`, that no Commit this node holds
    /// has cited, oldest first. The tree is read from the Commit graph's tips (a
    /// withdrawn vouch stops a Commit standing); a withdrawal signed by any key but the
    /// vouch's own device ends nothing and is not listed.
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_uncited_withdrawals(
        &self,
        room: &GroupId32,
        adds: &[Key],
        group: mls::MlsGroup<'_>,
        trees: Trees<'_>,
    ) -> Result<Vec<mls::VouchWithdrawal>, MlsError> {
        on_backend!(self, b => mls::uncited_withdrawals(b, room, adds, group, trees).await)
    }

    /// **A device's withdrawal of its leaf vouch** (CC 5.1;
    /// [`crate::ask::produce::mls::leaf_vouch_withdrawal`]), refused while the
    /// device already has one in the room that no Commit has cited.
    ///
    /// # Errors
    /// [`MlsError::WithdrawalUnanswered`] (token `mls_withdrawal_unanswered`)
    /// with the pending withdrawal; [`MlsError::Draft`] where the draft is
    /// refused; [`MlsError`].
    pub async fn mls_leaf_vouch_withdrawal(
        &self,
        pen: &crate::ask::produce::Pen,
        vouch_statement: &[u8],
        room: crate::ask::produce::mls::MlsRoom<'_>,
        asserted_at_ms: u64,
    ) -> Result<crate::federation::edition2::emit::Draft, MlsError> {
        let gid = crate::ask::seats::group_id32(room.group).ok_or(MlsError::NotRow(
            "the room's group id is not a group reference",
        ))?;
        let device: Key = pen.iss.clone();
        let pending = on_backend!(self, b => mls::unanswered_withdrawals(b, &gid, &device).await)?;
        if let Some(first) = pending.first() {
            return Err(MlsError::WithdrawalUnanswered(first.id));
        }
        crate::ask::produce::mls::leaf_vouch_withdrawal(pen, vouch_statement, room, asserted_at_ms)
            .map_err(|e| MlsError::Draft(e.to_string()))
    }

    /// **The starts of this node's device keys** (`mls::welcome_starts`): the
    /// Commits a counting Welcome for one of `me` makes the reader's start.
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_welcome_starts(
        &self,
        room: &GroupId32,
        me: &[Key],
        trees: Trees<'_>,
    ) -> Result<BTreeSet<RowId>, MlsError> {
        on_backend!(self, b => mls::welcome_starts(b, room, me, trees).await)
    }
}
