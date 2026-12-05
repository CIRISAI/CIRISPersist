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
    /// `mls::commit_head`): `Empty`, `One`, or a `Fork` of undecided
    /// branches; `Waits` on a row not held. `trees` is the caller's reading
    /// of the MLS group at each Commit ([`Trees`]).
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_commit_head(
        &self,
        room: &GroupId32,
        group: mls::MlsGroup<'_>,
        trees: Trees<'_>,
    ) -> Result<CommitHead<RowId>, MlsError> {
        on_backend!(self, b => mls::commit_head(b, room, group, trees).await)
    }

    /// **Whether a Commit stands** (`mls::branch_standing`): a call key is
    /// derived only from a standing branch.
    ///
    /// # Errors
    /// [`MlsError::Waiting`] on a row not held; [`MlsError`].
    pub async fn mls_branch_standing(
        &self,
        room: &GroupId32,
        commit: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::branch_standing(b, room, commit, trees).await)
    }

    /// **The device keys a Commit adds and removes** (`mls::commit_delta`).
    ///
    /// # Errors
    /// [`MlsError::Waiting`] on a row not held; [`MlsError`].
    pub async fn mls_commit_delta(
        &self,
        room: &GroupId32,
        commit: &RowId,
        trees: Trees<'_>,
    ) -> Result<Delta<Key>, MlsError> {
        on_backend!(self, b => mls::commit_delta(b, room, commit, trees).await)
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

    /// **May a KeyPackage row be served?** `false` where a standing Commit of
    /// its room spends it (CC 5.1, consume-once), read over the caller's MLS
    /// state. A host's serve path asks this beside
    /// [`crate::ask::audience::may_receive`]. With [`Trees::Unstated`] no
    /// Commit stands, so it is always `true`: a keyless node may serve a used
    /// package.
    ///
    /// # Errors
    /// [`MlsError`].
    pub async fn mls_key_package_servable(
        &self,
        package: &RowId,
        trees: Trees<'_>,
    ) -> Result<bool, MlsError> {
        on_backend!(self, b => mls::spent_package_withheld(b, package, trees).await)
            .map(|w| w.is_none())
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
}
