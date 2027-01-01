//! **The device list as a contact is owed it**: three reads for Edge, the
//! Engine's verbs over [`crate::ask::list_owed`] on the Engine's one backend.

use super::{BackendDispatch, Engine};
use crate::ask::list_owed::{self, ListMissing, ListWaiting, OwedRule};
use crate::ask::person::PersonError;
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
    /// This node's own key reference, `None` for an engine with no composite key.
    async fn own_node_key(&self) -> Option<Key> {
        let local = self.composite_local_signer()?;
        crate::federation::edition2::produce::signer_identity(local)
            .await
            .ok()
            .map(|(_, iss)| iss)
    }

    /// **Owed**: the row ids of `person`'s list that the node `peer` is owed,
    /// ascending by id, always the FULL set (it does not depend on what the
    /// asker holds or lacks, so a later change comes with the old rows).
    /// "Nothing owed" and "person unknown" answer the same empty list, and so does a
    /// node that is neither the person's nor in a family, a room or a community with them
    /// and the peer. v63.12.0: one that is gives what it holds of the list for the rows that
    /// the person signed there (CC 3.3.6.4), so a host can ask it too. v63.3.0: the delivery rule is the
    /// Kernel's (`seat::device_list_owed`, CC 3.3.6.4,
    /// [`list_owed::list_owed_by_the_kernel`]); before, nothing was owed.
    /// [`Engine::list_owed_with`] takes another rule.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn list_owed(&self, person: &Key, peer: &Key) -> Result<Vec<RowId>, PersonError> {
        let Some(me) = self.own_node_key().await else {
            return Ok(Vec::new());
        };
        let mut owed =
            on_backend!(self, b => list_owed::list_owed_by_the_kernel(b, person, peer, &me).await)?
                .owed;
        owed.sort_unstable();
        owed.dedup();
        Ok(owed)
    }

    /// [`Engine::list_owed`] with the delivery rule given. The future is
    /// `Send` wherever the rule is `Sync`, so a host can await it inside an
    /// `#[async_trait]` method.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn list_owed_with<R>(
        &self,
        person: &Key,
        peer: &Key,
        rule: &R,
    ) -> Result<Vec<RowId>, PersonError>
    where
        R: OwedRule + ?Sized,
    {
        let Some(me) = self.own_node_key().await else {
            return Ok(Vec::new());
        };
        let mut owed =
            on_backend!(self, b => list_owed::list_owed(b, person, peer, &me, rule).await)?.owed;
        owed.sort_unstable();
        owed.dedup();
        Ok(owed)
    }

    /// **What of `person`'s list still waits on this node**, and what it
    /// lacks (Server's "still waiting"). `not_giveable` are ids the delivery
    /// rule said can never be given: never reported as lacking.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn list_waiting(
        &self,
        person: &Key,
        not_giveable: &[RowId],
    ) -> Result<ListWaiting, PersonError> {
        on_backend!(self, b => list_owed::list_waiting(b, person, not_giveable).await)
    }

    /// **Missing here**: the persons whose list is missing on this node,
    /// each with the ids lacking (to ask for) and the held rows that wait
    /// (nothing to ask for), over the whole store, no person named. Only
    /// persons this node holds something from are read (a row a device signed
    /// as the person that this node may receive). The answer is kept while
    /// the store's generation stands, so asking every 2 s costs a generation
    /// read when nothing changed.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn lists_missing_here(&self) -> Result<Vec<ListMissing>, PersonError> {
        let Some(me) = self.own_node_key().await else {
            return Ok(Vec::new());
        };
        let gen = self
            .federation_directory()
            .edition2_generation()
            .await
            .ok()
            .flatten()
            .map(|g| g.token);
        if let Some(g) = gen {
            let c = self
                .missing_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((t, v)) = c.as_ref() {
                if *t == g {
                    return Ok(v.clone());
                }
            }
        }
        let v = on_backend!(self, b => list_owed::lists_missing_here(b, &me).await)?;
        if let Some(g) = gen {
            *self
                .missing_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((g, v.clone()));
        }
        Ok(v)
    }

    /// **The mark of this node's person's list**: `None` when this node
    /// belongs to no person, else `(person, mark)`. The mark changes with any
    /// new row of the list or about it, or a new voice on one, and not with
    /// an ordinary post; it never asks the delivery rule.
    ///
    /// # Errors
    /// [`PersonError`].
    pub async fn own_list_mark(&self) -> Result<Option<(Key, [u8; 32])>, PersonError> {
        let Some(me) = self.own_node_key().await else {
            return Ok(None);
        };
        on_backend!(self, b => list_owed::own_list_mark(b, &me).await)
    }
}
