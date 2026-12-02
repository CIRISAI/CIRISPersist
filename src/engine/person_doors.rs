//! v62.0.3 — **two reads about one person**, for Edge: the Engine's verbs
//! over [`crate::ask::person`], run on the Engine's one backend.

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
}
