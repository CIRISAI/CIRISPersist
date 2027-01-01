//! v62.8.0 — the Engine's doors over [`crate::ask::claim_build`]: the build a
//! claim's signer ran, and the rows a read route serves for a claim.

use super::{BackendDispatch, Engine};
use crate::ask::claim_build::{self, ClaimBuild, ClaimRead};
use crate::ask::root::RootError;
use crate::federation::edition2::names::RowId;

impl Engine {
    /// **What build did the signer of `claim` run?** From the signer's
    /// occurrence row in the claim's causal past, with the build's standing
    /// as of that registration and at this node's head, never merged
    /// ([`claim_build::build_of_claim`]).
    ///
    /// # Errors
    /// [`RootError`]: a read failure, never a verdict.
    pub async fn build_of_claim(&self, claim: &RowId) -> Result<ClaimBuild, RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => claim_build::build_of_claim(b.as_ref(), claim).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => claim_build::build_of_claim(b.as_ref(), claim).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => claim_build::build_of_claim(b.as_ref(), claim).await,
        }
    }

    /// **The rows a read route serves for `claim`**, with the standing of each
    /// build manifest row among them ([`claim_build::read_from_claim`]).
    ///
    /// # Errors
    /// [`RootError`]: a read failure, or the claim not held.
    pub async fn read_from_claim(&self, claim: &RowId) -> Result<ClaimRead, RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => claim_build::read_from_claim(b.as_ref(), claim).await,
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(b) => claim_build::read_from_claim(b.as_ref(), claim).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => claim_build::read_from_claim(b.as_ref(), claim).await,
        }
    }
}
