//! The service tokens a host revoked (feature `cirislens_service_token_revocation`). On SQLite it is a table of its own.
//!
//! It answers as SQLite does (`service_token_revocation/sqlite.rs`): the first record of a token stays, and the three texts
//! must not be empty. **A key holds a hash, never the text**: the token's hash goes into the key as SHA-256, and the record is
//! the value. A write is one change of facts under the one writer's lock.
use chrono::SubsecRound as _;

use super::blobs::facts::{encode, every, get, hash, is_there, Batch};
use super::{spaces, CegBackend};
use crate::service_token_revocation::{Error, RevokedServiceToken, ServiceTokenRevocationService};

impl ServiceTokenRevocationService for CegBackend {
    async fn record_revocation(&self, revocation: RevokedServiceToken) -> Result<(), Error> {
        for (name, value) in [
            ("token_hash", &revocation.token_hash),
            ("revoked_by", &revocation.revoked_by),
            ("reason", &revocation.reason),
        ] {
            if value.is_empty() {
                return Err(Error::InvalidArgument(format!("{name} required")));
            }
        }
        let mut revocation = revocation;
        // as SQLite keeps it: in microseconds
        revocation.revoked_at = revocation.revoked_at.round_subsecs(6);
        self.statements("record_revocation", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = hash(&revocation.token_hash);
            // the first record stays
            if is_there(store, spaces::REVOKED_TOKEN, &at)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.put(spaces::REVOKED_TOKEN, at.to_vec(), encode(&revocation)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn list_revocations(&self) -> Result<Vec<RevokedServiceToken>, Error> {
        let absence = self.absence();
        self.store("list_revocations", move |store| {
            let (revoked, passed_over) = every(store, spaces::REVOKED_TOKEN)?;
            if passed_over {
                absence.left_out("list_revocations");
            }
            absence.may_lack("list_revocations");
            Ok(revoked)
        })
        .await
    }

    async fn check_revocation(
        &self,
        token_hash: &str,
    ) -> Result<Option<RevokedServiceToken>, Error> {
        if token_hash.is_empty() {
            return Err(Error::InvalidArgument("token_hash required".into()));
        }
        let (token, absence) = (token_hash.to_owned(), self.absence());
        self.store("check_revocation", move |store| {
            let found = get(store, spaces::REVOKED_TOKEN, &hash(&token))?;
            if found.is_none() {
                absence.may_lack("check_revocation");
            }
            Ok(found)
        })
        .await
    }
}
