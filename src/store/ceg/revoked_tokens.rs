//! The service tokens a host revoked (feature `cirislens_service_token_revocation`). On SQLite it is a table of its own.
//!
//! It answers as SQLite does (`service_token_revocation/sqlite.rs`): the first record of a token stays, and the three texts
//! must not be empty. **A key holds a hash, never the text**: the token's hash goes into the key as SHA-256, and the record is
//! the value. A write is one change of facts under the one writer's lock.
use chrono::SubsecRound as _;

use super::blobs::facts::{encode, every, get, hash, or_unreadable, Batch};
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
        // as SQLite keeps it: in microseconds, cut
        revocation.revoked_at = revocation.revoked_at.trunc_subsecs(6);
        self.statements("record_revocation", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = hash(&revocation.token_hash);
            // the first record stays; one that cannot be read is written anew
            let held = or_unreadable(get::<RevokedServiceToken>(
                store,
                spaces::REVOKED_TOKEN,
                &at,
            ))?;
            if held.is_some() {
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
        // the lock keeps the list to one instant
        self.statements("list_revocations", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let revoked = every(store, spaces::REVOKED_TOKEN)?;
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
