//! What a host's sign-in keeps of this device: the Wise-Authority certificates (feature `cirislens_wa_cert`). On SQLite they
//! are a table of their own. The revoked service tokens are in `revoked_tokens.rs`.
//!
//! They answer as SQLite does (`wa_cert/sqlite.rs`): what is unique, what an upsert keeps, the parent that has to exist, the
//! limit and the order of a list, and the kind of each error are the same.
//!
//! - **A key holds a hash, never the text.** A certificate's id and a `jwt_kid` go into a key as SHA-256. The record is the value.
//! - **Each write is one change of facts under the one writer's lock**, and what is unique is checked under it. So two writers
//!   cannot both pass the check.
//! - **A certificate has a place in the order the certificates came in** (`seq`). Where two have one OAuth pair, SQLite finds
//!   the earlier row first; so does this.
//! - The directory is small: the search by OAuth pair and the list by role read every certificate.
use std::cmp::Reverse;

use ceg_store::Error as StoreError;
use chrono::{DateTime, SubsecRound as _, Utc};
use serde::{Deserialize, Serialize};

use super::blobs::facts::{encode, every, get, hash, is_there, or_passed_over, under, Batch};
use super::fold::before;
use super::{spaces, CegBackend, CegStore};
use crate::wa_cert::{Error, WaCert, WaCertService, WaRole};

/// A certificate as it is kept: the record, and its place in the order the certificates came in.
#[derive(Serialize, Deserialize)]
struct Kept {
    seq: u64,
    cert: WaCert,
}

fn required(name: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() {
        return Err(Error::InvalidArgument(format!("{name} required")));
    }
    Ok(())
}

fn validate(c: &WaCert) -> Result<(), Error> {
    required("wa_id", &c.wa_id)?;
    required("name", &c.name)?;
    required("pubkey", &c.pubkey)?;
    required("jwt_kid", &c.jwt_kid)
}

/// An instant as SQLite keeps it: in microseconds.
fn micros(at: DateTime<Utc>) -> DateTime<Utc> {
    at.round_subsecs(6)
}

fn cert_of(store: &CegStore, wa_id: &str) -> Result<Option<Kept>, StoreError> {
    get(store, spaces::WA_CERT, &hash(wa_id))
}

/// The place after the last one. A record that is damaged has a place that is not known, and is passed over.
fn next_place(store: &CegStore) -> Result<u64, StoreError> {
    let mut last = 0;
    for key in under(store, spaces::WA_CERT, &[])? {
        let kept = or_passed_over(get::<Kept>(store, spaces::WA_CERT, &key))?;
        last = last.max(kept.map_or(0, |k| k.seq));
    }
    Ok(last + 1)
}

impl WaCertService for CegBackend {
    async fn upsert_wa_cert(&self, cert: WaCert) -> Result<(), Error> {
        validate(&cert)?;
        let mut cert = cert;
        cert.created = micros(cert.created);
        cert.last_login = cert.last_login.map(micros);
        self.statements("upsert_wa_cert", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = hash(&cert.wa_id);
            // a damaged one is written anew
            let held = before(get::<Kept>(store, spaces::WA_CERT, &at))?;
            // SQLite meets the unique index of `jwt_kid` first, and the parent after it
            let kid = hash(&cert.jwt_kid);
            if let Some(owner) = store.fact(spaces::WA_CERT_KID, &kid)? {
                if owner != cert.wa_id.as_bytes() {
                    return Err(Error::Conflict(
                        "upsert_wa_cert UNIQUE: the jwt_kid is another certificate's".into(),
                    )
                    .into());
                }
            }
            if let Some(parent) = &cert.parent_wa_id {
                // a certificate may be its own parent
                if *parent != cert.wa_id && !is_there(store, spaces::WA_CERT, &hash(parent))? {
                    return Err(Error::Conflict(
                        "upsert_wa_cert FK: the parent is not a certificate".into(),
                    )
                    .into());
                }
            }
            let mut batch = Batch::default();
            let seq = match &held {
                Some(held) => {
                    if held.cert.jwt_kid != cert.jwt_kid {
                        batch.delete(spaces::WA_CERT_KID, hash(&held.cert.jwt_kid).to_vec());
                    }
                    // when it was made stays
                    cert.created = held.cert.created;
                    held.seq
                }
                None => next_place(store)?,
            };
            batch.put(
                spaces::WA_CERT_KID,
                kid.to_vec(),
                cert.wa_id.clone().into_bytes(),
            );
            batch.put(spaces::WA_CERT, at.to_vec(), encode(&Kept { seq, cert })?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn get_wa_cert(&self, wa_id: &str) -> Result<Option<WaCert>, Error> {
        required("wa_id", wa_id)?;
        let (id, absence) = (wa_id.to_owned(), self.absence());
        self.store("get_wa_cert", move |store| {
            let found = cert_of(store, &id)?;
            if found.is_none() {
                absence.may_lack("get_wa_cert");
            }
            Ok(found.map(|k| k.cert))
        })
        .await
    }

    async fn get_by_kid(&self, jwt_kid: &str) -> Result<Option<WaCert>, Error> {
        required("jwt_kid", jwt_kid)?;
        let (kid, absence) = (jwt_kid.to_owned(), self.absence());
        self.store("get_by_kid", move |store| {
            let owner = store.fact(spaces::WA_CERT_KID, &hash(&kid))?;
            let found = match owner {
                Some(id) => cert_of(store, &String::from_utf8_lossy(&id))?,
                None => None,
            };
            if found.is_none() {
                absence.may_lack("get_by_kid");
            }
            Ok(found.map(|k| k.cert))
        })
        .await
    }

    async fn get_by_oauth(
        &self,
        oauth_provider: &str,
        oauth_external_id: &str,
    ) -> Result<Option<WaCert>, Error> {
        required("oauth_provider", oauth_provider)?;
        required("oauth_external_id", oauth_external_id)?;
        let (provider, external) = (oauth_provider.to_owned(), oauth_external_id.to_owned());
        let absence = self.absence();
        self.store("get_by_oauth", move |store| {
            let (certs, passed_over) = every::<Kept>(store, spaces::WA_CERT)?;
            if passed_over {
                absence.left_out("get_by_oauth");
            }
            // where more than one has the pair, the one that came in first
            let found = certs
                .into_iter()
                .filter(|k| {
                    k.cert.oauth_provider.as_deref() == Some(&provider)
                        && k.cert.oauth_external_id.as_deref() == Some(&external)
                })
                .min_by_key(|k| k.seq);
            if found.is_none() {
                absence.may_lack("get_by_oauth");
            }
            Ok(found.map(|k| k.cert))
        })
        .await
    }

    async fn list_by_role(&self, role: WaRole, limit: i64) -> Result<Vec<WaCert>, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let absence = self.absence();
        self.store("list_by_role", move |store| {
            let (certs, passed_over) = every::<Kept>(store, spaces::WA_CERT)?;
            if passed_over {
                absence.left_out("list_by_role");
            }
            let mut found: Vec<WaCert> = certs
                .into_iter()
                .map(|k| k.cert)
                .filter(|c| c.role == role && c.active)
                .collect();
            // the newest first, and of two made at one time the greater id
            found.sort_by(|a, b| {
                (Reverse(a.created), Reverse(&a.wa_id))
                    .cmp(&(Reverse(b.created), Reverse(&b.wa_id)))
            });
            found.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
            absence.may_lack("list_by_role");
            Ok(found)
        })
        .await
    }

    async fn set_active(&self, wa_id: &str, active: bool) -> Result<bool, Error> {
        required("wa_id", wa_id)?;
        let id = wa_id.to_owned();
        self.statements("set_active", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut held) = cert_of(store, &id)? else {
                return Ok(false);
            };
            held.cert.active = active;
            let mut batch = Batch::default();
            batch.put(spaces::WA_CERT, hash(&id).to_vec(), encode(&held)?);
            batch.write(store)?;
            Ok(true)
        })
        .await
    }

    async fn update_last_login(
        &self,
        wa_id: &str,
        login_time: DateTime<Utc>,
    ) -> Result<bool, Error> {
        required("wa_id", wa_id)?;
        let (id, at) = (wa_id.to_owned(), micros(login_time));
        self.statements("update_last_login", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut held) = cert_of(store, &id)? else {
                return Ok(false);
            };
            held.cert.last_login = Some(at);
            let mut batch = Batch::default();
            batch.put(spaces::WA_CERT, hash(&id).to_vec(), encode(&held)?);
            batch.write(store)?;
            Ok(true)
        })
        .await
    }
}
