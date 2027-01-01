//! What a host's sign-in keeps of this device: the Wise-Authority certificates (feature `cirislens_wa_cert`). On SQLite they
//! are a table of their own. The revoked service tokens are in `revoked_tokens.rs`.
//!
//! They answer as SQLite does (`wa_cert/sqlite.rs`): what is unique, what an upsert keeps, the parent that has to exist, the
//! limit and the order of a list are the same, and so is the kind of error for what is asked. Where a record cannot be read,
//! a list or a search answers with the error, as SQLite does for a row it cannot read; it never leaves the record out.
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
use serde_json::Value;

use super::blobs::facts::{encode, every, get, hash, is_there, or_unreadable, under, Batch};
use super::{spaces, CegBackend, CegStore};
use crate::wa_cert::{Error, WaCert, WaCertService, WaRole};

/// A certificate as it is kept: the record, and its place in the order the certificates came in. The four JSON columns
/// are kept as their text, as SQLite keeps them, so each comes back as it went in (`null` too) and at any depth that
/// SQLite reads.
#[derive(Serialize, Deserialize)]
pub(super) struct Kept {
    pub(super) seq: u64,
    /// The certificate with its four JSON values taken out.
    pub(super) cert: WaCert,
    pub(super) texts: Texts,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Texts {
    pub(super) oauth_links: Option<String>,
    pub(super) scopes: String,
    pub(super) custom_permissions: Option<String>,
    pub(super) adapter_metadata: Option<String>,
}

impl Kept {
    fn of(seq: u64, whole: &WaCert) -> Result<Self, Error> {
        let text = |v: &Value| {
            serde_json::to_string(v)
                .map_err(|_| Error::InvalidArgument("a JSON value that cannot be written".into()))
        };
        let opt = |v: &Option<Value>| v.as_ref().map(text).transpose();
        let texts = Texts {
            oauth_links: opt(&whole.oauth_links)?,
            scopes: text(&whole.scopes)?,
            custom_permissions: opt(&whole.custom_permissions)?,
            adapter_metadata: opt(&whole.adapter_metadata)?,
        };
        let mut cert = whole.clone();
        cert.oauth_links = None;
        cert.scopes = Value::Null;
        cert.custom_permissions = None;
        cert.adapter_metadata = None;
        let kept = Kept { seq, cert, texts };
        // what is written has to be read again, as SQLite reads what it wrote
        if kept.open().is_none() {
            return Err(Error::InvalidArgument(
                "a JSON value that would not read back".into(),
            ));
        }
        Ok(kept)
    }

    /// The whole certificate; none where a text is not JSON that can be read.
    pub(super) fn open(&self) -> Option<WaCert> {
        let parse = |t: &str| serde_json::from_str::<Value>(t).ok();
        let opt = |t: &Option<String>| match t {
            Some(t) => parse(t).map(Some),
            None => Some(None),
        };
        let mut cert = self.cert.clone();
        cert.oauth_links = opt(&self.texts.oauth_links)?;
        cert.scopes = parse(&self.texts.scopes)?;
        cert.custom_permissions = opt(&self.texts.custom_permissions)?;
        cert.adapter_metadata = opt(&self.texts.adapter_metadata)?;
        Some(cert)
    }

    fn whole(&self) -> Result<WaCert, StoreError> {
        self.open()
            .ok_or(StoreError::Invalid("a fact that cannot be read"))
    }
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

/// An instant as SQLite keeps it: in microseconds, cut.
pub(super) fn micros(at: DateTime<Utc>) -> DateTime<Utc> {
    at.trunc_subsecs(6)
}

fn cert_of(store: &CegStore, wa_id: &str) -> Result<Option<Kept>, StoreError> {
    get(store, spaces::WA_CERT, &hash(wa_id))
}

/// The place after the last one. A record that cannot be read has a place that is not known, and is passed over.
fn next_place(store: &CegStore) -> Result<u64, StoreError> {
    let mut last = 0;
    for key in under(store, spaces::WA_CERT, &[])? {
        let kept = or_unreadable(get::<Kept>(store, spaces::WA_CERT, &key))?;
        last = last.max(kept.map_or(0, |k| k.seq));
    }
    Ok(last + 1)
}

/// Every certificate, in the order of the keys. One that cannot be read is an error.
fn all(store: &CegStore) -> Result<Vec<Kept>, StoreError> {
    every::<Kept>(store, spaces::WA_CERT)
}

/// The id of the certificate that has this kid. An entry of the index that leads to a certificate with another kid
/// counts for nothing. A certificate that cannot be read is taken to have the kid its entry names: the kid stays taken.
/// Where the entry itself cannot be read, the certificates are searched.
fn holder(store: &CegStore, kid: &str) -> Result<Option<String>, StoreError> {
    match store.fact(spaces::WA_CERT_KID, &hash(kid)) {
        Ok(Some(id)) => {
            let id = String::from_utf8_lossy(&id).into_owned();
            match cert_of(store, &id) {
                Ok(Some(k)) => Ok((k.cert.jwt_kid == kid).then_some(id)),
                Ok(None) => Ok(None),
                Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => Ok(Some(id)),
                Err(e) => Err(e),
            }
        }
        Ok(None) => Ok(None),
        Err(StoreError::Damaged { .. }) => {
            for key in under(store, spaces::WA_CERT, &[])? {
                if let Some(k) = or_unreadable(get::<Kept>(store, spaces::WA_CERT, &key))? {
                    if k.cert.jwt_kid == kid {
                        return Ok(Some(k.cert.wa_id));
                    }
                }
            }
            Ok(None)
        }
        Err(e) => Err(e),
    }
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
            // one that cannot be read is written anew
            let held = or_unreadable(get::<Kept>(store, spaces::WA_CERT, &at))?;
            // SQLite meets the unique index of `jwt_kid` first, and the parent after it
            let kid = hash(&cert.jwt_kid);
            if let Some(owner) = holder(store, &cert.jwt_kid)? {
                if owner != cert.wa_id {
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
            let kept = match Kept::of(seq, &cert) {
                Ok(kept) => kept,
                Err(e) => return Err(e.into()),
            };
            batch.put(
                spaces::WA_CERT_KID,
                kid.to_vec(),
                cert.wa_id.clone().into_bytes(),
            );
            batch.put(spaces::WA_CERT, at.to_vec(), encode(&kept)?);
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
            Ok(found.map(|k| k.whole()).transpose()?)
        })
        .await
    }

    async fn get_by_kid(&self, jwt_kid: &str) -> Result<Option<WaCert>, Error> {
        required("jwt_kid", jwt_kid)?;
        let (kid, absence) = (jwt_kid.to_owned(), self.absence());
        // the lock keeps the index and the certificate to one instant
        self.statements("get_by_kid", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let found = match holder(store, &kid)? {
                Some(id) => cert_of(store, &id)?,
                None => None,
            };
            if found.is_none() {
                absence.may_lack("get_by_kid");
            }
            Ok(found.map(|k| k.whole()).transpose()?)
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
        // the lock keeps the list to one instant
        self.statements("get_by_oauth", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // where more than one has the pair, the one that came in first
            let found = all(store)?
                .into_iter()
                .filter(|k| {
                    k.cert.oauth_provider.as_deref() == Some(&provider)
                        && k.cert.oauth_external_id.as_deref() == Some(&external)
                })
                .min_by_key(|k| k.seq);
            if found.is_none() {
                absence.may_lack("get_by_oauth");
            }
            Ok(found.map(|k| k.whole()).transpose()?)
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
        // the lock keeps the list to one instant
        self.statements("list_by_role", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut found = vec![];
            for k in all(store)? {
                if k.cert.role == role && k.cert.active {
                    found.push(k.whole()?);
                }
            }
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
