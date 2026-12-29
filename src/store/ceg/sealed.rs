//! What is sealed, and the keys it is sealed under: the content master, the keys of rooms and streams, the grants of a
//! key to a device, the seals of private words.
#![allow(unused_variables)] // until the last "not yet" here has gone
use ceg_store::types::Space;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::blobs::facts::{
    encode, get, hash, is_there, key, or_passed_over, sha_at, under, Batch, Sha, ONLY,
};
use super::lost::{Absence, KEM, MASTER};
use super::{not_yet, spaces, CegBackend, CegStore};
use crate::federation::at_rest_cascade::{
    ContentMasterRow, PERSIST_SELF_RECIPIENT, WRAP_ALGORITHM_CONTENT_MASTER, WRAP_ALGORITHM_V2,
};
use crate::federation::BlobError;

/// The key of one blob, wrapped for one recipient. The text is kept as it came: nothing here opens it.
#[derive(Serialize, Deserialize)]
struct Grant {
    to: String,
    algorithm: String,
    wrapped: String,
    scope: String,
    row: Option<String>,
    made: String,
}

/// The seal of a private word.
#[derive(Serialize, Deserialize)]
struct Seal {
    /// Where the sealed bytes are, in hex.
    at: String,
    row: String,
    made: String,
}

/// The key of `BLOB_GRANT`. It is made nowhere else.
pub(super) fn grant_key(at_rest: &Sha, recipient: &str) -> Vec<u8> {
    key(&[at_rest, &hash(recipient)])
}

fn grant_of(store: &CegStore, at_rest: &Sha, recipient: &str) -> ceg_store::Result<Option<Grant>> {
    get(store, spaces::BLOB_GRANT, &grant_key(at_rest, recipient))
}

fn seal_at(seal: &Seal) -> ceg_store::Result<Sha> {
    let bytes = hex::decode(&seal.at).unwrap_or_default();
    sha_at(&bytes, 0)
}

/// The key that seals content on this device.
///
/// **The software kind lies in plain in the store's file, as it does in SQLite's.** What holds it in memory here is wiped
/// afterwards, but for the copy the store makes while it writes.
#[derive(Serialize, Deserialize)]
struct Master {
    kind: String,
    #[serde(with = "wiped")]
    key: Option<Zeroizing<String>>,
    descriptor: String,
    made: String,
}

/// A text that is wiped when it goes, read without a copy of it.
mod wiped {
    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};
    use zeroize::Zeroizing;

    type Text = Option<Zeroizing<String>>;

    pub fn serialize<S: Serializer>(text: &Text, to: S) -> Result<S::Ok, S::Error> {
        text.as_ref().map(|t| t.as_str()).serialize(to)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Text, D::Error> {
        Ok(Option::<String>::deserialize(from)?.map(Zeroizing::new))
    }
}

/// **What to do when the content key was lost, or the key pair with it: make new ones.** Without them this device seals
/// nothing more. What was sealed under the old ones is not opened by it, and not harmed. `false`: an error in place of a new
/// key, until somebody has judged.
const NEW_KEYS_AFTER_A_LOSS: bool = true;

/// With this name in [`super::for_tests::ForTests::fails`] a test turns the switch.
#[cfg(feature = "ceg-under-test")]
const NEW_KEYS: &str = "new keys after a loss";

impl CegBackend {
    /// A file that is keyed from the content master did not open. Where this device made itself a new master that is why, and the
    /// words of `said` would send a person to look elsewhere.
    #[cfg(feature = "encrypted-kv")]
    pub(crate) fn why_not_opened(
        &self,
        said: crate::encrypted_kv::KVError,
    ) -> crate::encrypted_kv::KVError {
        use crate::encrypted_kv::KVError;
        let keyed = matches!(
            said,
            KVError::WrongPassphrase | KVError::HardwareCustodyUnavailable(_)
        );
        let new = self.news().new_keys;
        match new.iter().rev().find(|k| k.what == MASTER) {
            Some(new) if keyed => KVError::ContentMasterMadeAnew {
                made: new.made,
                remedy: "Bring the old master back (CegBackend::bring_back_content_master), or have the device added to its \
                         rooms again with a new file",
                source: Box::new(said),
            },
            _ => said,
        }
    }

    /// Whether a key may be made because `what` is not there.
    fn may_make(&self, what: &str) -> Result<(), BlobError> {
        #[allow(unused_mut)] // a test turns it
        let mut may = NEW_KEYS_AFTER_A_LOSS;
        #[cfg(feature = "ceg-under-test")]
        {
            may &= self.for_tests().may_run::<BlobError>(NEW_KEYS).is_ok();
        }
        if may || self.absence().sure() {
            return Ok(());
        }
        Err(BlobError::Backend(format!(
            "{what} was lost, and no new one is made until somebody has judged"
        )))
    }

    /// **Bring back a lost content key**, from a copy that was kept of
    /// [`crate::federation::BlobStorage::load_or_init_content_master_row`]. It goes to its old place and opens what was
    /// sealed under it. If a new key was made meanwhile **the new one still counts**, and the answer is `false`.
    ///
    /// # Errors
    /// - No key was lost here, or another one is in that place.
    /// - The key pair that is held was not sealed under this key: it is another store's, or not the key it is taken for.
    /// - What the store says.
    pub async fn bring_back_content_master(
        &self,
        row: &ContentMasterRow,
    ) -> Result<bool, BlobError> {
        let refused =
            |why: &str| BlobError::InvalidArgument(format!("bring_back_content_master: {why}"));
        let key = crate::federation::at_rest_cascade::resolve_persisted_content_master_cached(
            &row.key_kind,
            row.master_key_b64.as_ref().map(|b64| b64.as_str()),
        )
        .await
        .map_err(|_| refused("this row gives no key"))?;
        let key = Zeroizing::new(key);
        let back = Master {
            kind: row.key_kind.clone(),
            key: row.master_key_b64.clone(),
            descriptor: row.descriptor.clone(),
            made: crate::host::clock::now().to_rfc3339(),
        };
        let absence = self.absence();
        self.statements("bring_back_content_master", move |s| {
            let (store, _alone) = (s.store, s.lock());
            match store.fact(spaces::CONTENT_MASTER, ONLY) {
                // one that cannot be read is as good as lost
                Err(ceg_store::Error::Damaged { .. }) => {}
                Err(e) => return Err(e.into()),
                Ok(None) if !absence.sure() => {}
                Ok(None) => return Err(refused("no key was lost here").into()),
                Ok(Some(held)) => {
                    let held: Master = super::blobs::facts::decode(&Zeroizing::new(held))?;
                    if (held.kind, held.key) != (back.kind, back.key) {
                        return Err(refused("another key is in its place").into());
                    }
                    return Ok(made_here(store, spaces::CONTENT_MASTER)?.len() == 1);
                }
            }
            let pair: Option<Kem> = get(store, spaces::CONTENT_KEM, ONLY)?;
            if pair.is_some_and(|pair| !opens(&key, &pair)) {
                return Err(refused("the key pair was not sealed under this key").into());
            }
            let value = Zeroizing::new(encode(&back)?);
            store.change(&[ceg_store::log::Change {
                space: spaces::CONTENT_MASTER,
                key: ONLY,
                value: Some(&value),
            }])?;
            absence.old_key_is_back(MASTER);
            Ok(made_here(store, spaces::CONTENT_MASTER)?.len() == 1)
        })
        .await
    }

    /// Somebody sent sealed content and it did not open. **Where a new key pair was made after a loss** that may be because it
    /// was sealed for the old one: the host has not signed the row that states the new one, or the sender does not hold it
    /// yet. It is counted by a name of its own.
    pub(crate) async fn note_not_opened(&self, kept: &crate::ask::content_grants::KeepSealed) {
        use crate::ask::content_grants::KeepSealed;
        let absence = self.absence();
        let the_wrap = matches!(kept, KeepSealed::NotOpened(why) if why.starts_with("wrap"));
        if !the_wrap || absence.sure() {
            return;
        }
        let pair = self.store("note_not_opened", |store| {
            Ok::<_, super::Failed<BlobError>>(made_here(store, spaces::CONTENT_KEM)?.pop())
        });
        if pair.await.is_ok_and(|at| at.is_some_and(|at| at != ONLY)) {
            absence.may_lack("content sealed for the lost key pair");
        }
    }
}

/// The keys of the records of a key that this device made for itself, the newest last. There is one, [`ONLY`], unless
/// records were lost: then a new one has a key of its own ([`key_for_a_new_one`]), and nothing is written over the old one.
fn made_here(store: &CegStore, space: Space) -> ceg_store::Result<Vec<Vec<u8>>> {
    under(store, space, ONLY)
}

/// Where the record of a new key goes. After a loss: behind the number of the newest statement, which no lost fact and no
/// clock takes back, so that the newest is the last. And the time, so that two never meet at one place: one that was lost may be
/// restored beside the one that was made for it.
fn key_for_a_new_one(
    store: &CegStore,
    absence: &Absence,
    now: DateTime<Utc>,
) -> ceg_store::Result<Vec<u8>> {
    if absence.sure() {
        return Ok(ONLY.to_vec());
    }
    let newest = store.newest()?.map_or(0, |held| held.number);
    let made = now.timestamp_millis();
    Ok(key(&[ONLY, &newest.to_be_bytes(), &made.to_be_bytes()]))
}

/// Tell the host of the keys that were made for lost ones, before anybody has the store.
pub(super) fn at_open(store: &CegStore, absence: &Absence) -> ceg_store::Result<()> {
    for (what, space) in [(MASTER, spaces::CONTENT_MASTER), (KEM, spaces::CONTENT_KEM)] {
        let keys = made_here(store, space)?;
        let old_is_there = keys.iter().any(|k| k == ONLY);
        for k in keys {
            let made = k.get(ONLY.len() + 8..).unwrap_or_default().try_into();
            let made = made.map(i64::from_be_bytes);
            if let Some(made) = made.ok().and_then(DateTime::from_timestamp_millis) {
                absence.new_key(what, made, old_is_there);
            }
        }
    }
    Ok(())
}

/// The content key in use, the newest.
fn master_of(store: &CegStore) -> ceg_store::Result<Option<ContentMasterRow>> {
    let Some(newest) = made_here(store, spaces::CONTENT_MASTER)?.pop() else {
        return Ok(None);
    };
    let Some(value) = store.fact(spaces::CONTENT_MASTER, &newest)? else {
        return Ok(None);
    };
    let row: Master = super::blobs::facts::decode(&Zeroizing::new(value))?;
    Ok(Some(ContentMasterRow {
        key_kind: row.kind,
        master_key_b64: row.key,
        descriptor: row.descriptor,
    }))
}

/// For the tests of the root that follows the content key.
#[cfg(test)]
impl CegBackend {
    /// Write the row of the content key, as an older program or another custody left it.
    pub(crate) async fn seed_content_master(
        &self,
        kind: &str,
        key: Option<String>,
        descriptor: String,
    ) {
        let row = Master {
            kind: kind.to_owned(),
            key: key.map(Zeroizing::new),
            descriptor,
            made: String::new(),
        };
        let value = super::blobs::facts::encode(&row).unwrap();
        let put = self.store("seed_content_master", move |store| {
            Ok(store.change(&[ceg_store::log::Change {
                space: spaces::CONTENT_MASTER,
                key: ONLY,
                value: Some(&value),
            }])?)
        });
        let put: Result<(), crate::store::Error> = put.await;
        put.unwrap();
    }

    /// Its kind, where there is one. Nothing is made.
    pub(crate) async fn content_master_kind_if_there(&self) -> Option<String> {
        let row: Result<_, crate::store::Error> = self
            .store("content_master_kind_if_there", |store| {
                Ok(master_of(store)?)
            })
            .await;
        row.unwrap().map(|row| row.key_kind)
    }
}

/// The key pair that others wrap a content key for. The private halves are sealed under the content key.
#[derive(Serialize, Deserialize)]
struct Kem {
    x25519: String,
    ml_kem_768: String,
    x25519_sealed: String,
    ml_kem_768_sealed: String,
    made: String,
}

/// Can the private halves of this pair be opened with this content key?
fn opens(master: &[u8; 32], kem: &Kem) -> bool {
    use crate::federation::identity_aggregate::unseal_content_kem_private;
    [&kem.x25519_sealed, &kem.ml_kem_768_sealed]
        .iter()
        .all(|half| {
            unseal_content_kem_private(master, half)
                .map(Zeroizing::new)
                .is_ok()
        })
}

/// The key pair in use, the newest. After a loss the content key may be a new one, and a pair that it does not open is of no
/// use: then there is none.
fn pair_of(
    store: &CegStore,
    absence: &Absence,
    master: &[u8; 32],
) -> ceg_store::Result<Option<Kem>> {
    for k in made_here(store, spaces::CONTENT_KEM)?.iter().rev() {
        let Some(pair) = get::<Kem>(store, spaces::CONTENT_KEM, k)? else {
            continue;
        };
        if absence.sure() || opens(master, &pair) {
            return Ok(Some(pair));
        }
    }
    Ok(None)
}

/// SQLite's table takes no other.
fn check_algorithm(function: &str, algorithm: &str) -> Result<(), BlobError> {
    if [WRAP_ALGORITHM_V2, WRAP_ALGORITHM_CONTENT_MASTER].contains(&algorithm) {
        return Ok(());
    }
    Err(BlobError::Backend(format!(
        "{function}: an unknown wrap_algorithm"
    )))
}

impl CegBackend {
    /// The key pair, made if there is none, and the content key its private halves are sealed under.
    async fn kem(&self) -> Result<(Kem, Zeroizing<[u8; 32]>), BlobError> {
        use crate::federation::identity_aggregate::{
            mint_content_kem_keypair, seal_content_kem_private,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        const NAME: &str = "load_or_init_content_kem_identity";
        let master = Zeroizing::new(self.load_or_init_content_master().await?);
        let (key, absence) = (master.clone(), self.absence());
        let held = self
            .store(NAME, move |store| {
                Ok::<_, super::Failed<BlobError>>(pair_of(store, &absence, &key)?)
            })
            .await?;
        if let Some(held) = held {
            return Ok((held, master));
        }
        self.may_make("the content KEM identity")?;
        let now = crate::host::clock::now();
        let (x_private, x_public, ml_private, ml_public) = mint_content_kem_keypair()?;
        let (x_private, ml_private) = (Zeroizing::new(x_private), Zeroizing::new(ml_private));
        let fresh = Kem {
            x25519: B64.encode(x_public),
            ml_kem_768: B64.encode(&ml_public),
            x25519_sealed: seal_content_kem_private(&master, &x_private[..])?,
            ml_kem_768_sealed: seal_content_kem_private(&master, &ml_private[..])?,
            made: now.to_rfc3339(),
        };
        let (key, absence) = (master.clone(), self.absence());
        let kem = self
            .statements(NAME, move |s| {
                let (store, _alone) = (s.store, s.lock());
                // another call may have made one meanwhile, and that one counts
                if let Some(held) = pair_of(store, &absence, &key)? {
                    return Ok(held);
                }
                let at = key_for_a_new_one(store, &absence, now)?;
                let mut batch = Batch::default();
                batch.put(spaces::CONTENT_KEM, at, encode(&fresh)?);
                batch.write(store)?;
                if !absence.sure() {
                    let old = is_there(store, spaces::CONTENT_KEM, ONLY)?;
                    absence.new_key(KEM, now, old);
                }
                absence.may_lack("the content KEM identity");
                Ok::<_, super::Failed<BlobError>>(fresh)
            })
            .await?;
        Ok((kem, master))
    }
}

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn put_disclosure_seal(
        &self,
        digest: &[u8; 32],
        at_rest_sha256: &[u8; 32],
        row_id: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::Error> {
        let (digest, at) = (*digest, *at_rest_sha256);
        let made = crate::host::clock::now().to_rfc3339();
        let grant = Grant {
            to: PERSIST_SELF_RECIPIENT.to_owned(),
            algorithm: WRAP_ALGORITHM_CONTENT_MASTER.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: None,
            made: made.clone(),
        };
        let mut seal = Seal {
            at: hex::encode(at),
            row: row_id.to_owned(),
            made,
        };
        self.statements("put_disclosure_seal", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            // what is there stays, each for itself
            let grant_key = grant_key(&at, PERSIST_SELF_RECIPIENT);
            if !is_there(store, spaces::BLOB_GRANT, &grant_key)? {
                batch.put(spaces::BLOB_GRANT, grant_key, encode(&grant)?);
            }
            // a seal gives way only where its sealed bytes are gone (v63.8.0)
            let held: Option<Seal> = get(store, spaces::SEAL, &digest)?;
            let old = held.as_ref().map(seal_at).transpose()?;
            let stands = match &old {
                Some(old) => super::blobs::is_held(store, old)?,
                None => false,
            };
            if !stands {
                if let Some((old, held)) = old.zip(held) {
                    batch.delete(spaces::SEAL_AT, key(&[&old, &digest]));
                    seal.made = held.made;
                }
                let back = key(&[&at, &digest]);
                batch.put(spaces::SEAL_AT, back, seal.row.clone().into_bytes());
                batch.put(spaces::SEAL, digest.to_vec(), encode(&seal)?);
            }
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        let (digest, absence) = (*digest, self.absence());
        self.store("disclosure_seal_of", move |store| {
            let seal: Option<Seal> = get(store, spaces::SEAL, &digest)?;
            if seal.is_none() {
                absence.may_lack("disclosure_seal_of");
            }
            Ok(seal.map(|s| seal_at(&s)).transpose()?)
        })
        .await
    }

    pub(crate) async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        let at = *at_rest_sha256;
        let absence = self.absence();
        self.store("disclosure_seal_rows_at", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks. A damaged one is an error here
            absence.may_lack("disclosure_seal_rows_at");
            let mut rows = vec![];
            for k in under(store, spaces::SEAL_AT, &at)? {
                let Some(row) = store.fact(spaces::SEAL_AT, &k)? else {
                    continue;
                };
                let row = String::from_utf8(row)
                    .map_err(|_| ceg_store::Error::Invalid("the row of a seal"))?;
                rows.push(row);
            }
            rows.sort_unstable();
            Ok(rows)
        })
        .await
    }

    pub(crate) async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        let absence = self.absence();
        self.store("list_disclosure_seals", move |store| {
            absence.may_lack("list_disclosure_seals");
            let mut seals = vec![];
            for k in under(store, spaces::SEAL, &[])? {
                let seal = get::<Seal>(store, spaces::SEAL, &k);
                if let Some(seal) = or_passed_over(seal)? {
                    seals.push((sha_at(&k, 0)?, seal_at(&seal)?, seal.row));
                }
            }
            seals.sort_unstable_by(|a, b| (&a.2, &a.0).cmp(&(&b.2, &b.0)));
            Ok(seals)
        })
        .await
    }

    // BlobStorage

    pub(crate) async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        check_algorithm("put_at_rest_grant", wrap_algorithm)?;
        let at = grant_key(at_rest_sha256, recipient_key_id);
        let grant = Grant {
            to: recipient_key_id.to_owned(),
            algorithm: wrap_algorithm.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: None,
            made: crate::host::clock::now().to_rfc3339(),
        };
        self.statements("put_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // the one that is there stays
            if is_there(store, spaces::BLOB_GRANT, &at)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.put(spaces::BLOB_GRANT, at, encode(&grant)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn replace_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
        grant_row: Option<&str>,
    ) -> Result<(), crate::federation::BlobError> {
        check_algorithm("replace_at_rest_grant", wrap_algorithm)?;
        let at = *at_rest_sha256;
        let mut grant = Grant {
            to: recipient_key_id.to_owned(),
            algorithm: wrap_algorithm.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: grant_row.map(str::to_owned),
            made: crate::host::clock::now().to_rfc3339(),
        };
        self.statements("replace_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            if let Some(held) = grant_of(store, &at, &grant.to)? {
                grant.made = held.made;
            }
            let mut batch = Batch::default();
            let at = grant_key(&at, &grant.to);
            batch.put(spaces::BLOB_GRANT, at, encode(&grant)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let absence = self.absence();
        self.store("get_at_rest_grant_row", move |store| {
            let grant = grant_of(store, &at, &to)?;
            if grant.is_none() {
                absence.may_lack("get_at_rest_grant_row");
            }
            Ok(grant.map(|g| (g.algorithm, g.wrapped, g.row)))
        })
        .await
    }

    pub(crate) async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let (wrapped, row) = (wrapped_dek.to_owned(), grant_row.to_owned());
        self.statements("stamp_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let held = grant_of(store, &at, &to)?;
            let Some(mut grant) = held.filter(|g| g.wrapped == wrapped && g.row.is_none()) else {
                return Ok(false);
            };
            grant.row = Some(row);
            let mut batch = Batch::default();
            batch.put(spaces::BLOB_GRANT, grant_key(&at, &to), encode(&grant)?);
            batch.write(store)?;
            Ok(true)
        })
        .await
    }

    pub(crate) async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let absence = self.absence();
        self.store("get_at_rest_grant", move |store| {
            let grant = grant_of(store, &at, &to)?;
            if grant.is_none() {
                absence.may_lack("get_at_rest_grant");
            }
            Ok(grant.map(|g| (g.algorithm, g.wrapped)))
        })
        .await
    }

    pub(crate) async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let at = *at_rest_sha256;
        let absence = self.absence();
        self.store("list_at_rest_grant_recipients", move |store| {
            absence.may_lack("list_at_rest_grant_recipients");
            let mut to = vec![];
            for k in under(store, spaces::BLOB_GRANT, &at)? {
                let grant = get::<Grant>(store, spaces::BLOB_GRANT, &k);
                to.extend(or_passed_over(grant)?.map(|g| g.to));
            }
            to.retain(|to| to != PERSIST_SELF_RECIPIENT);
            to.sort_unstable();
            Ok(to)
        })
        .await
    }

    pub(crate) async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_dirty")
    }

    pub(crate) async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_watermark")
    }

    pub(crate) async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_list_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("blob_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("blob_key_grant_watermark")
    }

    pub(crate) async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("blob_mark_key_grant_emitted")
    }

    pub(crate) async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("blob_list_key_grant_dirty")
    }

    pub(crate) async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_put")
    }

    pub(crate) async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        not_yet("key_grant_pending_list")
    }

    pub(crate) async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_delete")
    }

    pub(crate) async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("list_at_rest_grants")
    }

    pub(crate) async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_current_epoch")
    }

    pub(crate) async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_bump_epoch")
    }

    pub(crate) async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_put_self_retention")
    }

    pub(crate) async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("community_dek_get_self_retention")
    }

    pub(crate) async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_minted_at")
    }

    pub(crate) async fn community_dek_put_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grant")
    }

    pub(crate) async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grants")
    }

    pub(crate) async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_recipients")
    }

    pub(crate) async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        not_yet("stream_key_state")
    }

    pub(crate) async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list")
    }

    pub(crate) async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        not_yet("stream_dek_insert")
    }

    pub(crate) async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("stream_dek_evict_room_chunks")
    }

    pub(crate) async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_close")
    }

    pub(crate) async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("stream_dek_put_grants")
    }

    pub(crate) async fn stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("stream_dek_grants")
    }

    pub(crate) async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        not_yet("stream_dek_grants_for_recipient")
    }

    pub(crate) async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("stream_dek_key_grant_watermark")
    }

    pub(crate) async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_key_grant_dirty")
    }

    pub(crate) async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_for_recipients")
    }

    pub(crate) async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("community_dek_member_grants_for_epoch")
    }

    pub(crate) async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_has_member_grant")
    }

    pub(crate) async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_wrap")
    }

    pub(crate) async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_bind_blob_epoch")
    }

    pub(crate) async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        not_yet("community_dek_key_state")
    }

    pub(crate) async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_set_key_state")
    }

    pub(crate) async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_epoch_object_count")
    }

    pub(crate) async fn community_dek_communities(
        &self,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_communities")
    }

    pub(crate) async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        not_yet("community_dek_epochs")
    }

    pub(crate) async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        not_yet("community_dek_blob_binding")
    }

    pub(crate) async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("minter_of_blob")
    }

    pub(crate) async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_minters_granting")
    }

    pub(crate) async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_epochs")
    }

    pub(crate) async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("rebind_stranded_blob_epochs")
    }

    pub(crate) async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        not_yet("list_stranded_blob_epochs")
    }

    pub(crate) async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("rebind_blob_epoch_minter_cas")
    }

    pub(crate) async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_blob_epoch")
    }

    pub(crate) async fn load_or_init_content_master(
        &self,
    ) -> Result<[u8; 32], crate::federation::BlobError> {
        let row = self.load_or_init_content_master_row().await?;
        crate::federation::at_rest_cascade::resolve_persisted_content_master_cached(
            &row.key_kind,
            row.master_key_b64.as_ref().map(|b64| b64.as_str()),
        )
        .await
        .map_err(|e| BlobError::Backend(e.to_string()))
    }

    pub(crate) async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        use crate::federation::at_rest_cascade::{content_master_key, ContentMasterSource};
        use base64::Engine as _;

        // The row that is there wins: whatever was sealed is sealed under it. Only a device that has none is free to
        // take the key of its hardware.
        let held = self
            .store("load_or_init_content_master_row", |store| {
                Ok::<_, super::Failed<BlobError>>(master_of(store)?)
            })
            .await?;
        if let Some(row) = held {
            return Ok(row);
        }
        self.may_make("the content master")?;
        let source = crate::host::rt::dispatch_blocking(|| content_master_key(true)).await;
        let now = crate::host::clock::now();
        let made = now.to_rfc3339();
        let row = match source {
            ContentMasterSource::Hardware { descriptor, .. } => Master {
                kind: "hardware".into(),
                key: None,
                descriptor,
                made,
            },
            ContentMasterSource::SoftwareFallback { reason } => {
                let fresh = Zeroizing::new(
                    ciris_crypto::random::bytes(32)
                        .map_err(|e| BlobError::Backend(format!("content-master rng: {e}")))?,
                );
                let b64 = base64::engine::general_purpose::STANDARD.encode(&*fresh);
                Master {
                    kind: "software".into(),
                    key: Some(Zeroizing::new(b64)),
                    descriptor: format!("software content-at-rest master ({reason})"),
                    made,
                }
            }
        };
        let absence = self.absence();
        self.statements("load_or_init_content_master_row", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // another call may have made one meanwhile, and that one counts
            if master_of(store)?.is_none() {
                let value = Zeroizing::new(encode(&row)?);
                store.change(&[ceg_store::log::Change {
                    space: spaces::CONTENT_MASTER,
                    key: &key_for_a_new_one(store, &absence, now)?,
                    value: Some(&value),
                }])?;
                if !absence.sure() {
                    absence.new_key(MASTER, now, false);
                }
                absence.may_lack("the content master");
            }
            master_of(store)?.ok_or_else(|| {
                BlobError::Backend("the content master is not there after it was written".into())
                    .into()
            })
        })
        .await
    }

    pub(crate) async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        let (kem, _) = self.kem().await?;
        Ok(crate::federation::identity_aggregate::ContentKemIdentity {
            x25519_pubkey_b64: kem.x25519,
            ml_kem_768_pubkey_b64: kem.ml_kem_768,
        })
    }

    pub(crate) async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        use crate::federation::identity_aggregate::{
            unseal_content_kem_private, ContentKemPrivate,
        };
        use base64::Engine as _;

        let wrong =
            |what: &str| BlobError::Backend(format!("load_content_kem_private_halves: {what}"));
        let (kem, master) = self.kem().await?;
        let x = Zeroizing::new(unseal_content_kem_private(&master, &kem.x25519_sealed)?);
        Ok(ContentKemPrivate {
            x25519_priv: x[..]
                .try_into()
                .map_err(|_| wrong("the x25519 private half is not 32 bytes"))?,
            ml_kem_768_priv: unseal_content_kem_private(&master, &kem.ml_kem_768_sealed)?,
            ml_kem_768_pub: base64::engine::general_purpose::STANDARD
                .decode(&kem.ml_kem_768)
                .map_err(|_| wrong("ml-kem pubkey base64"))?,
        })
    }

    // BlobFloorStore

    pub(crate) async fn store_stream_dek(
        &self,
        record: &crate::federation::StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        not_yet("store_stream_dek")
    }

    pub(crate) async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("store_stream_dek_grants")
    }
}
