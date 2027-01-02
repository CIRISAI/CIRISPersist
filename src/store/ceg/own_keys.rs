//! **The two keys a device makes for itself**: the content master, which seals private words and files here, and the pair that
//! others wrap a content key for, whose private halves are sealed under the master.
//!
//! A device that has none makes them at the first need. **Where one was lost or cannot be read, nothing is made: that is the
//! host's decision** (the owner's word, `STEP2.md`). What needs the key gives [`KeyMissing`], an error of its own; everything else
//! goes on. The host puts the old master back ([`CegBackend::bring_back_content_master`]) or orders new keys
//! ([`CegBackend::make_new_content_keys`]), and then what was sealed under the old one stays shut.
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ceg_store::types::Space;
use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::blobs::facts::{decode, encode, get, is_there, key, or_passed_over, under, Batch, ONLY};
use super::lost::{Absence, KEM, MASTER};
use super::sealed::Grant;
use super::{disk_takes_none, spaces, CegBackend, CegStore, Failed};
use crate::federation::at_rest_cascade::{
    content_master_key, resolve_persisted_content_master, resolve_persisted_content_master_cached,
    unwrap_dek_for_persist, wrap_dek_for_persist, ContentMasterRow, ContentMasterSource,
    WRAP_ALGORITHM_CONTENT_MASTER,
};
use crate::federation::identity_aggregate::{
    mint_content_kem_keypair, seal_content_kem_private, unseal_content_kem_private,
    ContentKemIdentity, ContentKemPrivate,
};
use crate::federation::BlobError;

mod wiped {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    type Text = Option<Zeroizing<String>>;

    pub fn serialize<S: Serializer>(text: &Text, to: S) -> Result<S::Ok, S::Error> {
        text.as_ref().map(|t| t.as_str()).serialize(to)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Text, D::Error> {
        Ok(Option::<String>::deserialize(from)?.map(Zeroizing::new))
    }
}

/// The key that seals content on this device.
///
/// **The software kind lies in plain in the store's file, as it does in SQLite's.** What holds it in memory here is wiped
/// afterwards, but for the copy the store makes while it writes.
#[derive(Serialize, Deserialize)]
pub(super) struct Master {
    pub(super) kind: String,
    #[serde(with = "wiped")]
    pub(super) key: Option<Zeroizing<String>>,
    pub(super) descriptor: String,
    pub(super) made: String,
}

impl Master {
    fn row(self) -> ContentMasterRow {
        ContentMasterRow {
            key_kind: self.kind,
            master_key_b64: self.key,
            descriptor: self.descriptor,
        }
    }

    fn of(row: &ContentMasterRow) -> Self {
        Self {
            kind: row.key_kind.clone(),
            key: row.master_key_b64.clone(),
            descriptor: row.descriptor.clone(),
            made: crate::host::clock::now().to_rfc3339(),
        }
    }
}

/// Whether something is under the hardware's seed already, a secret or an older master.
fn seed_is_in_use(store: &CegStore, absence: &Absence) -> Result<bool, StoreError> {
    #[cfg(feature = "secrets")]
    return Ok(super::tables::secrets::no_new_seed(store, absence)?.is_some());
    // without them no seed is reached at all
    #[cfg(not(feature = "secrets"))]
    {
        let _ = (store, absence);
        Ok(false)
    }
}

/// The hardware's, or a drawn one, and the key that it is. **Where the seed is missing and something is under it, none is made
/// beside it**: the master is a drawn one then.
///
/// Ask it under the writers' lock, and write the master before the lock goes: so nothing comes under the seal between the question
/// and the answer. The lock is held while the hardware is asked only here, once in a store's life and once for each order of new keys, and
/// where the secrets go under a sealed key.
fn fresh_master(
    store: &CegStore,
    absence: &Absence,
    now: DateTime<Utc>,
) -> Result<(Master, Zeroizing<[u8; 32]>), Failed<BlobError>> {
    let source = content_master_key(!seed_is_in_use(store, absence)?);
    let made = now.to_rfc3339();
    Ok(match source {
        ContentMasterSource::Hardware { key, descriptor } => {
            let master = Master {
                kind: "hardware".into(),
                key: None,
                descriptor,
                made,
            };
            (master, key)
        }
        ContentMasterSource::SoftwareFallback { reason } => {
            let fresh = Zeroizing::new(
                ciris_crypto::random::bytes(32)
                    .map_err(|e| BlobError::Backend(format!("content-master rng: {e}")))?,
            );
            let key = fresh[..].try_into().map(Zeroizing::new);
            let key =
                key.map_err(|_| BlobError::Backend("content-master rng: not 32 bytes".into()))?;
            let master = Master {
                kind: "software".into(),
                key: Some(Zeroizing::new(B64.encode(&*fresh))),
                descriptor: format!("software content-at-rest master ({reason})"),
                made,
            };
            (master, key)
        }
    })
}

/// The key pair that others wrap a content key for. The private halves are sealed under the content key.
#[derive(Serialize, Deserialize)]
pub(super) struct Pair {
    pub(super) x25519: String,
    pub(super) ml_kem_768: String,
    pub(super) x25519_sealed: String,
    pub(super) ml_kem_768_sealed: String,
    pub(super) made: String,
}

impl Pair {
    fn new(master: &[u8; 32], now: DateTime<Utc>) -> Result<Self, BlobError> {
        let (x_private, x_public, ml_private, ml_public) = mint_content_kem_keypair()?;
        let (x_private, ml_private) = (Zeroizing::new(x_private), Zeroizing::new(ml_private));
        Ok(Self {
            x25519: B64.encode(x_public),
            ml_kem_768: B64.encode(&ml_public),
            x25519_sealed: seal_content_kem_private(master, &x_private[..])?,
            ml_kem_768_sealed: seal_content_kem_private(master, &ml_private[..])?,
            made: now.to_rfc3339(),
        })
    }

    /// Can its private halves be opened with this content key?
    fn opens_under(&self, master: &[u8; 32]) -> bool {
        let halves = [&self.x25519_sealed, &self.ml_kem_768_sealed];
        halves.iter().all(|half| {
            unseal_content_kem_private(master, half)
                .map(Zeroizing::new)
                .is_ok()
        })
    }
}

/// How a key is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HowMissing {
    /// There is no record of one. Facts were lost, and it may have been among them; or this device never had one.
    NotFound,
    /// Its record is there and cannot be read.
    CannotBeRead {
        /// The file in the store's folder.
        file: String,
        /// The record's first byte.
        at: u64,
    },
    /// Only for the pair: there is one, and the content master in use does not open it.
    UnderAnotherMaster,
}

/// **A key that this device made for itself is missing, and what needs it does not go on until the host has decided.**
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("ceg: {what} is missing ({how:?}), and none is made until the host decides: {KEY_REMEDY}")]
pub struct KeyMissing {
    /// `the content master` or `the content KEM identity`.
    pub what: &'static str,
    /// How.
    pub how: HowMissing,
}

/// What the host can do about it.
pub const KEY_REMEDY: &str = "Engine::bring_back_content_master with a copy of the old one, and all is as before; or \
                              Engine::make_new_content_keys, and what was sealed under the old one stays shut until that is back";

impl From<KeyMissing> for BlobError {
    fn from(missing: KeyMissing) -> Self {
        Self::ContentKeyMissing(missing)
    }
}

/// What the store finds when it looks for one.
enum Found<T> {
    Here(T),
    /// This device never made one.
    None,
    Missing(HowMissing),
}

type Looked<T> = ceg_store::Result<Found<T>>;

/// The keys of the records of one of the two, the newest last. There is one, [`ONLY`], unless the host ordered a new one.
fn places(store: &CegStore, space: Space) -> ceg_store::Result<Vec<Vec<u8>>> {
    under(store, space, ONLY)
}

/// Where the record of an ordered key goes: behind the number of the newest statement, which no lost fact and no clock takes back,
/// so that the newest is the last. And the time, so that two never meet at one place: one that was lost may be restored beside the
/// one that was made for it.
fn new_place(store: &CegStore, now: DateTime<Utc>) -> ceg_store::Result<Vec<u8>> {
    let newest = store.newest()?.map_or(0, |held| held.number);
    let made = now.timestamp_millis();
    Ok(key(&[ONLY, &newest.to_be_bytes(), &made.to_be_bytes()]))
}

/// When the record at this place was ordered. `None`: it is the first one, which nobody ordered.
fn ordered_at(place: &[u8]) -> Option<DateTime<Utc>> {
    let made = place.get(ONLY.len() + 8..)?.try_into().ok()?;
    DateTime::from_timestamp_millis(i64::from_be_bytes(made))
}

/// Read a record. **One that cannot be read is read again**: a fault between the disk and here may be gone then.
fn read<T: serde::de::DeserializeOwned>(store: &CegStore, space: Space, place: &[u8]) -> Looked<T> {
    let value = match store.fact(space, place) {
        Err(StoreError::Damaged { .. }) => store.fact(space, place),
        value => value,
    };
    match value {
        Ok(Some(value)) => Ok(Found::Here(decode(&Zeroizing::new(value))?)),
        Ok(None) => Ok(Found::Missing(HowMissing::NotFound)),
        Err(StoreError::Damaged { file, at }) => {
            Ok(Found::Missing(HowMissing::CannotBeRead { file, at }))
        }
        Err(e) => Err(e),
    }
}

/// The content master in use, the newest.
fn master_of(store: &CegStore, absence: &Absence) -> Looked<Master> {
    match places(store, spaces::CONTENT_MASTER)?.pop() {
        Some(newest) => read(store, spaces::CONTENT_MASTER, &newest),
        None if absence.sure() => Ok(Found::None),
        None => Ok(Found::Missing(HowMissing::NotFound)),
    }
}

/// The pair in use: the newest that this master opens. `None` for the master: only whether there is one.
fn pair_of(store: &CegStore, absence: &Absence, master: Option<&[u8; 32]>) -> Looked<Pair> {
    let places = places(store, spaces::CONTENT_KEM)?;
    let masters = self::places(store, spaces::CONTENT_MASTER)?;
    // as on SQLite nobody looks whether it opens, where nothing can have gone wrong
    let untouched = absence.sure() && masters.iter().all(|m| m == ONLY);
    for place in places.iter().rev() {
        match read::<Pair>(store, spaces::CONTENT_KEM, place)? {
            Found::Here(pair) if !untouched && master.is_some_and(|m| !pair.opens_under(m)) => {}
            found => return Ok(found),
        }
    }
    Ok(match places.is_empty() {
        true if untouched => Found::None,
        true => Found::Missing(HowMissing::NotFound),
        false => Found::Missing(HowMissing::UnderAnotherMaster),
    })
}

/// Tell the host of the keys that are missing and of those that were ordered, before anybody has the store.
pub(super) fn at_open(store: &CegStore, absence: &Absence) -> ceg_store::Result<()> {
    if let Found::Missing(how) = master_of(store, absence)? {
        absence.key_missing(KeyMissing { what: MASTER, how });
    }
    if let Found::Missing(how) = pair_of(store, absence, None)? {
        absence.key_missing(KeyMissing { what: KEM, how });
    }
    for (what, space) in [(MASTER, spaces::CONTENT_MASTER), (KEM, spaces::CONTENT_KEM)] {
        let places = places(store, space)?;
        for (n, place) in places.iter().enumerate() {
            if let Some(made) = ordered_at(place) {
                let mut old_is_there = false;
                for older in &places[..n] {
                    old_is_there |= match store.fact(space, older) {
                        Err(StoreError::Damaged { .. }) => false,
                        value => value?.is_some(),
                    };
                }
                absence.new_key(what, made, old_is_there);
            }
        }
    }
    let shut = wrapped_under_older(store)?;
    absence.unfinished(WRAP_ANEW, shut, None);
    if half_named(store)? {
        absence.unfinished(NAMES, 1, Some(NAMES_ENDED_BY.to_owned()));
    }
    Ok(())
}

/// The name in [`super::News::unfinished`] for the keys of words and files that are still wrapped under an older master. It is the door
/// that ends it.
const WRAP_ANEW: &str = "Engine::wrap_anew_from_old_masters";

/// The older masters that are there and can be read, by their places, the newest first.
fn older(store: &CegStore) -> ceg_store::Result<Vec<(Vec<u8>, ContentMasterRow)>> {
    let mut all = places(store, spaces::CONTENT_MASTER)?;
    all.pop();
    let mut older = vec![];
    for place in all.into_iter().rev() {
        if let Found::Here(old) = read::<Master>(store, spaces::CONTENT_MASTER, &place)? {
            older.push((place, old.row()));
        }
    }
    Ok(older)
}

/// Where it is noted that nothing is wrapped under these older masters any more. No place of a master begins so.
fn all_wrapped_under(newest: &[u8]) -> Vec<u8> {
    [&[1], newest].concat()
}

/// How many keys of words and files are wrapped under an older master that is there. It reads every wrapped key, and not once it was
/// noted that none is left.
fn wrapped_under_older(store: &CegStore) -> ceg_store::Result<u64> {
    let older = older(store)?;
    let Some(newest) = places(store, spaces::CONTENT_MASTER)?.pop() else {
        return Ok(0);
    };
    let noted = or_passed_over(store.fact(spaces::CONTENT_MASTER, &all_wrapped_under(&newest)))?;
    let noted = noted.unwrap_or_default();
    let new: Vec<_> = older
        .iter()
        .filter(|(place, _)| !has(&noted, place))
        .collect();
    if new.is_empty() {
        return Ok(0);
    }
    let resolve = |row: &ContentMasterRow| {
        let key = row.master_key_b64.as_ref().map(|b64| b64.as_str());
        let key = resolve_persisted_content_master(&row.key_kind, key);
        key.map(Zeroizing::new).ok()
    };
    let keys: Vec<_> = new.iter().filter_map(|(_, row)| resolve(row)).collect();
    let mut n = 0;
    for at in under(store, spaces::BLOB_GRANT, &[])? {
        let grant = or_passed_over(get::<Grant>(store, spaces::BLOB_GRANT, &at))?;
        let opens = |g: &Grant| {
            let mut keys = keys.iter();
            keys.any(|k| unwrap_dek_for_persist(k, &g.wrapped).is_ok())
        };
        let own = grant.filter(|g| g.algorithm == WRAP_ALGORITHM_CONTENT_MASTER);
        n += u64::from(own.is_some_and(|g| opens(&g)));
    }
    Ok(n)
}

/// The places in the note, each behind its length.
fn has(noted: &[u8], place: &[u8]) -> bool {
    let mut rest = noted;
    while let Some((len, more)) = rest.split_first() {
        let Some((one, more)) = more.split_at_checked((*len).into()) else {
            return false;
        };
        if one == place {
            return true;
        }
        rest = more;
    }
    false
}

/// The name in [`super::News::unfinished`] for a making of all names that was cut.
pub(super) const NAMES: &str = "the names under a content key";
const NAMES_ENDED_BY: &str =
    "Engine::make_new_content_keys, or Engine::bring_back_content_master with a copy of the old one";

/// Is a making of all names under way, or was one cut? Then some names are made with a key that does not count, and none can be told.
pub(super) fn half_named(store: &CegStore) -> ceg_store::Result<bool> {
    is_there(store, spaces::NAMES_UNDER_WAY, ONLY)
}

/// What a read by such a name says then.
pub(super) fn all_named(store: &CegStore) -> ceg_store::Result<Result<(), String>> {
    Ok(match half_named(store)? {
        true => Err(format!(
            "ceg: {NAMES} are half made, and none can be told: {NAMES_ENDED_BY}"
        )),
        false => Ok(()),
    })
}

/// **The graph and the agent's records are found by names with the master in them**, so each gets the name it has under the one that
/// is to count. The caller has the lock, and keeps the master after this.
///
/// Before the first name is made it is noted that this is under way. The caller takes the note away with [`NAMED`] **in the write that
/// keeps the master**, and says [`all_are_named`] then. So where it was cut the note stands, whatever comes of the master.
fn names_under(store: &CegStore, absence: &Absence, master: &[u8; 32]) -> ceg_store::Result<()> {
    let mut some = false;
    for space in [
        spaces::GRAPH_NODES,
        spaces::GRAPH_EDGES,
        spaces::AGENT_NOTES,
    ] {
        some |= !store.facts(space, &[], 1)?.is_empty();
    }
    if some {
        store.change(&[ceg_store::log::Change {
            space: spaces::NAMES_UNDER_WAY,
            key: ONLY,
            value: Some(&[]),
        }])?;
        absence.unfinished(NAMES, 1, Some(NAMES_ENDED_BY.to_owned()));
    }
    #[cfg(feature = "cirisgraph")]
    super::graph::rename_all(store, master)?;
    let records = super::agent_records::rename_all(store, master)?;
    if records.nameless > 0 {
        // what it means and what mends it is in the table
        absence.left_out("agent_record_versions");
    }
    Ok(())
}

/// The note goes.
const NAMED: ceg_store::log::Change<'static> = ceg_store::log::Change {
    space: spaces::NAMES_UNDER_WAY,
    key: ONLY,
    value: None,
};

/// The write with [`NAMED`] in it is done.
fn all_are_named(absence: &Absence) {
    absence.unfinished(NAMES, 0, None);
}

async fn resolved(row: &ContentMasterRow) -> Result<Zeroizing<[u8; 32]>, String> {
    let key = row.master_key_b64.as_ref().map(|b64| b64.as_str());
    let key = resolve_persisted_content_master_cached(&row.key_kind, key).await;
    key.map(Zeroizing::new).map_err(|e| e.to_string())
}

fn put<T: Serialize>(
    store: &CegStore,
    space: Space,
    place: &[u8],
    record: &T,
) -> Result<(), StoreError> {
    let value = Zeroizing::new(encode(record)?);
    store.change(&[ceg_store::log::Change {
        space,
        key: place,
        value: Some(&value),
    }])
}

impl CegBackend {
    /// What is missing, said to the host and to the caller.
    fn missing(&self, what: &'static str, how: HowMissing) -> BlobError {
        let missing = KeyMissing { what, how };
        self.absence().key_missing(missing.clone());
        missing.into()
    }

    pub(crate) async fn load_or_init_content_master_row(
        &self,
    ) -> Result<ContentMasterRow, BlobError> {
        const NAME: &str = "load_or_init_content_master_row";
        // The row that is there wins: whatever was sealed is sealed under it. Only a device that never had one is free to take the
        // key of its hardware.
        let absence = self.absence();
        let look = move |store: &CegStore| Ok::<_, Failed<BlobError>>(master_of(store, &absence)?);
        match self.store(NAME, look.clone()).await? {
            Found::Here(master) => return Ok(master.row()),
            Found::None => {}
            Found::Missing(how) => {
                let source = crate::host::rt::dispatch_blocking(|| content_master_key(false)).await;
                return match self.the_hardwares_again(source).await? {
                    Some(row) => Ok(row),
                    None => Err(self.missing(MASTER, how)),
                };
            }
        }
        let absence = self.absence();
        let found = self
            .statements(NAME, move |s| {
                let (store, _alone) = (s.store, s.lock());
                // another call may have made one meanwhile, and that one counts
                if let Found::None = master_of(store, &absence)? {
                    let (fresh, _) = fresh_master(store, &absence, crate::host::clock::now())?;
                    put(store, spaces::CONTENT_MASTER, ONLY, &fresh)?;
                }
                Ok::<_, Failed<BlobError>>(master_of(store, &absence)?)
            })
            .await?;
        match found {
            Found::Here(master) => Ok(master.row()),
            Found::None => Err(BlobError::Backend(format!("{NAME}: it was not kept"))),
            Found::Missing(how) => Err(self.missing(MASTER, how)),
        }
    }

    /// The record of the master is missing. **If it was the hardware's, the same key is derived again and only the record is
    /// written anew**: no key changes, so nobody has to decide it, and the host is told. That it is the same is known where the
    /// pair opens under it. No seed is made for this.
    pub(super) async fn the_hardwares_again(
        &self,
        source: ContentMasterSource,
    ) -> Result<Option<ContentMasterRow>, BlobError> {
        let ContentMasterSource::Hardware { key, descriptor } = source else {
            return Ok(None);
        };
        let absence = self.absence();
        self.statements("load_or_init_content_master_row", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut same = false;
            for place in places(store, spaces::CONTENT_KEM)? {
                let pair = read::<Pair>(store, spaces::CONTENT_KEM, &place)?;
                same |= matches!(pair, Found::Here(pair) if pair.opens_under(&key));
            }
            match master_of(store, &absence)? {
                Found::Here(master) => return Ok(Some(master.row())),
                Found::Missing(_) if same => {}
                _ => return Ok(None),
            }
            let row = ContentMasterRow {
                key_kind: "hardware".into(),
                master_key_b64: None,
                descriptor,
            };
            let place = places(store, spaces::CONTENT_MASTER)?.pop();
            let place = place.unwrap_or_else(|| ONLY.to_vec());
            match put(store, spaces::CONTENT_MASTER, &place, &Master::of(&row)) {
                // the key is there without its record. It is derived again when it is asked for next
                Err(e) if disk_takes_none(&e) => return Ok(Some(row)),
                done => done?,
            }
            absence.key_is_there(MASTER);
            absence.mended("the record of the content master, which is the hardware's");
            Ok(Some(row))
        })
        .await
    }

    pub(crate) async fn load_or_init_content_master(&self) -> Result<[u8; 32], BlobError> {
        let row = self.load_or_init_content_master_row().await?;
        resolved(&row)
            .await
            .map(|key| *key)
            .map_err(BlobError::Backend)
    }

    /// The pair, made if this device never had one, and the content master.
    async fn pair(&self) -> Result<(Pair, Zeroizing<[u8; 32]>), BlobError> {
        const NAME: &str = "load_or_init_content_kem_identity";
        let master = Zeroizing::new(self.load_or_init_content_master().await?);
        let (key, absence) = (master.clone(), self.absence());
        let look = move |store: &CegStore| {
            Ok::<_, Failed<BlobError>>(pair_of(store, &absence, Some(&key))?)
        };
        match self.store(NAME, look).await? {
            Found::Here(pair) => return Ok((pair, master)),
            Found::None => {}
            Found::Missing(how) => return Err(self.missing(KEM, how)),
        }
        let fresh = Pair::new(&master, crate::host::clock::now())?;
        let (key, absence) = (master.clone(), self.absence());
        let found = self
            .statements(NAME, move |s| {
                let (store, _alone) = (s.store, s.lock());
                // another call may have made one meanwhile, and that one counts
                if let Found::None = pair_of(store, &absence, Some(&key))? {
                    put(store, spaces::CONTENT_KEM, ONLY, &fresh)?;
                }
                Ok::<_, Failed<BlobError>>(pair_of(store, &absence, Some(&key))?)
            })
            .await?;
        match found {
            Found::Here(pair) => Ok((pair, master)),
            Found::None => Err(BlobError::Backend(format!("{NAME}: it was not kept"))),
            Found::Missing(how) => Err(self.missing(KEM, how)),
        }
    }

    pub(crate) async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<ContentKemIdentity, BlobError> {
        let (pair, _) = self.pair().await?;
        Ok(ContentKemIdentity {
            x25519_pubkey_b64: pair.x25519,
            ml_kem_768_pubkey_b64: pair.ml_kem_768,
        })
    }

    pub(crate) async fn load_content_kem_private_halves(
        &self,
    ) -> Result<ContentKemPrivate, BlobError> {
        let wrong =
            |what: &str| BlobError::Backend(format!("load_content_kem_private_halves: {what}"));
        let (pair, master) = self.pair().await?;
        let x = Zeroizing::new(unseal_content_kem_private(&master, &pair.x25519_sealed)?);
        Ok(ContentKemPrivate {
            x25519_priv: x[..]
                .try_into()
                .map_err(|_| wrong("the x25519 private half is not 32 bytes"))?,
            ml_kem_768_priv: unseal_content_kem_private(&master, &pair.ml_kem_768_sealed)?,
            ml_kem_768_pub: B64
                .decode(&pair.ml_kem_768)
                .map_err(|_| wrong("ml-kem pubkey base64"))?,
        })
    }

    /// **The host orders new keys in the place of those that are missing.** What was sealed under the old ones stays shut: private
    /// words and files, and what others wrapped for the old pair. They wrap for it until this node's identity occurrence names the
    /// new one. The new records are beside the old ones, and nothing is written over. Which were made is the answer.
    ///
    /// A key that is there is left as it is. Where an order was cut and the old master reads whole again by itself, this makes the names
    /// under the old one, and the answer is empty: no key was made.
    ///
    /// # Errors
    /// [`BlobError::InvalidArgument`]: none is missing. Else the store's.
    pub async fn make_new_content_keys(&self) -> Result<Vec<&'static str>, BlobError> {
        const NAME: &str = "make_new_content_keys";
        let now = crate::host::clock::now();
        // where the master is there, only the pair can be missing
        let held = match self.load_or_init_content_master().await {
            Ok(master) => Some(Zeroizing::new(master)),
            Err(BlobError::ContentKeyMissing(_)) => None,
            Err(e) => return Err(e),
        };
        let absence = self.absence();
        self.statements(NAME, move |s| {
            let (store, _alone) = (s.store, s.lock());
            let is_missing = matches!(master_of(store, &absence)?, Found::Missing(_));
            if is_missing != held.is_none() {
                let why = format!("{NAME}: another call changed the keys meanwhile");
                return Err(BlobError::InvalidArgument(why).into());
            }
            let (master, fresh) = match held {
                Some(master) => (master, None),
                None => {
                    let (fresh, master) = fresh_master(store, &absence, now)?;
                    (master, Some(fresh))
                }
            };
            let half_named = half_named(store)?;
            if is_missing || half_named {
                // Before the master is kept: a cut leaves it missing, and whichever comes, this is done again for it.
                names_under(store, &absence, &master)?;
            }
            // no pair that is held opens under a new master
            if !is_missing && !matches!(pair_of(store, &absence, Some(&master))?, Found::Missing(_))
            {
                if half_named {
                    // an order was cut, and the old master reads whole again by itself: it counts, and its names are made
                    store.change(&[NAMED])?;
                    all_are_named(&absence);
                    return Ok(vec![]);
                }
                let why = format!("{NAME}: no key is missing");
                return Err(BlobError::InvalidArgument(why).into());
            }
            let pair = Pair::new(&master, now)?;
            let mut old_pair = false;
            for place in places(store, spaces::CONTENT_KEM)? {
                old_pair |= matches!(
                    read::<Pair>(store, spaces::CONTENT_KEM, &place)?,
                    Found::Here(_)
                );
            }
            // In one write: a cut leaves both or none, and never a master whose pair is still to be made.
            let place = new_place(store, now)?;
            let master = fresh.as_ref().map(encode).transpose()?.map(Zeroizing::new);
            let pair = encode(&pair)?;
            let put = |space, value| ceg_store::log::Change {
                space,
                key: &place,
                value: Some(value),
            };
            let mut changes = vec![put(spaces::CONTENT_KEM, &pair[..])];
            changes.extend(master.as_ref().map(|m| put(spaces::CONTENT_MASTER, &m[..])));
            changes.push(NAMED);
            store.change(&changes)?;
            all_are_named(&absence);
            let mut made = vec![];
            if master.is_some() {
                absence.new_key(MASTER, now, false);
                made.push(MASTER);
            }
            absence.new_key(KEM, now, old_pair);
            made.push(KEM);
            Ok(made)
        })
        .await
    }

    /// **The host brings back the content master**, from a copy that was kept of
    /// [`crate::federation::BlobStorage::load_or_init_content_master_row`]. What was sealed under it opens again. If new keys were
    /// ordered meanwhile **the new ones still count**, and the answer is `false`: the old one lies beside them, and what it wrapped is
    /// wrapped anew ([`Self::wrap_anew_from_old_masters`]).
    ///
    /// # Errors
    /// [`BlobError::InvalidArgument`]: no master was lost here; another one is in its place; the row gives no key; or a pair is held
    /// and none opens under this key, so it is another store's, or not the key it is taken for. Else the store's.
    pub async fn bring_back_content_master(
        &self,
        row: &ContentMasterRow,
    ) -> Result<bool, BlobError> {
        let refused =
            |why: &str| BlobError::InvalidArgument(format!("bring_back_content_master: {why}"));
        let key = resolved(row).await;
        let key = key.map_err(|_| refused("this row gives no key"))?;
        let (back, absence) = (Master::of(row), self.absence());
        let back = self.statements("bring_back_content_master", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let is_it = |held: &Master| (&held.kind, &held.key) == (&back.kind, &back.key);
            let (place, counts) = match master_of(store, &absence)? {
                Found::None => return Err(refused("no key was lost here").into()),
                Found::Here(held) if is_it(&held) => {
                    if half_named(store)? {
                        // it reads whole again by itself, and an order for a new one was cut meanwhile
                        names_under(store, &absence, &key)?;
                        store.change(&[NAMED])?;
                        all_are_named(&absence);
                    }
                    return Ok(true);
                }
                // new ones were ordered: the old place is asked for
                Found::Here(_) => match read::<Master>(store, spaces::CONTENT_MASTER, ONLY)? {
                    Found::Here(held) if is_it(&held) => return Ok(false),
                    Found::Here(_) => return Err(refused("another key is in its place").into()),
                    _ => (ONLY.to_vec(), false),
                },
                Found::Missing(_) => {
                    let place = places(store, spaces::CONTENT_MASTER)?.pop();
                    (place.unwrap_or_else(|| ONLY.to_vec()), true)
                }
            };
            let (mut held, mut opens) = (false, false);
            for place in places(store, spaces::CONTENT_KEM)? {
                // one that was ordered with a new master says nothing of the old
                if !counts && place != ONLY {
                    continue;
                }
                if let Found::Here(pair) = read::<Pair>(store, spaces::CONTENT_KEM, &place)? {
                    held = true;
                    opens |= pair.opens_under(&key);
                }
            }
            if held && !opens {
                return Err(refused("the key pair was not sealed under this key").into());
            }
            if counts {
                // an order for new keys that was cut may have given other names already
                names_under(store, &absence, &key)?;
            }
            let value = Zeroizing::new(encode(&back)?);
            let kept = ceg_store::log::Change {
                space: spaces::CONTENT_MASTER,
                key: &place,
                value: Some(&value),
            };
            match counts {
                true => {
                    store.change(&[kept, NAMED])?;
                    all_are_named(&absence);
                }
                false => store.change(&[kept])?,
            }
            match counts {
                true => absence.key_is_there(MASTER),
                false => absence.old_key_is_back(MASTER),
            }
            Ok(counts)
        });
        let counts = back.await?;
        if !counts {
            self.wrap_anew_from_old_masters().await?;
        }
        Ok(counts)
    }

    /// The masters that are there and can be read beside the one in use, the newest first.
    pub(crate) async fn older_masters(&self) -> Result<Vec<ContentMasterRow>, BlobError> {
        self.store("older_masters", |store| {
            Ok(older(store)?.into_iter().map(|(_, row)| row).collect())
        })
        .await
    }

    /// **What an older master sealed opens again**, where that one is there beside the one in use: it was brought back, or its record
    /// reads whole again. The keys of private words and files that it wrapped are wrapped anew under the one in use, so every reader
    /// goes on as before and none has to know of two. How many. It reads every wrapped key once, and does no harm if it is cut or
    /// called again.
    ///
    /// Not opened by it: what a peer still wraps for an old pair. The readers take one pair.
    ///
    /// # Errors
    /// The store's, or no master is in use.
    pub async fn wrap_anew_from_old_masters(&self) -> Result<u64, BlobError> {
        const NAME: &str = "wrap_anew_from_old_masters";
        // a test of power cuts wants more than one page of a few
        const PART: usize = if cfg!(feature = "ceg-under-test") {
            16
        } else {
            512
        };
        let now = Zeroizing::new(self.load_or_init_content_master().await?);
        let mut keys = vec![];
        for row in self.older_masters().await? {
            keys.extend(resolved(&row).await.ok());
        }
        if keys.is_empty() {
            return Ok(0);
        }
        let (mut from, mut wrapped) = (vec![], 0);
        let keys = std::sync::Arc::new((now, keys));
        loop {
            let keys = std::sync::Arc::clone(&keys);
            // a page at a time, so that other writers wait for no more than one
            let (n, last) = self
                .statements(NAME, move |s| {
                    let (store, _alone) = (s.store, s.lock());
                    let (now, older) = &*keys;
                    let (mut batch, mut n) = (Batch::default(), 0);
                    let page = store.facts(spaces::BLOB_GRANT, &from, PART)?;
                    for at in &page {
                        let grant = get::<Grant>(store, spaces::BLOB_GRANT, at);
                        let Some(mut grant) = or_passed_over(grant)? else {
                            continue;
                        };
                        if grant.algorithm != WRAP_ALGORITHM_CONTENT_MASTER
                            || unwrap_dek_for_persist(now, &grant.wrapped).is_ok()
                        {
                            continue;
                        }
                        let mut older = older.iter();
                        let dek =
                            older.find_map(|k| unwrap_dek_for_persist(k, &grant.wrapped).ok());
                        if let Some(dek) = dek.map(Zeroizing::new) {
                            grant.wrapped = wrap_dek_for_persist(now, &dek)
                                .map_err(|e| BlobError::Backend(e.to_string()))?;
                            batch.put(spaces::BLOB_GRANT, at.clone(), encode(&grant)?);
                            n += 1;
                        }
                    }
                    if n > 0 {
                        batch.write(store)?;
                    }
                    let last = page.last().filter(|_| page.len() == PART);
                    Ok::<_, Failed<BlobError>>((n, last.cloned()))
                })
                .await?;
            wrapped += n;
            // the next key there can be
            let Some(last) = last else { break };
            from = [&last[..], &[0]].concat();
        }
        let absence = self.absence();
        self.statements(NAME, move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut note = vec![];
            for (place, _) in older(store)? {
                note.push(u8::try_from(place.len()).map_err(|_| StoreError::Invalid("a place"))?);
                note.extend(place);
            }
            if let Some(newest) = places(store, spaces::CONTENT_MASTER)?.pop() {
                let at = all_wrapped_under(&newest);
                let noted = or_passed_over(store.fact(spaces::CONTENT_MASTER, &at))?;
                if noted.as_ref() != Some(&note) {
                    store.change(&[ceg_store::log::Change {
                        space: spaces::CONTENT_MASTER,
                        key: &at,
                        value: Some(&note),
                    }])?;
                }
            }
            absence.unfinished(WRAP_ANEW, 0, None);
            Ok(wrapped)
        })
        .await
    }

    /// Somebody sent sealed content and it did not open. **Where a new pair was ordered** that may be because it was sealed for the
    /// old one: the host has not signed the row that states the new one, or the sender does not hold it yet. It is counted by a name
    /// of its own.
    pub(crate) async fn note_not_opened(&self, kept: &crate::ask::content_grants::KeepSealed) {
        use crate::ask::content_grants::KeepSealed;
        if !matches!(kept, KeepSealed::NotOpened(why) if why.starts_with("wrap")) {
            return;
        }
        let pair = self.store("note_not_opened", |store| {
            Ok::<_, Failed<BlobError>>(places(store, spaces::CONTENT_KEM)?.pop())
        });
        if pair.await.is_ok_and(|at| at.is_some_and(|at| at != ONLY)) {
            self.absence()
                .left_out("content sealed for the lost key pair");
        }
    }

    /// A file that is keyed from the content master did not open. Where this device has another master than before, by the host's
    /// order, that is why, and the words of `said` would send a person to look elsewhere.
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
                remedy: "Engine::bring_back_content_master, and it opens again; or the device is added to its rooms again, with a new \
                         file",
                source: Box::new(said),
            },
            _ => said,
        }
    }

    /// **What there is to judge by when a key is missing**: was the damage about this key alone, or did it take others too? A disk
    /// takes what lies together; one damaged record among whole ones is not what it does by chance. A checksum finds damage and not
    /// who did it. This reads every fact of the store, so ask it once, when the news has a key in `keys_missing`.
    ///
    /// # Errors
    /// The store's.
    pub async fn evidence_of_missing_keys(&self) -> Result<Option<KeyEvidence>, BlobError> {
        let missing = self.news().keys_missing;
        if missing.is_empty() {
            return Ok(None);
        }
        let files: Vec<String> = missing
            .iter()
            .filter_map(|m| match &m.how {
                HowMissing::CannotBeRead { file, .. } => Some(file.clone()),
                _ => None,
            })
            .collect();
        let records_lost = !self.absence().sure();
        let mut places = self.news().damage_at_open;
        places.retain(|p| {
            let of = p.fact.as_ref().map(|(kind, _)| *kind);
            of.is_some_and(|kind| ["CONTENT_MASTER", "CONTENT_KEM"].contains(&kind))
        });
        self.store("evidence_of_missing_keys", move |store| {
            let mut found = KeyEvidence {
                missing,
                records_lost,
                whole: 0,
                damaged: vec![],
                damaged_in_the_same_file: 0,
                places,
            };
            for (name, space) in spaces::ALL {
                for key in store.facts(*space, &[], usize::MAX)? {
                    match store.fact(*space, &key) {
                        Ok(_) => found.whole += 1,
                        Err(StoreError::Damaged { file, at }) => {
                            if ![spaces::CONTENT_MASTER, spaces::CONTENT_KEM].contains(space) {
                                found.damaged_in_the_same_file += u64::from(files.contains(&file));
                                found.damaged.push((*name, file, at));
                            }
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            Ok(Some(found))
        })
        .await
    }
}

/// What a store finds beside a missing key ([`CegBackend::evidence_of_missing_keys`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvidence {
    /// The keys that are missing, each with how, and where its record is if that is known.
    pub missing: Vec<KeyMissing>,
    /// Facts were lost and nobody knows which. Then other records may be gone too, and are not counted here.
    pub records_lost: bool,
    /// So many facts can be read.
    pub whole: u64,
    /// The other facts that cannot be read: the kind, the file, the record's first byte. **None, and no records lost: only the key
    /// was hit.**
    pub damaged: Vec<(&'static str, String, u64)>,
    /// How many of them are in the same file as a missing key's record.
    pub damaged_in_the_same_file: u64,
    /// The damage at the missing keys' records as this open met it: of which kind it is, and what stands sound next to it. Empty where the
    /// open did not read that part of the log, as it does not with an index that was kept.
    pub places: Vec<super::Place>,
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
        let put = self.store("seed_content_master", move |store| {
            Ok(put(store, spaces::CONTENT_MASTER, ONLY, &row)?)
        });
        let put: Result<(), crate::store::Error> = put.await;
        put.unwrap();
    }

    /// Its kind, where there is one. Nothing is made.
    pub(crate) async fn content_master_kind_if_there(&self) -> Option<String> {
        let absence = self.absence();
        let row: Result<_, crate::store::Error> = self
            .store("content_master_kind_if_there", move |store| {
                Ok(master_of(store, &absence)?)
            })
            .await;
        match row.unwrap() {
            Found::Here(master) => Some(master.kind),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lose_the_master(ceg: CegBackend, folder: &std::path::Path) -> CegBackend {
        let lose = ceg.store("test", |store| {
            Ok(store.change(&[ceg_store::log::Change {
                space: spaces::CONTENT_MASTER,
                key: ONLY,
                value: None,
            }])?)
        });
        let lose: Result<(), crate::store::Error> = lose.await;
        lose.unwrap();
        drop(ceg);
        crate::store::ceg::lost::say(folder).unwrap();
        CegBackend::open_anew(folder).await.unwrap()
    }

    /// An order for new keys was cut when it had renamed the graph and before its write. The old master comes back, and the graph is
    /// found by the names it has under that one.
    #[cfg(feature = "cirisgraph")]
    #[tokio::test]
    async fn the_graph_is_found_when_the_old_master_is_back() {
        use crate::graph::{GraphNode, GraphScope, GraphService as _};
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let row = ceg.load_or_init_content_master_row().await.unwrap();
        let node = GraphNode {
            node_id: "a".into(),
            scope: GraphScope::Local,
            node_type: "note".into(),
            attributes: serde_json::json!({"n": 1}),
            version: 1,
            updated_by: "me".into(),
            updated_at: Utc::now(),
            created_at: Utc::now(),
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        };
        ceg.upsert_node(node, 0, false).await.unwrap();
        let ceg = lose_the_master(ceg, folder.path()).await;
        let absence = ceg.absence();
        let cut = ceg.statements("test", move |s| {
            let _alone = s.lock();
            Ok(names_under(s.store, &absence, &[9; 32])?)
        });
        let cut: Result<(), crate::store::Error> = cut.await;
        cut.unwrap();
        assert!(ceg.bring_back_content_master(&row).await.unwrap());
        let found = ceg.get_node("a", GraphScope::Local).await.unwrap();
        assert!(found.is_some());
    }

    /// More wrapped keys than one page. What an old master wrapped is wrapped anew when it is back, and what others may open, and
    /// what nobody can open, is left as it is.
    #[tokio::test]
    async fn what_the_old_master_wrapped_is_wrapped_anew() {
        const ME: &str = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        const V2: &str = crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
        let sha = |n: u16| {
            let mut sha = [7; 32];
            sha[..2].copy_from_slice(&n.to_be_bytes());
            sha
        };
        let dek = |n: u16| [n.to_le_bytes()[0]; 32];
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let row = ceg.load_or_init_content_master_row().await.unwrap();
        let old = ceg.load_or_init_content_master().await.unwrap();
        for n in 0..1100 {
            let key = if n == 5 { [9; 32] } else { old };
            let wrap = wrap_dek_for_persist(&key, &dek(n)).unwrap();
            let kind = WRAP_ALGORITHM_CONTENT_MASTER;
            let at = sha(n);
            let put = ceg.put_at_rest_grant(&at, ME, kind, &wrap, "self");
            put.await.unwrap();
        }
        let at = sha(5);
        let theirs = ceg.put_at_rest_grant(&at, "a peer", V2, "{}", "self");
        theirs.await.unwrap();
        let mut ceg = lose_the_master(ceg, folder.path()).await;
        ceg.make_new_content_keys().await.unwrap();
        let new = ceg.load_or_init_content_master().await.unwrap();
        assert!(new != old, "no hardware here");
        assert_eq!(ceg.wrap_anew_from_old_masters().await.unwrap(), 0);
        assert!(!ceg.bring_back_content_master(&row).await.unwrap());
        assert!(ceg.news().unfinished.is_empty());
        // as a cut leaves it: two of them were not reached, and the note was not written
        let kind = WRAP_ALGORITHM_CONTENT_MASTER;
        for n in [3, 900] {
            let (at, wrap) = (sha(n), wrap_dek_for_persist(&old, &dek(n)).unwrap());
            let put = ceg.replace_at_rest_grant(&at, ME, kind, &wrap, "self", None);
            put.await.unwrap();
        }
        let forget = ceg.store("test", |store| {
            let note = under(store, spaces::CONTENT_MASTER, &[1])?;
            assert_eq!(note.len(), 1);
            let (key, value) = (&note[0][..], None);
            let space = spaces::CONTENT_MASTER;
            Ok(store.change(&[ceg_store::log::Change { space, key, value }])?)
        });
        let forget: Result<(), crate::store::Error> = forget.await;
        forget.unwrap();
        for left in [2, 0] {
            drop(ceg);
            ceg = CegBackend::open_anew(folder.path()).await.unwrap();
            let unfinished = ceg.news().unfinished;
            let said: Vec<_> = unfinished.iter().map(|u| (u.work, u.left)).collect();
            assert_eq!(
                said,
                if left > 0 {
                    vec![(WRAP_ANEW, left)]
                } else {
                    vec![]
                }
            );
            assert_eq!(ceg.wrap_anew_from_old_masters().await.unwrap(), left);
            assert!(ceg.news().unfinished.is_empty());
        }
        for n in 0..1100 {
            let grant = ceg.get_at_rest_grant(&sha(n), ME).await.unwrap();
            let opened = unwrap_dek_for_persist(&new, &grant.unwrap().1).ok();
            assert_eq!(opened, (n != 5).then(|| dek(n)), "{n}");
        }
        let theirs = ceg.get_at_rest_grant(&sha(5), "a peer").await.unwrap();
        assert_eq!(theirs, Some((V2.into(), "{}".into())));
        assert_eq!(ceg.wrap_anew_from_old_masters().await.unwrap(), 0);
    }

    /// There is no hardware here, so its key is given: that of a drawn master, whose pair is held. Only the record of the master is
    /// written, and only if the pair opens under the key.
    #[tokio::test]
    async fn the_record_of_the_hardwares_key_is_written_again() {
        let source = |key: [u8; 32]| ContentMasterSource::Hardware {
            key: Zeroizing::new(key),
            descriptor: "a stand-in".into(),
        };
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let none = ceg.the_hardwares_again(source([7; 32])).await.unwrap();
        assert!(none.is_none(), "there was none: nothing is missing");
        let key = ceg.load_or_init_content_master().await.unwrap();
        ceg.load_or_init_content_kem_identity().await.unwrap();
        let ceg = lose_the_master(ceg, folder.path()).await;
        let other = ceg.the_hardwares_again(source([7; 32])).await.unwrap();
        assert!(other.is_none(), "another key than the pair's");
        assert_eq!(ceg.news().keys_missing[0].what, MASTER);
        assert_eq!(ceg.content_master_kind_if_there().await, None);
        #[cfg(feature = "ceg-under-test")]
        {
            // on a full disk the key is there all the same, and its record is still missing
            ceg.for_tests().disk_is_full(true);
            let given = ceg.the_hardwares_again(source(key)).await;
            assert!(given.expect("a read goes on").is_some());
            assert_eq!(ceg.news().keys_missing[0].what, MASTER);
            ceg.for_tests().disk_is_full(false);
        }
        let again = ceg.the_hardwares_again(source(key)).await.unwrap();
        assert!(again.is_some());
        let kind = ceg.content_master_kind_if_there().await;
        assert_eq!(kind.as_deref(), Some("hardware"));
        let news = ceg.news();
        assert!(news.keys_missing.is_empty() && news.new_keys.is_empty());
        assert!(news.mended.iter().any(|m| m.what.contains("hardware")));
    }
}
