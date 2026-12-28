//! The facts about bytes: their keys, their values, and how several are written at once. The table is in
//! `design/ceg-store/step2/BLOBS.md`, section 1.
//!
//! **A key holds only hashes and numbers**, since it can stay in the store's files after its fact was deleted. A text
//! goes into a key as its hash, and stands in the value.
use ceg_store::log::Change;
use ceg_store::types::Space;
use ceg_store::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::store::ceg::{spaces, CegStore};

pub(in crate::store::ceg) type Sha = [u8; 32];

/// The most facts in one [`CegStore::change`], but for [`Batch::last`]. `change` takes time by the square of their
/// number: it compares each key with all later ones. This can go when that is mended.
const AT_ONCE: usize = 4000;

/// The key of a space that has one fact.
pub(in crate::store::ceg) const ONLY: &[u8] = &[0];

pub(in crate::store::ceg) fn hash(text: &str) -> Sha {
    Sha256::digest(text).into()
}

/// A key: its parts one behind the other. All but the last have a fixed length.
pub(in crate::store::ceg) fn key(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A number in a key. The high byte comes first, so keys are in the order of their numbers.
pub(in crate::store::ceg) fn number(n: i64) -> [u8; 8] {
    n.to_be_bytes()
}

/// The room of a blob in a key. The length keeps two rooms apart whose texts run together.
pub(super) fn room(scope: &str, group: &str) -> Sha {
    let mut h = Sha256::new();
    h.update((scope.len() as u64).to_be_bytes());
    h.update(scope);
    h.update(group);
    h.finalize().into()
}

/// The 32 bytes of a key that begin at `at`.
pub(in crate::store::ceg) fn sha_at(key: &[u8], at: usize) -> Result<Sha> {
    key.get(at..at + 32)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Invalid("a key of a fact about bytes"))
}

/// The number at the end of a key.
pub(super) fn number_of(key: &[u8]) -> Result<i64> {
    key.last_chunk()
        .map(|n| i64::from_be_bytes(*n))
        .ok_or(Error::Invalid("a key of a fact about bytes"))
}

/// Bytes as a text of hex digits.
mod as_hex {
    use serde::{de::Error as _, Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: impl AsRef<[u8]>, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(
        from: D,
    ) -> Result<T, D::Error> {
        let bytes = hex::decode(String::deserialize(from)?).map_err(D::Error::custom)?;
        T::try_from(bytes).map_err(|_| D::Error::custom("another length"))
    }
}

/// A row of `federation_blobs`, without its bytes and its counters of reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct BlobRow {
    pub kind: String,
    /// The length of the piece. `None`: the body is kept elsewhere.
    pub piece: Option<u64>,
    pub external: Option<String>,
    /// The row's `size_bytes`: of a manifest, the size of the file.
    pub size: i64,
    pub media: Option<String>,
    pub first_seen: String,
    pub scope: String,
    pub tier: String,
    pub author: Option<String>,
    pub group: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Room {
    pub scope: String,
    pub group: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Bound {
    pub community: String,
    pub minter: String,
    pub epoch: i64,
    pub made: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Stream {
    pub stream: String,
    pub scope: String,
    pub community: Option<String>,
    pub owner: Option<String>,
    pub made: String,
    pub abandoned: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Place {
    #[serde(with = "as_hex")]
    pub chunk: Sha,
    pub epoch: i64,
    pub size: i64,
    pub plain: i64,
    pub made: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Head {
    pub size: i64,
    #[serde(with = "as_hex")]
    pub root: Vec<u8>,
    pub signed_at: String,
    pub producer: String,
    #[serde(with = "as_hex")]
    pub signature: Vec<u8>,
    pub witnesses: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Cached {
    pub row: String,
    pub own: bool,
    pub size: i64,
    pub minute: i64,
}

/// The value of a link: the chunk, then the stream's id.
<<<<<<< HEAD
pub(super) fn named_chunk(chunk: &Sha, stream: &str) -> Vec<u8> {
=======
pub(super) fn link_value(chunk: &Sha, stream: &str) -> Vec<u8> {
>>>>>>> origin/ceg-store/s2-shell
    [chunk, stream.as_bytes()].concat()
}

pub(super) fn link_of(value: Vec<u8>) -> Result<(Sha, String)> {
    let chunk = sha_at(&value, 0)?;
    let stream = String::from_utf8(value[32..].to_vec());
    Ok((
        chunk,
        stream.map_err(|_| Error::Invalid("a link of a manifest"))?,
    ))
}

/// Nothing of the value is in the error.
pub(in crate::store::ceg) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Invalid("a fact that cannot be written"))
}

pub(in crate::store::ceg) fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T> {
    serde_json::from_slice(value).map_err(|_| Error::Invalid("a fact that cannot be read"))
}

/// The fact of this key, read.
pub(in crate::store::ceg) fn get<T: DeserializeOwned>(
    store: &CegStore,
    space: Space,
    key: &[u8],
) -> Result<Option<T>> {
    store.fact(space, key)?.map(|v| decode(&v)).transpose()
}

/// Is there a fact of this key? Its value is not read, so a damaged one is there too.
pub(in crate::store::ceg) fn is_there(store: &CegStore, space: Space, key: &[u8]) -> Result<bool> {
    Ok(store
        .facts(space, key, 1)?
        .first()
        .is_some_and(|k| k == key))
}

/// The keys of a space that begin with `prefix`, in order.
pub(in crate::store::ceg) fn under(
    store: &CegStore,
    space: Space,
    prefix: &[u8],
) -> Result<Vec<Vec<u8>>> {
    const PAGE: usize = 1024;
    let (mut all, mut from) = (vec![], prefix.to_vec());
    loop {
        let page = store.facts(space, &from, PAGE)?;
        let more = page.len() == PAGE;
        let before = all.len();
        all.extend(page.into_iter().take_while(|k| k.starts_with(prefix)));
        match all.last() {
            Some(last) if more && all.len() == before + PAGE => {
                // the next key that is possible
                from.clone_from(last);
                from.push(0);
            }
            _ => return Ok(all),
        }
    }
}

/// Is there a key that begins with `prefix`? The first of them.
pub(super) fn first_under(
    store: &CegStore,
    space: Space,
    prefix: &[u8],
) -> Result<Option<Vec<u8>>> {
    let first = store.facts(space, prefix, 1)?.into_iter().next();
    Ok(first.filter(|k| k.starts_with(prefix)))
}

type Fact = (Space, Vec<u8>, Option<Vec<u8>>);

/// Facts to be changed together.
#[derive(Default)]
pub(in crate::store::ceg) struct Batch {
    /// What says nothing until something of [`Batch::last`] is there: the links of a manifest.
    first: Vec<Fact>,
    /// These go in one commit, however many they are.
    last: Vec<Fact>,
}

impl Batch {
    pub fn put(&mut self, space: Space, key: Vec<u8>, value: Vec<u8>) {
        self.last.push((space, key, Some(value)));
    }

    pub fn delete(&mut self, space: Space, key: Vec<u8>) {
        self.last.push((space, key, None));
    }

    pub fn put_first(&mut self, space: Space, key: Vec<u8>, value: Vec<u8>) {
        self.first.push((space, key, Some(value)));
    }

    /// Write them. One commit if there are not more than [`AT_ONCE`].
    pub fn write(mut self, store: &CegStore) -> Result<()> {
        if self.first.len() + self.last.len() <= AT_ONCE {
            self.first.append(&mut self.last);
        }
        for part in self.first.chunks(AT_ONCE).chain([&self.last[..]]) {
            let changes: Vec<Change> = part
                .iter()
                .map(|(space, key, value)| Change {
                    space: *space,
                    key,
                    value: value.as_deref(),
                })
                .collect();
            store.change(&changes)?;
        }
        Ok(())
    }
}

/// The links of a manifest that count, in order of their numbers: number, chunk, stream.
///
/// **A link counts only if its stream has the manifest** (`DAG_OF_STREAM`). That fact is written with the last part of
/// a batch, so the links of a write that was cut are as if they were not there.
pub(super) fn links_of(store: &CegStore, manifest: &Sha) -> Result<Vec<(i64, Sha, String)>> {
    let mut counts = std::collections::HashMap::new();
    let mut links = vec![];
    for key in under(store, spaces::DAG_CHUNK, manifest)? {
        let Some(value) = store.fact(spaces::DAG_CHUNK, &key)? else {
            continue;
        };
        let (chunk, stream) = link_of(value)?;
        let counts = match counts.get(&stream) {
            Some(counts) => *counts,
            None => {
                let it = has_manifest(store, &stream, manifest)?;
                counts.insert(stream.clone(), it);
                it
            }
        };
        if counts {
            links.push((number_of(&key)?, chunk, stream));
        }
    }
    Ok(links)
}

/// The links that name this chunk and count: manifest, stream.
pub(super) fn links_to(store: &CegStore, chunk: &Sha) -> Result<Vec<(Sha, String)>> {
    let mut links = vec![];
    for key in under(store, spaces::DAG_OF_CHUNK, chunk)? {
        let link = &key[32..];
        let Some(value) = store.fact(spaces::DAG_CHUNK, link)? else {
            continue;
        };
        let (manifest, (named, stream)) = (sha_at(link, 0)?, link_of(value)?);
        if named == *chunk && has_manifest(store, &stream, &manifest)? {
            links.push((manifest, stream));
        }
    }
    Ok(links)
}

fn has_manifest(store: &CegStore, stream: &str, manifest: &Sha) -> Result<bool> {
    is_there(
        store,
        spaces::DAG_OF_STREAM,
        &key(&[&hash(stream), manifest]),
    )
}
