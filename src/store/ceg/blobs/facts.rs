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

/// The key of a symbol that the host sealed.
pub(super) fn symbol_key(record: &Sha, symbol: u16) -> Vec<u8> {
    key(&[record, &symbol.to_be_bytes()])
}

/// The value: nonce, tag, epoch, then the sealed bytes to the end. When it came is before them, though nothing reads it
/// yet: an eviction will need an age.
pub(super) fn symbol_value(
    nonce: &[u8; 24],
    tag: &[u8; 16],
    epoch: i64,
    came_ms: i64,
    sealed: &[u8],
) -> Vec<u8> {
    [&nonce[..], tag, &number(epoch), &number(came_ms), sealed].concat()
}

pub(super) fn symbol_of(
    symbol_index: u16,
    value: &[u8],
) -> Result<crate::federation::ScopeBlobSymbol> {
    let read = || {
        let (nonce, rest) = value.split_first_chunk()?;
        let (tag, rest) = rest.split_first_chunk()?;
        let (epoch, rest) = rest.split_first_chunk()?;
        let (_came, sealed) = rest.split_first_chunk::<8>()?;
        Some(crate::federation::ScopeBlobSymbol {
            symbol_index,
            nonce: *nonce,
            ciphertext: sealed.to_vec(),
            tag: *tag,
            group_dek_epoch: u64::from_be_bytes(*epoch),
        })
    };
    read().ok_or(Error::Invalid("a sealed symbol"))
}

/// The value of a link: the chunk, then the stream's id.
pub(super) fn link_value(chunk: &Sha, stream: &str) -> Vec<u8> {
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

/// For a list where a missing entry only holds something back: a damaged one is passed over. It was counted when it was met.
pub(in crate::store::ceg) fn or_passed_over<T>(read: Result<Option<T>>) -> Result<Option<T>> {
    match read {
        Err(Error::Damaged { .. }) => Ok(None),
        read => read,
    }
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

/// Facts to be changed together, in one commit: all of them or none.
#[derive(Default)]
pub(in crate::store::ceg) struct Batch(Vec<Fact>);

impl Batch {
    pub fn put(&mut self, space: Space, key: Vec<u8>, value: Vec<u8>) {
        self.0.push((space, key, Some(value)));
    }

    pub fn delete(&mut self, space: Space, key: Vec<u8>) {
        self.0.push((space, key, None));
    }

    pub fn write(self, store: &CegStore) -> Result<()> {
        let changes: Vec<Change> = self
            .0
            .iter()
            .map(|(space, key, value)| Change {
                space: *space,
                key,
                value: value.as_deref(),
            })
            .collect();
        store.change(&changes)
    }
}

/// The streams that have links of this manifest. One link of each is read, and where it is damaged its key still has the stream's
/// hash.
pub(super) fn streams_of(
    store: &CegStore,
    manifest: &Sha,
) -> Result<Vec<std::result::Result<String, (Sha, Error)>>> {
    let (mut streams, mut from) = (vec![], manifest.to_vec());
    while let Some(key) = store.facts(spaces::DAG_CHUNK, &from, 1)?.pop() {
        if !key.starts_with(manifest) {
            break;
        }
        match store.fact(spaces::DAG_CHUNK, &key) {
            Err(e @ Error::Damaged { .. }) => streams.push(Err((sha_at(&key, 32)?, e))),
            link => {
                if let Some(link) = link? {
                    streams.push(Ok(link_of(link)?.1));
                }
            }
        }
        // behind every number of this stream
        from = self::key(&[manifest, &sha_at(&key, 32)?, &[0xFF; 9]]);
    }
    Ok(streams)
}

/// The links of a manifest: number, chunk, stream. Each stream has its own, in order of their numbers.
pub(super) fn links_of(store: &CegStore, manifest: &Sha) -> Result<Vec<(i64, Sha, String)>> {
    let mut links = vec![];
    for key in under(store, spaces::DAG_CHUNK, manifest)? {
        if let Some(value) = store.fact(spaces::DAG_CHUNK, &key)? {
            let (chunk, stream) = link_of(value)?;
            links.push((number_of(&key)?, chunk, stream));
        }
    }
    Ok(links)
}

/// The links that name this chunk: manifest, stream.
pub(super) fn links_to(store: &CegStore, chunk: &Sha) -> Result<Vec<(Sha, String)>> {
    let mut links = vec![];
    for key in under(store, spaces::DAG_OF_CHUNK, chunk)? {
        let link = &key[32..];
        if let Some(value) = store.fact(spaces::DAG_CHUNK, link)? {
            links.push((sha_at(link, 0)?, link_of(value)?.1));
        }
    }
    Ok(links)
}
