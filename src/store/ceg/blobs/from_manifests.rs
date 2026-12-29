//! **Where facts were lost:** which files have a chunk, read from the manifests themselves.
//!
//! A chunk's links and places are facts, and a lost one answers "no other file has this chunk". A withdrawal asks that before it
//! deletes, and the second file would be broken. But a manifest lists its chunks, and its bytes are a piece. So in this
//! state, and only in it, the two reads that a delete asks look here too. **It reads every manifest that is held**, at each
//! chunk.
//!
//! What cannot be read here is passed over: the answer may still lack a file, and is counted as such.
use std::collections::{BTreeMap, BTreeSet};

use ceg_store::{Error, Result};

use super::facts::*;
use super::work::row_of;
use crate::federation::{ChunkManifest, ChunkRef};
use crate::store::ceg::{spaces, CegStore};

/// A manifest that is held and lists the chunk.
pub(super) struct Lists {
    pub manifest: Sha,
    /// The streams it is of, as far as anything still says so.
    pub streams: BTreeSet<String>,
    /// Where the chunk is in it.
    pub places: Vec<(u64, ChunkRef)>,
}

/// What is damaged is as good as lost here.
fn left<T>(read: Result<Option<T>>) -> Result<Option<T>> {
    match read {
        Err(Error::Damaged { .. } | Error::Invalid(_)) => Ok(None),
        read => read,
    }
}

/// Every manifest that is held and lists this chunk.
pub(super) fn that_list(store: &CegStore, chunk: &Sha) -> Result<Vec<Lists>> {
    let mut found = vec![];
    let mut streams = None;
    for k in under(store, spaces::BLOB, &[])? {
        let sha = sha_at(&k, 0)?;
        let row = left(row_of(store, &sha))?.filter(|r| r.kind == "chunk_dag");
        let Some(len) = row
            .and_then(|r| r.piece)
            .and_then(|n| usize::try_from(n).ok())
        else {
            continue;
        };
        let Some(bytes) = left(store.read_piece(&sha, 0, len))? else {
            continue;
        };
        let Ok(manifest) = ChunkManifest::from_manifest_bytes(&bytes) else {
            continue;
        };
        let places: Vec<_> = (0u64..)
            .zip(manifest.chunks)
            .filter(|(_, c)| c.sha == *chunk)
            .map(|(n, c)| (c.seq.unwrap_or(n), c))
            .collect();
        if places.is_empty() {
            continue;
        }
        let of = match manifest.stream_id {
            Some(stream) => [stream].into(),
            // one that is not sealed can be of several, and each may have lost something else
            None => {
                let mut of = by_links(store, &sha)?;
                let streams = match &mut streams {
                    Some(streams) => streams,
                    none => none.insert(streams_of_manifests(store)?),
                };
                of.extend(streams.get(&sha).into_iter().flatten().cloned());
                of
            }
        };
        found.push(Lists {
            manifest: sha,
            streams: of,
            places,
        });
    }
    Ok(found)
}

/// The streams of a manifest, by all that is left: its links, its own words, the streams' lists.
pub(super) fn streams_that_are_left(store: &CegStore, sha: &Sha) -> Result<BTreeSet<String>> {
    let mut streams = by_links(store, sha)?;
    if let Some(len) = left(row_of(store, sha))?
        .filter(|r| r.kind == "chunk_dag")
        .and_then(|r| r.piece)
        .and_then(|n| usize::try_from(n).ok())
    {
        let bytes = left(store.read_piece(sha, 0, len))?;
        let manifest = bytes.and_then(|b| ChunkManifest::from_manifest_bytes(&b).ok());
        streams.extend(manifest.and_then(|m| m.stream_id));
    }
    streams.extend(streams_of_manifests(store)?.remove(sha).unwrap_or_default());
    Ok(streams)
}

/// By the links of it that are left: each names its stream.
pub(super) fn by_links(store: &CegStore, manifest: &Sha) -> Result<BTreeSet<String>> {
    let mut streams = BTreeSet::new();
    for k in under(store, spaces::DAG_CHUNK, manifest)? {
        if let Some(link) = left(store.fact(spaces::DAG_CHUNK, &k))? {
            if let Some((_, stream)) = left(link_of(link).map(Some))? {
                streams.insert(stream);
            }
        }
    }
    Ok(streams)
}

/// By the streams that are left, and the manifests that each says it has.
fn streams_of_manifests(store: &CegStore) -> Result<BTreeMap<Sha, BTreeSet<String>>> {
    let mut of: BTreeMap<Sha, BTreeSet<String>> = BTreeMap::new();
    for k in under(store, spaces::STREAM, &[])? {
        let Some(stream) = left(get::<Stream>(store, spaces::STREAM, &k))? else {
            continue;
        };
        for m in under(store, spaces::DAG_OF_STREAM, &k)? {
            of.entry(sha_at(&m, 32)?)
                .or_default()
                .insert(stream.stream.clone());
        }
    }
    Ok(of)
}
