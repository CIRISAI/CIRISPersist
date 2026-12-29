//! **Where facts were lost:** which files have a chunk, read from the manifests themselves.
//!
//! A chunk's links and places are facts, and a lost one answers "no other file has this chunk". A withdrawal asks that before it
//! deletes, and the second file would be broken. But a manifest lists its chunks, and its bytes are a piece. So in this
//! state, and only in it, the two reads that a delete asks look here too. **It reads every manifest that is held**, at each
//! chunk.
//!
//! What cannot be read here is passed over: the answer may still lack a file, and is counted as such.
use std::collections::BTreeMap;

use ceg_store::{Error, Result};

use super::facts::*;
use super::work::row_of;
use crate::federation::{ChunkManifest, ChunkRef};
use crate::store::ceg::{spaces, CegStore};

/// A manifest that is held and lists the chunk.
pub(super) struct Lists {
    pub manifest: Sha,
    /// The stream it is of, if anything still says so.
    pub stream: Option<String>,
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
        let stream = match manifest.stream_id {
            Some(stream) => Some(stream),
            None => match stream_of(store, &sha)? {
                Some(stream) => Some(stream),
                None => {
                    let streams = match &mut streams {
                        Some(streams) => streams,
                        none => none.insert(streams_of_manifests(store)?),
                    };
                    streams.get(&sha).cloned()
                }
            },
        };
        found.push(Lists {
            manifest: sha,
            stream,
            places,
        });
    }
    Ok(found)
}

/// By any link of it that is left: each names the stream.
pub(super) fn stream_of(store: &CegStore, manifest: &Sha) -> Result<Option<String>> {
    for k in under(store, spaces::DAG_CHUNK, manifest)? {
        if let Some(link) = left(store.fact(spaces::DAG_CHUNK, &k))? {
            if let Some((_, stream)) = left(link_of(link).map(Some))? {
                return Ok(Some(stream));
            }
        }
    }
    Ok(None)
}

/// By the streams that are left, and the manifests that each says it has.
fn streams_of_manifests(store: &CegStore) -> Result<BTreeMap<Sha, String>> {
    let mut of = BTreeMap::new();
    for k in under(store, spaces::STREAM, &[])? {
        let Some(stream) = left(get::<Stream>(store, spaces::STREAM, &k))? else {
            continue;
        };
        for m in under(store, spaces::DAG_OF_STREAM, &k)? {
            of.insert(sha_at(&m, 32)?, stream.stream.clone());
        }
    }
    Ok(of)
}
