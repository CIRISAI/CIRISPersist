//! Bytes, streams and chunks, over the store's pieces.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

// inside: the facts and their keys; writing, deleting and what an open does
pub(super) mod facts;
mod from_manifests;
mod left;
#[cfg(test)]
mod tests;
mod work;

use std::collections::{BTreeSet, HashMap};

use facts::{
    encode, first_under, get, hash, is_there, key, number, or_passed_over, sha_at, under, Batch,
    Sha,
};
pub(super) use left::Waits;
pub use left::{BytesLeft, WhyLeft};
pub(super) use work::{at_open, is_held};
use work::{NewBlob, Write};

use super::held::Statements;
use super::lost::Absence;
use super::{disk_takes_none, spaces, CegStore, Failed};
use crate::federation::blob_admit::{self, HeldStream, ItemAppended, StreamClaimWrite};
use crate::federation::steward_purge::{
    refuse_tombstoned_at_write, TombstoneFloor, TombstonedAtWrite,
};
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobBody, BlobError, BlobRange, StreamChunkRef};

type Done<T, E = BlobError> = Result<T, Failed<E>>;

/// The rows that these bytes came with, by this node's record.
fn rows_it_came_with(store: &CegStore, sha: &Sha) -> Done<Vec<Sha>> {
    let keys = under(store, spaces::BLOBS_RECEIVED, sha)?;
    keys.iter().map(|key| Ok(sha_at(key, 32)?)).collect()
}

/// The takedowns that name this blob, in order, each once, as they are now.
fn notices_of(store: &CegStore, sha: &Sha) -> Done<Vec<String>> {
    let plane = crate::federation::steward_purge::PurgePlane::Blob.as_str();
    super::erase::notices_of(store, plane, &hex::encode(sha), usize::MAX).map_err(|e| match e {
        Failed::Store(e) => Failed::Store(e),
        Failed::Own(e) => BlobError::Backend(e.to_string()).into(),
    })
}

/// **Where facts were lost:** this blob has no row, a takedown names it, and there are bytes of it. Its row may only be lost,
/// so no question takes them away. `has_blob` says yes while they are there, though no read gives them: whoever carries the
/// takedown to its end asks that first, and calls the delete only after a yes. Where nothing was lost this is never so.
fn has_bytes_without_a_row(
    s: super::held::Statements,
    absence: &Absence,
    pieces: Option<&super::footprint::PieceBytes>,
    sha: &Sha,
) -> Done<bool> {
    if absence.sure() || is_held(s.store, sha)? || work::is_going(s.store, sha)? {
        return Ok(false);
    }
    // the store may have lost its record of the file too
    let there = s.store.has_piece(sha)? || pieces.is_some_and(|p| p.has_file(sha));
    Ok(there && !notices_of(s.store, sha)?.is_empty())
}

/// Refuse bytes that a standing takedown names. Under the writer's lock, which whoever writes a takedown holds too.
fn refuse_tombstoned(
    store: &CegStore,
    absence: &Absence,
    sha: &Sha,
    floor: &TombstoneFloor,
) -> Done<()> {
    refused_at_write(store, absence, sha, floor)?.map_err(BlobError::from)?;
    Ok(())
}

/// Whether a standing takedown names these bytes. Where facts were lost, "none" is not believed.
fn refused_at_write(
    store: &CegStore,
    absence: &Absence,
    sha: &Sha,
    floor: &TombstoneFloor,
) -> Done<Result<(), TombstonedAtWrite>> {
    if !floor.plane() {
        return Ok(Ok(()));
    }
    let notices = notices_of(store, sha)?;
    if notices.is_empty() {
        absence.may_lack("the takedowns of a blob");
    }
    Ok(refuse_tombstoned_at_write(sha, notices, floor))
}

fn tier_of(function: &str, tier: &str) -> Result<CryptoTier, BlobError> {
    CryptoTier::parse_str(tier)
        .ok_or_else(|| BlobError::Backend(format!("{function}: unknown tier {tier:?}")))
}

/// A place in a stream, if its blob is held. `passes_over`: for a list, where what is damaged is as good as missing.
fn chunk_at(
    store: &CegStore,
    function: &str,
    stream: &Sha,
    seq: i64,
    passes_over: bool,
) -> Done<Option<StreamChunkRef>> {
    let place = get::<facts::Place>(store, spaces::STREAM_CHUNK, &key(&[stream, &number(seq)]));
    let place = match passes_over {
        true => or_passed_over(place)?,
        false => place?,
    };
    let Some(place) = place else { return Ok(None) };
    let row = match passes_over {
        true => or_passed_over(work::row_of(store, &place.chunk))?,
        false => work::row_of(store, &place.chunk)?,
    };
    let Some(row) = row else { return Ok(None) };
    Ok(Some(StreamChunkRef {
        seq: seq.max(0) as u64,
        chunk_sha: place.chunk,
        epoch: place.epoch.max(0) as u64,
        size_bytes: place.size.max(0) as u64,
        plaintext_size: place.plain.max(0) as u64,
        crypto_tier: tier_of(function, &row.tier)?,
        cohort_scope: row.scope,
    }))
}

/// Where facts were lost: the places of this chunk that no fact says any more and a manifest does. The epoch is the
/// manifest's, or 0 where it states none.
fn places_that_were_lost(
    store: &CegStore,
    sha: &Sha,
    places: &mut Vec<(String, StreamChunkRef)>,
) -> Done<()> {
    let Some(row) = work::row_of(store, sha)? else {
        return Ok(());
    };
    let tier = tier_of("stream_positions_of_chunk", &row.tier)?;
    for listed in from_manifests::that_list(store, sha)? {
        let each = listed.streams.iter();
        for (stream, (seq, chunk)) in each.flat_map(|s| listed.places.iter().map(move |p| (s, p))) {
            let seq = *seq;
            if places.iter().any(|(s, at)| s == stream && at.seq == seq) {
                continue;
            }
            let at = StreamChunkRef {
                seq,
                chunk_sha: *sha,
                epoch: chunk.epoch.unwrap_or(0),
                size_bytes: row.size.max(0) as u64,
                plaintext_size: u64::from(chunk.size),
                crypto_tier: tier,
                cohort_scope: row.scope.clone(),
            };
            places.push((stream.clone(), at));
        }
    }
    Ok(())
}

/// The key of a stream's head. The number runs down, so that the newest head comes first.
fn head_key(stream: &Sha, tree_size: i64) -> Vec<u8> {
    key(&[stream, &number(i64::MAX - tree_size)])
}

/// The newest head of a stream. **One that is damaged is as good as lost:** the withdrawal of the file goes on to its bytes, which then
/// wait by name ([`left`]), and the head can be offered again. That is `counted`;
/// where facts were lost the caller counts it.
fn head_of(
    store: &CegStore,
    absence: &Absence,
    counted: impl Fn(),
    stream: &Sha,
) -> ceg_store::Result<Option<facts::Head>> {
    let Some(key) = first_under(store, spaces::STREAM_HEAD, stream)? else {
        return Ok(None);
    };
    let head = or_passed_over(get(store, spaces::STREAM_HEAD, &key))?;
    if head.is_none() && absence.sure() {
        counted();
    }
    Ok(head)
}

/// The name of a stream whose hash is known, by any fact that still says it.
fn name_of(store: &CegStore, stream: &Sha) -> ceg_store::Result<Option<String>> {
    if let Some(it) = or_passed_over(get::<facts::Stream>(store, spaces::STREAM, stream))? {
        return Ok(Some(it.stream));
    }
    for k in under(store, spaces::DAG_OF_STREAM, stream)? {
        let names = from_manifests::by_links(store, &sha_at(&k, 32)?)?;
        if let Some(name) = names.into_iter().find(|n| hash(n) == *stream) {
            return Ok(Some(name));
        }
    }
    for k in under(store, spaces::STREAM_OF_CHUNK, &[])? {
        if sha_at(&k, 32)? != *stream {
            continue;
        }
        let name = or_passed_over(store.fact(spaces::STREAM_OF_CHUNK, &k))?;
        if let Some(name) = name.and_then(|n| String::from_utf8(n).ok()) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// Where the place of a chunk cannot be read or is lost: what the way back from the chunk still says of it. Its key says where, and
/// the epoch is not known.
fn place_by_the_way_back(
    store: &CegStore,
    absence: &Absence,
    counted: impl Fn(),
    chunk: &Sha,
    seq: i64,
) -> Done<Option<StreamChunkRef>> {
    let Some(row) = or_passed_over(work::row_of(store, chunk))? else {
        return Ok(None);
    };
    if absence.sure() {
        counted();
    }
    let size = row.size.max(0) as u64;
    Ok(Some(StreamChunkRef {
        seq: seq.max(0) as u64,
        chunk_sha: *chunk,
        epoch: 0,
        size_bytes: size,
        plaintext_size: size,
        crypto_tier: tier_of("a chunk's place", &row.tier)?,
        cohort_scope: row.scope,
    }))
}

/// What a read of a range found.
enum Part {
    Range(BlobRange),
    /// The bytes of a clear manifest, and the last byte of the file that is asked.
    OfTheFile(Vec<u8>, u64),
}

impl facts::BlobRow {
    fn is_clear_manifest(&self) -> bool {
        self.kind == "chunk_dag" && self.tier == "plaintext"
    }

    fn kept_elsewhere(self) -> crate::federation::ExternalRef {
        crate::federation::ExternalRef {
            uri: self.external.unwrap_or_default(),
            size_bytes: self.size.max(0) as u64,
            media_type: self.media,
        }
    }
}

/// An epoch as its author declared it.
fn declared(b: crate::federation::EpochBinding) -> (String, String, i64) {
    let epoch = i64::try_from(b.epoch).unwrap_or(i64::MAX);
    (b.community_key_id, b.minter_key_id, epoch)
}

/// Relate a manifest to its chunks, for one stream. **A number that has a link of this stream keeps it.** Two public files of
/// the same bytes have the same manifest, and each of their streams has links of its own (v63.9.0, SQLite's V320).
fn link(
    store: &CegStore,
    batch: &mut Batch,
    manifest: &Sha,
    links: &[(i64, Vec<u8>)],
    stream: &str,
) -> ceg_store::Result<()> {
    let of_stream = key(&[manifest, &hash(stream)]);
    let held = under(store, spaces::DAG_CHUNK, &of_stream)?;
    let mut there: BTreeSet<i64> = held
        .iter()
        .map(|k| facts::number_of(k))
        .collect::<ceg_store::Result<_>>()?;
    let before = there.len();
    for (seq, chunk) in links {
        if there.insert(*seq) {
            let (chunk, at) = (sha_at(chunk, 0)?, key(&[&of_stream, &number(*seq)]));
            let back = key(&[&chunk, &at]);
            batch.put(spaces::DAG_CHUNK, at, facts::link_value(&chunk, stream));
            batch.put(spaces::DAG_OF_CHUNK, back, vec![]);
        }
    }
    if there.len() > before {
        let at = key(&[&hash(stream), manifest]);
        batch.put(spaces::DAG_OF_STREAM, at, vec![]);
    }
    Ok(())
}

/// Append chunks to a stream. Every item is decided first, each over those before it. A refused one leaves nothing, and
/// if none is taken nothing is written, the stream's row neither.
fn append_chunks(
    s: &Statements,
    absence: &Absence,
    batch: blob_admit::PlannedChunkBatch,
) -> Done<Vec<(usize, ItemAppended)>> {
    let store = s.store;
    let mut write = Write::new(s);
    let id = hash(&batch.stream_id);
    let held: Option<facts::Stream> = get(store, spaces::STREAM, &id)?;
    let mut stream_changed = held.is_none();
    let mut stream = held.unwrap_or_else(|| facts::Stream {
        stream: batch.stream_id.clone(),
        scope: batch.cohort_scope.clone(),
        community: batch.claim.community_key_id.clone(),
        owner: batch.claim.owner_key_id.clone(),
        made: write.now.clone(),
        abandoned: None,
    });
    let as_held = HeldStream {
        cohort_scope: stream.scope.clone(),
        community_key_id: stream.community.clone(),
        owner_key_id: stream.owner.clone(),
        abandoned: stream.abandoned.is_some(),
    };
    if blob_admit::stream_claim_verdict(&batch, &as_held)? == StreamClaimWrite::Adopt {
        stream.owner.clone_from(&batch.claim.owner_key_id);
        stream_changed = true;
    }

    let count_key = key(&[&id, &number(batch.epoch_i64)]);
    let mut count: i64 = get(store, spaces::STREAM_COUNT, &count_key)?.unwrap_or(0);
    let counted = count;
    let binding = batch.binding.clone().map(declared);
    let mut places: HashMap<i64, (Sha, i64)> = HashMap::new();
    let mut appended = Vec::with_capacity(batch.rows.len());
    for row in batch.rows {
        let (sha, seq) = (row.sha256, row.seq_i64);
        let at = key(&[&id, &number(seq)]);
        let place = match places.get(&seq) {
            Some(place) => Some(*place),
            None => get::<facts::Place>(store, spaces::STREAM_CHUNK, &at)?
                .map(|place| (place.chunk, place.epoch)),
        };
        // the same chunk at its place again brings its bytes back, and counts nothing
        let repair = batch.bind_as_declared && place == Some((sha, batch.epoch_i64));
        let floor = &batch.tombstones;
        let verdict = if batch.bind_as_declared && place.is_some() && !repair {
            ItemAppended::SeqConflict
        } else if let Err(t) = refused_at_write(store, absence, &sha, floor)? {
            ItemAppended::Purged(t.notice_id)
        } else if repair {
            ItemAppended::Ok
        } else if crate::federation::blobs::epoch_chunk_cap_reached(count.max(0) as u64) {
            ItemAppended::CapReached
        } else if place.is_some() {
            ItemAppended::SeqConflict
        } else if match (&binding, write.epoch_of(&sha)?) {
            (Some(to), Some(held)) => held != *to,
            _ => false,
        } {
            ItemAppended::EpochMoved
        } else {
            ItemAppended::Ok
        };
        if verdict == ItemAppended::Ok {
            if !repair {
                count += 1;
                places.insert(seq, (sha, batch.epoch_i64));
                let place = encode(&facts::Place {
                    chunk: sha,
                    epoch: batch.epoch_i64,
                    size: row.size_bytes,
                    plain: row.plaintext_i64,
                    made: write.now.clone(),
                })?;
                let back = key(&[&sha, &at]);
                let stream = batch.stream_id.clone().into_bytes();
                write.batch.put(spaces::STREAM_CHUNK, at, place);
                write.batch.put(spaces::STREAM_OF_CHUNK, back, stream);
            }
            write.blob(NewBlob {
                sha,
                kind: row.storage_kind,
                bytes: row.bytes_inline,
                external: row.external_ref,
                size: row.size_bytes,
                media: None,
                scope: &batch.cohort_scope,
                tier: &batch.tier,
                author: batch.claim.owner_key_id.as_deref(),
                group: batch.claim.community_key_id.as_deref(),
            })?;
            if let Some(to) = &binding {
                write.bind(&sha, to)?;
            }
        }
        appended.push((row.slot, verdict));
    }
    if appended.iter().any(|(_, a)| *a == ItemAppended::Ok) {
        if stream_changed {
            write
                .batch
                .put(spaces::STREAM, id.to_vec(), encode(&stream)?);
        }
        if count > counted {
            write
                .batch
                .put(spaces::STREAM_COUNT, count_key, encode(&count)?);
        }
        write.finish()?;
    }
    Ok(appended)
}

// What the engine asks and no trait has.
impl CegBackend {
    pub(crate) async fn pinned_blob_bytes(
        &self,
        media_types: &[String],
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("pinned_blob_bytes")
    }
}

impl CegBackend {
    // Backend

    pub(crate) async fn trace_blob_held(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::store::Error> {
        self.has_blob(sha256)
            .await
            .map_err(|e| crate::store::Error::Backend(format!("trace_blob_held: {e}")))
    }

    pub(crate) async fn discard_trace_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::store::Error> {
        let sha = *sha256;
        self.statements("discard_trace_blob", move |s| {
            // A statement that is put waits for this lock. It is seen here, or it comes after the bytes have gone, and
            // then its door stores them again.
            let alone = s.lock();
            if !s.states_digest(&sha)? {
                work::delete(s.store, &alone, &sha)?;
            }
            Ok::<_, Failed<crate::store::Error>>(())
        })
        .await
    }

    pub(crate) async fn store_trace_blob(
        &self,
        sha256: &[u8; 32],
        blob: Vec<u8>,
        cohort_scope: &str,
        group_key_id: Option<&str>,
        author_key_id: &str,
    ) -> Result<(), crate::store::Error> {
        crate::federation::trace_blob_floor::store_trace_blob_on(
            self,
            sha256,
            blob,
            cohort_scope,
            group_key_id,
            author_key_id,
        )
        .await
    }

    // FederationDirectory

    pub(crate) async fn dag_streams_naming(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<String>>, crate::federation::Error> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("dag_streams_naming", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks. A damaged link is an error here
            absence.may_lack("dag_streams_naming");
            let mut streams = BTreeSet::new();
            if !absence.sure() {
                let listed = from_manifests::that_list(store, &sha)?;
                streams.extend(listed.into_iter().flat_map(|l| l.streams));
            }
            streams.extend(facts::links_to(store, &sha)?.into_iter().map(|l| l.1));
            streams.extend(facts::links_of(store, &sha)?.into_iter().map(|l| l.2));
            Ok(Some(streams.into_iter().collect()))
        })
        .await
    }

    pub(crate) async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        let sha = *chunk_sha256;
        let absence = self.absence();
        self.store("dag_manifests_of_chunk", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks
            absence.may_lack("dag_manifests_of_chunk");
            let mut manifests = BTreeSet::new();
            if !absence.sure() {
                let listed = from_manifests::that_list(store, &sha)?;
                manifests.extend(listed.into_iter().map(|l| l.manifest));
            }
            manifests.extend(facts::links_to(store, &sha)?.into_iter().map(|l| l.0));
            for k in under(store, spaces::CHILD_ROOT, &sha)? {
                manifests.insert(sha_at(&k, 32)?);
            }
            Ok(manifests.into_iter().collect())
        })
        .await
    }

    // HeldBlobScope

    pub(crate) async fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("held_blob_cohort_scope")
    }

    pub(crate) async fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::holding_claim::ClaimScope>, crate::federation::Error>
    {
        not_yet("held_claim_scope")
    }

    // BlobStorage

    pub(crate) async fn blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("blob_cohort_scope")
    }

    pub(crate) async fn blob_crypto_tier(
        &self,
        sha256: &[u8; 32],
    ) -> Result<
        Option<crate::federation::types::cohort_scope::CryptoTier>,
        crate::federation::BlobError,
    > {
        not_yet("blob_crypto_tier")
    }

    pub(crate) async fn delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        let sha = *sha256;
        let (absence, open) = (self.absence(), self.open.clone());
        self.statements("delete_blob", move |s| {
            if !absence.sure() {
                open.waits.stated(&s)?;
            }
            let alone = s.lock();
            let said = has_bytes_without_a_row(s, &absence, open.pieces.as_deref(), &sha)?;
            // The answer is that nothing was deleted, and [`CegBackend::bytes_left`] says why.
            if (said || is_held(s.store, &sha)?) && open.waits.has_to(&s, &absence, &sha)? {
                return Ok(false);
            }
            // asked before, for a delete that gets no further than its facts has taken these too
            let rows = rows_it_came_with(s.store, &sha)?;
            let deleted = work::delete(s.store, &alone, &sha);
            if deleted.as_ref().is_err_and(disk_takes_none) {
                // the row can have gone, and the bytes are still in a file: the host is told, and the upkeep takes them away
                open.waits.go_later_if_going(s.store)?;
                let noted = super::erase::a_delete_was_refused(s.store, &sha, &rows);
                noted.map_err(|e| match e {
                    Failed::Store(e) => Failed::Store(e),
                    Failed::Own(e) => BlobError::Backend(e.to_string()).into(),
                })?;
            }
            let deleted = deleted?;
            open.waits.has_gone(s.store, &sha);
            Ok(deleted || said)
        })
        .await
    }

    pub(crate) async fn announce_held_blob(
        &self,
        sha256: &[u8; 32],
        author_key_id: &str,
        floor: crate::federation::StorageFloor,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("announce_held_blob")
    }

    pub(crate) async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        let epoch = i64::try_from(group_dek_ref.epoch).map_err(|_| {
            BlobError::InvalidArgument(
                "group_dek_epoch exceeds i64 — federation_scope_blobs.group_dek_epoch is INTEGER"
                    .into(),
            )
        })?;
        let came = crate::host::clock::now().timestamp_millis();
        self.statements("put_scope_blob", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = facts::symbol_key(&record_id, symbol_index);
            // the first one stays
            if is_there(store, spaces::SCOPE_BLOB, &at)? {
                return Ok(());
            }
            let value = facts::symbol_value(&nonce, &tag, epoch, came, &ciphertext);
            let mut batch = facts::Batch::default();
            batch.put(spaces::SCOPE_BLOB, at, value);
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        let absence = self.absence();
        self.store("get_scope_blob", move |store| {
            let at = facts::symbol_key(&record_id, symbol_index);
            let held = store.fact(spaces::SCOPE_BLOB, &at)?;
            if held.is_none() {
                absence.may_lack("get_scope_blob");
            }
            Ok(held
                .map(|v| facts::symbol_of(symbol_index, &v))
                .transpose()?)
        })
        .await
    }

    pub(crate) async fn list_scope_blob_symbols(
        &self,
        record_id: [u8; 32],
    ) -> Result<Vec<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        not_yet("list_scope_blob_symbols")
    }

    pub(crate) async fn evict_scope_blobs(
        &self,
        max_symbols: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("evict_scope_blobs")
    }

    pub(crate) async fn list_at_rest_blobs_for_recipients(
        &self,
        recipient_key_ids: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("list_at_rest_blobs_for_recipients")
    }

    pub(crate) async fn seal_stream_with_scope(
        &self,
        stream_id: &str,
        spec: crate::federation::ManifestRowSpec,
        media_type: Option<&str>,
        cohort_scope: &str,
        floor: crate::federation::StorageFloor,
        binding: Option<crate::federation::EpochBinding>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("seal_stream_with_scope")
    }

    pub(crate) async fn manifest_children(
        &self,
        root_sha256: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        not_yet("manifest_children")
    }

    pub(crate) async fn record_manifest_child(
        &self,
        root_sha256: &[u8; 32],
        index: u64,
        child_sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("record_manifest_child")
    }

    pub(crate) async fn abandon_stream_floor(
        &self,
        stream_id: &str,
        owner_key_id: &str,
    ) -> Result<crate::federation::AbandonFloorReport, crate::federation::BlobError> {
        not_yet("abandon_stream_floor")
    }

    pub(crate) async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        let stream = stream_id.to_owned();
        let absence = self.absence();
        self.statements("stream_chunks", move |s| {
            // SQLite reads all of this in one view
            let (store, _no_changes) = (s.store, s.lock());
            let id = hash(&stream);
            absence.may_lack("stream_chunks");
            let (mut chunks, mut lacks) = (vec![], !absence.sure());
            for k in under(store, spaces::STREAM_CHUNK, &id)? {
                let at = facts::number_of(&k)?;
                let chunk = chunk_at(store, "stream_chunks", &id, at, true)?;
                lacks |= chunk.is_none() && {
                    let place = get::<facts::Place>(store, spaces::STREAM_CHUNK, &k);
                    or_passed_over(place)?.is_none()
                };
                chunks.extend(chunk);
            }
            if lacks {
                // A withdrawal takes only what is in this list. It reads the ways back of every chunk that is held. Not the
                // manifest: that is text of its producer, and can name anybody's bytes.
                for k in under(store, spaces::STREAM_OF_CHUNK, &[])? {
                    let (chunk, of) = (sha_at(&k, 0)?, sha_at(&k, 32)?);
                    let seq = facts::number_of(&k)?;
                    let there = |c: &StreamChunkRef| c.seq == seq.max(0) as u64;
                    if of == id && !chunks.iter().any(there) {
                        chunks.extend(place_by_the_way_back(
                            store,
                            &absence,
                            || absence.left_out("stream_chunks"),
                            &chunk,
                            seq,
                        )?);
                    }
                }
                chunks.sort_by_key(|c| c.seq);
            }
            let row = get::<facts::Stream>(store, spaces::STREAM, &id);
            let row = or_passed_over(row)?;
            Ok(crate::federation::StreamChunks {
                chunks,
                sth_tree_size: head_of(store, &absence, || absence.left_out("stream_chunks"), &id)?
                    .map(|h| h.size.max(0) as u64),
                stream: row.map(|r| crate::federation::StreamHead {
                    cohort_scope: r.scope,
                    community_key_id: r.community,
                    owner_key_id: r.owner,
                }),
            })
        })
        .await
    }

    pub(crate) async fn stream_chunk_at(
        &self,
        stream_id: &str,
        seq: u64,
    ) -> Result<Option<crate::federation::StreamChunkRef>, crate::federation::BlobError> {
        let id = hash(stream_id);
        let seq = i64::try_from(seq).map_err(|_| {
            BlobError::InvalidArgument(
                "stream_chunk_at: seq exceeds i64 — federation_stream_chunks.seq is INTEGER".into(),
            )
        })?;
        let absence = self.absence();
        self.store("stream_chunk_at", move |store| {
            let at = chunk_at(store, "stream_chunk_at", &id, seq, false)?;
            if at.is_none() {
                absence.may_lack("stream_chunk_at");
            }
            Ok(at)
        })
        .await
    }

    pub(crate) async fn dag_chunks_of_manifest(
        &self,
        manifest_sha: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        let sha = *manifest_sha;
        let absence = self.absence();
        self.store("dag_chunks_of_manifest", move |store| {
            absence.may_lack("dag_chunks_of_manifest");
            // once, though each stream of the manifest has a link of its own
            let mut chunks = BTreeSet::new();
            for k in under(store, spaces::DAG_CHUNK, &sha)? {
                if let Some(link) = or_passed_over(store.fact(spaces::DAG_CHUNK, &k))? {
                    let seq = u64::try_from(facts::number_of(&k)?).unwrap_or(0);
                    chunks.insert((seq, facts::link_of(link)?.0));
                }
            }
            Ok(chunks.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn list_unlinked_chunk_dags(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("list_unlinked_chunk_dags")
    }

    pub(crate) async fn held_blob_claim_window(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
        holder: &str,
    ) -> Result<Vec<([u8; 32], bool)>, crate::federation::BlobError> {
        not_yet("held_blob_claim_window")
    }

    pub(crate) async fn link_dag_chunks_if_exact(
        &self,
        manifest_sha: &[u8; 32],
        stream_id: &str,
        chunks: &[(u64, [u8; 32])],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("link_dag_chunks_if_exact")
    }

    pub(crate) async fn dag_link_backfill_cursor(
        &self,
    ) -> Result<Option<[u8; 32]>, crate::federation::BlobError> {
        not_yet("dag_link_backfill_cursor")
    }

    pub(crate) async fn set_dag_link_backfill_cursor(
        &self,
        after: Option<[u8; 32]>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("set_dag_link_backfill_cursor")
    }

    pub(crate) async fn stream_positions_of_chunk(
        &self,
        chunk_sha: &[u8; 32],
    ) -> Result<Vec<(String, crate::federation::StreamChunkRef)>, crate::federation::BlobError>
    {
        let sha = *chunk_sha;
        let absence = self.absence();
        self.store("stream_positions_of_chunk", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks
            absence.may_lack("stream_positions_of_chunk");
            let mut places = vec![];
            for k in under(store, spaces::STREAM_OF_CHUNK, &sha)? {
                const HERE: &str = "stream_positions_of_chunk";
                let (id, seq) = (sha_at(&k, 32)?, facts::number_of(&k)?);
                let stream = match store.fact(spaces::STREAM_OF_CHUNK, &k) {
                    // where nothing else has the name it is an error, and nothing is deleted
                    Err(e @ ceg_store::Error::Damaged { .. }) => name_of(store, &id)?.ok_or(e)?,
                    stream => match stream? {
                        Some(stream) => String::from_utf8(stream)
                            .map_err(|_| ceg_store::Error::Invalid("a place of a chunk"))?,
                        None => continue,
                    },
                };
                let place = key(&[&id, &number(seq)]);
                let place = get::<facts::Place>(store, spaces::STREAM_CHUNK, &place);
                let at = match or_passed_over(place)? {
                    Some(_) => chunk_at(store, HERE, &id, seq, false)?,
                    // whoever is about to delete the chunk has to hear of it
                    None => place_by_the_way_back(
                        store,
                        &absence,
                        || absence.left_out("stream_positions_of_chunk"),
                        &sha,
                        seq,
                    )?,
                };
                places.extend(at.filter(|at| at.chunk_sha == sha).map(|at| (stream, at)));
            }
            if !absence.sure() {
                places_that_were_lost(store, &sha, &mut places)?;
            }
            places.sort_by(|a, b| (&a.0, a.1.seq).cmp(&(&b.0, b.1.seq)));
            Ok(places)
        })
        .await
    }

    pub(crate) async fn promote_adopted_manifest_to_dag(
        &self,
        sha256: &[u8; 32],
        stream_id: &str,
        expected_chunk_count: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("promote_adopted_manifest_to_dag")
    }

    pub(crate) async fn blob_associations(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<(String, Option<String>)>, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("blob_associations", move |store| {
            absence.may_lack("blob_associations");
            let mut rooms = vec![];
            for k in under(store, spaces::BLOB_ROOM, &sha)? {
                let room = get::<facts::Room>(store, spaces::BLOB_ROOM, &k);
                if let Some(r) = or_passed_over(room)? {
                    rooms.push((r.scope, r.group));
                }
            }
            rooms.sort_unstable();
            let group = |g: String| (!g.is_empty()).then_some(g);
            Ok(rooms.into_iter().map(|(s, g)| (s, group(g))).collect())
        })
        .await
    }

    pub(crate) async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("blob_provenance", move |store| {
            let Some(row) = work::row_of(store, &sha)? else {
                absence.may_lack("blob_provenance");
                return Ok(None);
            };
            let bound: Option<facts::Bound> = get(store, spaces::BLOB_EPOCH, &sha)?;
            Ok(Some(crate::federation::BlobProvenanceRow {
                author_key_id: row.author,
                cohort_scope: row.scope,
                community_key_id: bound.map(|b| b.community),
                group_key_id: row.group,
            }))
        })
        .await
    }

    pub(crate) async fn blob_head(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobHead>, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("blob_head", move |store| {
            let Some(row) = work::row_of(store, &sha)? else {
                absence.may_lack("blob_head");
                return Ok(None);
            };
            Ok(Some(crate::federation::BlobHead {
                crypto_tier: tier_of("blob_head", &row.tier)?,
                storage_kind: row.kind,
                cohort_scope: row.scope,
                size_bytes: row.size.max(0) as u64,
            }))
        })
        .await
    }

    pub(crate) async fn seal_stream(
        &self,
        stream_id: &str,
    ) -> Result<[u8; 32], crate::federation::BlobError> {
        not_yet("seal_stream")
    }

    pub(crate) async fn latest_stream_sth(
        &self,
        stream_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::federation::BlobError>
    {
        use crate::federation::stream_sth as sth;
        let (id, absence) = (hash(stream_id), self.absence());
        let Some(head) = self
            .store("latest_stream_sth", move |store| {
                let head = head_of(
                    store,
                    &absence,
                    || absence.left_out("latest_stream_sth"),
                    &id,
                )?;
                if head.is_none() {
                    absence.may_lack("latest_stream_sth");
                }
                Ok::<_, Failed<BlobError>>(head)
            })
            .await?
        else {
            return Ok(None);
        };
        let wrong = |what: &str| BlobError::Backend(format!("latest_stream_sth: {what}"));
        let at = chrono::DateTime::parse_from_rfc3339(&head.signed_at)
            .map_err(|e| wrong(&e.to_string()))?
            .with_timezone(&chrono::Utc);
        Ok(Some(ciris_verify_core::transparency::SignedTreeHead {
            log_id: sth::log_id_for_stream(stream_id),
            tree_size: u64::try_from(head.size).map_err(|_| wrong("negative tree_size"))?,
            root_hash: sth::root_hash_from_bytes(&head.root)?,
            timestamp: crate::verify::utc::to_verify(at).map_err(|e| wrong(&e.to_string()))?,
            signature: sth::deserialize_signature(&head.signature)?,
            witness_signatures: sth::deserialize_witness_signatures(&head.witnesses)?,
        }))
    }

    pub(crate) async fn stream_inclusion_proof(
        &self,
        stream_id: &str,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Option<ciris_verify_core::transparency::MerkleProof>, crate::federation::BlobError>
    {
        not_yet("stream_inclusion_proof")
    }

    pub(crate) async fn stream_consistency_proof(
        &self,
        stream_id: &str,
        from_size: u64,
        to_size: u64,
    ) -> Result<
        Option<ciris_verify_core::transparency::ConsistencyProof>,
        crate::federation::BlobError,
    > {
        not_yet("stream_consistency_proof")
    }

    pub(crate) async fn put_delivery_receipt(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("put_delivery_receipt")
    }

    pub(crate) async fn list_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<Vec<crate::federation::stream_receipt::DeliveryReceipt>, crate::federation::BlobError>
    {
        not_yet("list_delivery_receipts_for")
    }

    pub(crate) async fn list_stored_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<
        Vec<crate::federation::stream_receipt::StoredDeliveryReceipt>,
        crate::federation::BlobError,
    > {
        not_yet("list_stored_delivery_receipts_for")
    }

    pub(crate) async fn get_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobBody>, crate::federation::BlobError> {
        let sha = *sha256;
        // No counter of reads: only SQLite's `sweep_candidates` reads it, and nothing calls that (`BLOBS.md`,
        // section 2).
        let absence = self.absence();
        self.statements("get_blob", move |s| {
            let Some(row) = work::row_of(s.store, &sha)? else {
                absence.may_lack("get_blob");
                return Ok(None);
            };
            let Some(len) = row.piece else {
                return Ok(Some(BlobBody::External(row.kept_elsewhere())));
            };
            let Some(body) =
                work::read(&s, &absence, || absence.may_lack("get_blob"), &sha, 0, len)?
            else {
                return Ok(None);
            };
            // a sealed manifest is only bytes here
            Ok(Some(if row.is_clear_manifest() {
                BlobBody::ChunkDag(
                    crate::federation::blobs::ChunkManifest::from_manifest_bytes(&body)?,
                )
            } else {
                BlobBody::Inline(body)
            }))
        })
        .await
    }

    pub(crate) async fn get_blob_range(
        &self,
        sha256: &[u8; 32],
        range_start: u64,
        range_end_inclusive: u64,
    ) -> Result<Option<crate::federation::BlobRange>, crate::federation::BlobError> {
        if range_start > range_end_inclusive {
            return Err(BlobError::InvalidArgument("range_start > range_end".into()));
        }
        let (sha, absence) = (*sha256, self.absence());
        let part = self
            .statements("get_blob_range", move |s| {
                let Some(row) = work::row_of(s.store, &sha)? else {
                    absence.may_lack("get_blob_range");
                    return Ok(None);
                };
                let size = row.size.max(0) as u64;
                if range_start >= size {
                    return Err(BlobError::RangeNotSatisfiable { range_start, size }.into());
                }
                let end = range_end_inclusive.min(size - 1);
                let Some(len) = row.piece else {
                    return Ok(Some(Part::Range(BlobRange::External {
                        external_ref: row.kept_elsewhere(),
                        range_start,
                        range_end_inclusive: end,
                    })));
                };
                if row.is_clear_manifest() {
                    let body = work::read(
                        &s,
                        &absence,
                        || absence.may_lack("get_blob_range"),
                        &sha,
                        0,
                        len,
                    )?;
                    return Ok(body.map(|b| Part::OfTheFile(b, end)));
                }
                let part = work::read(
                    &s,
                    &absence,
                    || absence.may_lack("get_blob_range"),
                    &sha,
                    range_start,
                    end - range_start + 1,
                )?;
                Ok(part.map(|b| Part::Range(BlobRange::Inline(b))))
            })
            .await?;
        Ok(match part {
            None => None,
            Some(Part::Range(range)) => Some(range),
            // a range of a clear manifest is a range of its file, as in SQLite
            Some(Part::OfTheFile(manifest, end)) => {
                use crate::federation::blobs;
                let manifest = blobs::ChunkManifest::from_manifest_bytes(&manifest)?;
                let of = blobs::assemble_chunk_dag_range(self, &manifest, range_start, end);
                Some(BlobRange::Inline(of.await?))
            }
        })
    }

    pub(crate) async fn has_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        let (pieces, open) = (self.open.pieces.clone(), self.open.clone());
        self.statements("has_blob", move |s| {
            let store = s.store;
            if is_held(store, &sha)? {
                return Ok(true);
            }
            let named = !notices_of(store, &sha)?.is_empty();
            if named && !absence.sure() && !work::is_going(store, &sha)? {
                // the files say it, so a "no" is no guess
                return has_bytes_without_a_row(s, &absence, pieces.as_deref(), &sha);
            }
            // Whoever deletes asks this first, and calls no delete after a "no". So where bytes without a row have to go,
            // because a delete was cut or a takedown names them, they go here, and the "no" is true. The store may have no
            // record of the file (`BLOBS.md`, section 4a). SQLite has no bytes without a row.
            if named || work::is_going(store, &sha)? {
                let _alone = s.lock();
                // a takedown can be reversed, and then a write may have been under way
                if is_held(store, &sha)? {
                    return Ok(true);
                }
                match store.remove_piece(&sha) {
                    Ok(_) => open.waits.has_gone(store, &sha),
                    // There is no such blob, and that is the answer. The upkeep takes the bytes away.
                    Err(e) if disk_takes_none(&e) => {
                        let of_a_file = pieces.as_deref().is_some_and(|p| p.has_file(&sha));
                        if of_a_file || store.has_piece(&sha)? {
                            open.waits.go_later(store, sha);
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
                return Ok(false);
            }
            // a "no" keeps whoever deletes from calling the delete
            absence.may_lack("has_blob");
            Ok(false)
        })
        .await
    }

    pub(crate) async fn evict_actor(
        &self,
        attesting_key_id: &str,
        signer: &crate::signing::LocalSigner,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        not_yet("evict_actor")
    }

    // RoomEvictionStore

    pub(crate) async fn evict_selected_room_epochs(
        &self,
        eviction: crate::federation::sweep_plan::RoomChunkEviction,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("evict_selected_room_epochs")
    }

    // BlobFloorStore

    pub(crate) async fn store_planned_chunk_batch(
        &self,
        batch: crate::federation::blob_admit::PlannedChunkBatch,
    ) -> Result<
        Vec<(usize, crate::federation::blob_admit::ItemAppended)>,
        crate::federation::BlobError,
    > {
        // these read keys of streams and rooms, which nothing writes here yet: every answer but this would be wrong
        if batch.claim.stream_key.is_some() || (batch.binding.is_some() && !batch.bind_as_declared)
        {
            return not_yet("store_planned_chunk_batch");
        }
        let absence = self.absence();
        self.statements("store_planned_chunk_batch", move |s| {
            append_chunks(&s, &absence, batch)
        })
        .await
    }

    pub(crate) async fn read_stream_chunk_hashes(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("read_stream_chunk_hashes")
    }

    pub(crate) async fn stream_manifests(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let id = hash(stream_id);
        let absence = self.absence();
        self.store("stream_manifests", move |store| {
            absence.may_lack("stream_manifests");
            let keys = under(store, spaces::DAG_OF_STREAM, &id)?;
            let manifests: ceg_store::Result<_> = keys.iter().map(|k| sha_at(k, 32)).collect();
            Ok(manifests?)
        })
        .await
    }

    pub(crate) async fn streams_of_manifest(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("streams_of_manifest", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks
            absence.may_lack("streams_of_manifest");
            let mut streams = BTreeSet::new();
            for stream in facts::streams_of(store, &sha)? {
                streams.insert(match stream {
                    Ok(name) => name,
                    // where nothing else has the name it is an error, and nothing is deleted
                    Err((of, e)) => name_of(store, &of)?.ok_or(e)?,
                });
            }
            if !absence.sure() {
                streams.extend(from_manifests::streams_that_are_left(store, &sha)?);
            }
            Ok(streams.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn store_stream_sth(
        &self,
        sth: crate::federation::blob_admit::PlannedSth<'_>,
    ) -> Result<Option<Vec<u8>>, crate::federation::BlobError> {
        let at = head_key(&hash(sth.stream_id), sth.tree_size_i64);
        let signed_at = crate::verify::utc::from_verify(sth.sth.timestamp)
            .map_err(|e| BlobError::Backend(format!("put_stream_sth: {e}")))?;
        let head = facts::Head {
            size: sth.tree_size_i64,
            root: sth.sth.root_hash.to_vec(),
            signed_at: signed_at.to_rfc3339(),
            producer: sth.producer_key_id.to_owned(),
            signature: sth.signature_blob,
            witnesses: sth.witness_json,
        };
        self.statements("store_stream_sth", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // one that is damaged gives way
            let held = get::<facts::Head>(store, spaces::STREAM_HEAD, &at);
            if let Some(held) = or_passed_over(held)? {
                return Ok(Some(held.root));
            }
            let mut batch = Batch::default();
            batch.put(spaces::STREAM_HEAD, at, encode(&head)?);
            batch.write(store)?;
            Ok(None)
        })
        .await
    }

    pub(crate) async fn store_delivery_receipt(
        &self,
        planned: crate::federation::blob_admit::PlannedReceipt<'_>,
    ) -> Result<crate::federation::blob_admit::ReceiptWrite, crate::federation::BlobError> {
        not_yet("store_delivery_receipt")
    }

    // BlobWriteStore

    pub(crate) async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        // SQLite looks for a custody receipt among the attestations, in the same transaction. No code writes one
        // there any more (receipts are statements, and it does not look at those), so it never finds one. Should
        // attestations ever hold receipts again, the look belongs here, under the writer's lock.
        self.delete_blob(sha256).await
    }

    pub(crate) async fn store_planned_blob(
        &self,
        planned: crate::federation::blob_admit::PlannedBlob,
    ) -> Result<(), crate::federation::BlobError> {
        let absence = self.absence();
        self.statements("store_planned_blob", move |s| {
            let store = s.store;
            let mut write = Write::new(&s);
            let r = planned.row;
            refuse_tombstoned(store, &absence, &r.sha256, &planned.tombstones)?;
            write.blob(NewBlob {
                sha: r.sha256,
                kind: &r.storage_kind,
                bytes: r.bytes_inline,
                external: r.external_ref,
                size: r.size_bytes,
                media: r.media_type,
                scope: &r.cohort_scope,
                tier: &r.tier,
                author: r.author_key_id.as_deref(),
                group: r.group_key_id.as_deref(),
            })?;
            if planned.associate {
                let (scope, group) = (r.cohort_scope, r.group_key_id.unwrap_or_default());
                let at = key(&[&r.sha256, &facts::room(&scope, &group)]);
                if !is_there(store, spaces::BLOB_ROOM, &at)? {
                    let room = encode(&facts::Room { scope, group })?;
                    write.batch.put(spaces::BLOB_ROOM, at, room);
                }
            }
            if let Some(b) = planned.binding {
                write.bind(&r.sha256, &declared(b))?;
            }
            Ok(write.finish()?)
        })
        .await
    }

    pub(crate) async fn store_planned_announcement(
        &self,
        planned: crate::federation::blob_admit::PlannedAnnouncement,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("store_planned_announcement")
    }

    pub(crate) async fn store_planned_dag(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        let absence = self.absence();
        self.statements("store_planned_dag", move |s| {
            let store = s.store;
            let mut write = Write::new(&s);
            for row in &planned.rows {
                refuse_tombstoned(store, &absence, &row.sha256, &planned.tombstones)?;
            }
            let manifest = planned.manifest_sha();
            for row in planned.rows {
                write.blob(NewBlob {
                    sha: row.sha256,
                    kind: row.storage_kind,
                    bytes: row.bytes_inline,
                    external: row.external_ref,
                    size: row.size_bytes,
                    media: None,
                    // the columns' defaults: SQLite's statement names neither
                    scope: "federation",
                    tier: "plaintext",
                    author: None,
                    group: None,
                })?;
            }
            if let Some(manifest) = manifest {
                link(
                    store,
                    &mut write.batch,
                    &manifest,
                    &planned.links,
                    &planned.link_stream,
                )?;
            }
            Ok(write.finish()?)
        })
        .await
    }

    pub(crate) async fn store_planned_dag_over_held(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("store_planned_dag_over_held")
    }

    pub(crate) async fn store_planned_seal(
        &self,
        planned: crate::federation::blob_admit::PlannedSeal,
    ) -> Result<crate::federation::blob_admit::SealWrite, crate::federation::BlobError> {
        not_yet("store_planned_seal")
    }

    // ManifestBlobs

    pub(crate) async fn manifest_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        match self.get_blob(sha256).await {
            Ok(Some(BlobBody::Inline(bytes))) => Ok(Some(bytes)),
            Ok(_) => Ok(None),
            Err(e) => Err(crate::federation::Error::Backend(format!(
                "manifest blob: {e}"
            ))),
        }
    }

    // TreeCacheStore

    pub(crate) async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        let sha = *sha256;
        let line = facts::Cached {
            row: row_hex.to_owned(),
            own,
            size: i64::try_from(size_bytes).unwrap_or(i64::MAX),
            minute,
        };
        self.statements("tree_cache_note", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            batch.put(spaces::TREE_CACHE, sha.to_vec(), encode(&line)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn tree_cache_touch(
        &self,
        sha256: &[u8; 32],
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        let sha = *sha256;
        self.statements("tree_cache_touch", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let line: Option<facts::Cached> = get(store, spaces::TREE_CACHE, &sha)?;
            let Some(line) = line.filter(|l| l.minute < minute) else {
                return Ok(());
            };
            let mut batch = Batch::default();
            let line = encode(&facts::Cached { minute, ..line })?;
            batch.put(spaces::TREE_CACHE, sha.to_vec(), line);
            match batch.write(store) {
                // whoever asks reads the bytes next, and is to have them. The time stays as it was
                Err(e) if disk_takes_none(&e) => Ok(()),
                done => Ok(done?),
            }
        })
        .await
    }

    pub(crate) async fn tree_cache_entries(
        &self,
    ) -> Result<Vec<crate::ask::tree_cache::CacheEntry>, crate::federation::BlobError> {
        let (absence, open) = (self.absence(), self.open.clone());
        self.statements("tree_cache_entries", move |s| {
            let store = s.store;
            absence.may_lack("tree_cache_entries");
            let mut entries = vec![];
            for k in under(store, spaces::TREE_CACHE, &[])? {
                let sha256 = sha_at(&k, 0)?;
                // Whoever makes room signs that a list is not here, asks for its delete, and signs that it is here after all if
                // that waits. So one that was asked for and still waits is not offered again.
                if !is_held(store, &sha256)? || open.waits.still(&s, &absence, &sha256)? {
                    continue;
                }
                let line = get::<facts::Cached>(store, spaces::TREE_CACHE, &k);
                let Some(line) = or_passed_over(line)? else {
                    continue;
                };
                entries.push(crate::ask::tree_cache::CacheEntry {
                    sha256,
                    size_bytes: u64::try_from(line.size).unwrap_or(0),
                    own: line.own,
                    last_served_min: line.minute,
                });
            }
            Ok(entries)
        })
        .await
    }

    pub(crate) async fn tree_cache_forget(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        let sha = *sha256;
        self.statements("tree_cache_forget", move |s| {
            let (store, _alone) = (s.store, s.lock());
            if is_held(store, &sha)? || !is_there(store, spaces::TREE_CACHE, &sha)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.delete(spaces::TREE_CACHE, sha.to_vec());
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn tree_cache_delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        self.delete_blob_unless_claimed(sha256).await
    }
}

impl CegBackend {
    // BlobStorage

    pub(crate) async fn blob_first_seen_ms(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<i64>, crate::federation::BlobError> {
        let sha = *sha256;
        let absence = self.absence();
        self.store("blob_first_seen_ms", move |store| {
            // SQLite reads the system's clock for this, and here it is the host's, as for every other time
            let row = work::row_of(store, &sha)?;
            if row.is_none() {
                absence.may_lack("blob_first_seen_ms");
            }
            Ok(row
                .and_then(|r| chrono::DateTime::parse_from_rfc3339(&r.first_seen).ok())
                .map(|at| at.timestamp_millis()))
        })
        .await
    }

    // BlobFloorStore

    pub(crate) async fn stream_producer(
        &self,
        stream_id: &str,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        let id = hash(stream_id);
        let absence = self.absence();
        self.store("stream_producer", move |store| {
            let head = head_of(store, &absence, || absence.left_out("stream_producer"), &id)?;
            if head.is_none() {
                absence.may_lack("stream_producer");
            }
            Ok(head.map(|head| head.producer))
        })
        .await
    }
}

/// `held_blob_is_a_disclosure`, which the script put among the rest.
pub(super) async fn is_a_disclosure(
    ceg: &CegBackend,
    sha: Sha,
) -> Result<Option<bool>, crate::federation::Error> {
    let absence = ceg.absence();
    ceg.statements("held_blob_is_a_disclosure", move |s| {
        let Some(row) = work::row_of(s.store, &sha)? else {
            return Ok(None);
        };
        let Some(len) = row.piece.filter(|_| row.kind == "inline") else {
            return Ok(Some(false));
        };
        // most blobs are none, and show it in two bytes: a list of two or three that begins with 16 bytes
        let Some(begins) = work::read(
            &s,
            &absence,
            || absence.may_lack("held_blob_is_a_disclosure"),
            &sha,
            0,
            len.min(2),
        )?
        else {
            return Ok(None);
        };
        if ![[0x82, 0x50], [0x83, 0x50]].iter().any(|b| begins == b) {
            return Ok(Some(false));
        }
        let bytes = work::read(
            &s,
            &absence,
            || absence.may_lack("held_blob_is_a_disclosure"),
            &sha,
            0,
            len,
        )?;
        Ok(bytes.map(|b| crate::federation::erasable::is_a_disclosure(&b)))
    })
    .await
}
