//! Bytes, streams, links and seals beside SQLite, and what a cut or damage leaves.
use std::path::Path;

use ceg_store::log::Change;
use sha2::{Digest as _, Sha256};

use super::facts::*;
use super::{spaces, CegBackend, WhyLeft};
use crate::ask::tree_cache::TreeCacheStore;
use crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
use crate::federation::blob_admit::{
    BlobFloorStore, BlobWriteStore, ChunkFloorRow, PlannedBlob, PlannedBlobRow, PlannedChunkBatch,
    PlannedDag, PlannedSth,
};
use crate::federation::blobs::{
    prepare_manifest_row, ChunkManifest, ChunkRef, ManifestBlobs, StreamClaim,
};
use crate::federation::steward_purge::{ReversedTakedowns, TombstoneFloor};
use crate::federation::{BlobError, EpochBinding, GroupDekRef};
use crate::store::sqlite::SqliteBackend;

fn sha(b: &[u8]) -> Sha {
    Sha256::digest(b).into()
}

/// A takedown of this blob, as the part "erase" keeps it.
async fn take_down(ceg: &CegBackend, sha: &Sha) {
    tombstone_of(ceg, sha, 0xAB, "court_order").await;
}

/// A tombstone that names this blob, of a notice of its own, on this basis.
async fn tombstone_of(ceg: &CegBackend, sha: &Sha, notice: u8, basis: &str) {
    use crate::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
    let now = crate::host::clock::now();
    let notice_id = hex::encode([notice; 32]);
    let record = hex::encode(sha);
    let execution = PurgeExecution {
        notice_id: notice_id.clone(),
        selection_digest: "ab".repeat(32),
        claimant_key_id: "c".into(),
        legal_basis: basis.into(),
        record_count: 1,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: "n".into(),
        origin: "local".into(),
        executed_at: now,
        admitted_at: now,
        finalized_at: None,
    };
    let tombstone = PurgeTombstone {
        notice_id,
        ordinal: 0,
        plane: PurgePlane::Blob,
        record_ref: record,
        derived_from: None,
    };
    ceg.put_erasure_execution(&execution, &[tombstone])
        .await
        .unwrap();
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    }

    fn of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len() as u64) as usize]
    }

    fn maybe(&mut self, all: &[&str]) -> Option<String> {
        (self.below(3) > 0).then(|| self.of(all).to_owned())
    }
}

/// The texts that must be in no key.
const STREAMS: [&str; 3] = ["stream-of-anna", "stream-of-bert", "stream-of-carl"];
const PEOPLE: [&str; 3] = ["person-anna", "person-bert", "person-carl"];
const SCOPES: [&str; 3] = ["federation", "community", "family"];

/// Of these there are few, so that a random step often meets what is there.
fn body(n: u64) -> Vec<u8> {
    match n {
        // a disclosure, and what only begins as one
        7 => return [&[0x83, 0x50][..], &[9; 16], &[0x01, 0x61, b'k']].concat(),
        8 => return [&[0x82, 0x50][..], &[9; 16]].concat(),
        _ => {}
    }
    format!("BODY-{n} ").repeat(n as usize % 7 + 1).into_bytes()
}

const BODIES: u64 = 12;

fn floor() -> TombstoneFloor {
    TombstoneFloor::new(true, ReversedTakedowns::default())
}

/// A clear manifest of these bodies.
fn manifest(of: &[u64]) -> ChunkManifest {
    let chunks: Vec<_> = of
        .iter()
        .map(|n| ChunkRef {
            sha: sha(&body(*n)),
            size: body(*n).len() as u32,
            seq: None,
            epoch: None,
        })
        .collect();
    ChunkManifest {
        v: 1,
        total_size: chunks.iter().map(|c| u64::from(c.size)).sum(),
        chunks,
        chunk_tier: None,
        stream_id: None,
    }
}

const MANIFESTS: [&[u64]; 4] = [&[1, 2], &[2, 3, 3], &[4], &[5, 6, 1]];

fn manifest_sha(n: usize) -> Sha {
    sha(&manifest(MANIFESTS[n]).to_jcs_bytes())
}

fn planned_blob(rng: &mut Rng, n: u64) -> PlannedBlob {
    let (bytes, elsewhere) = (body(n), rng.below(8) == 0);
    PlannedBlob {
        row: PlannedBlobRow {
            sha256: sha(&bytes),
            storage_kind: if elsewhere { "s3" } else { "inline" }.into(),
            external_ref: elsewhere.then(|| "s3://a/b".into()),
            size_bytes: bytes.len() as i64,
            bytes_inline: (!elsewhere).then_some(bytes),
            media_type: rng.maybe(&["text/plain"]),
            cohort_scope: rng.of(&SCOPES).into(),
            tier: rng.of(&["plaintext", "community_dek"]).into(),
            author_key_id: rng.maybe(&PEOPLE),
            group_key_id: rng.maybe(&PEOPLE),
        },
        associate: rng.below(2) == 0,
        binding: (rng.below(3) == 0).then(|| binding(rng)),
        tombstones: floor(),
        door: "put_blob",
    }
}

fn binding(rng: &mut Rng) -> EpochBinding {
    EpochBinding {
        community_key_id: "a-room".into(),
        minter_key_id: rng.of(&PEOPLE[..2]).into(),
        epoch: rng.below(2),
    }
}

fn planned_dag(n: usize, stream: &str) -> PlannedDag {
    let m = manifest(MANIFESTS[n]);
    let (links, _) = crate::federation::blobs::manifest_chunk_links(&m);
    PlannedDag {
        rows: vec![prepare_manifest_row(&m, 1 << 20).unwrap()],
        held_chunks: vec![],
        links,
        link_stream: stream.into(),
        tombstones: floor(),
    }
}

fn planned_chunks(rng: &mut Rng) -> PlannedChunkBatch {
    let rows = (0..=rng.below(4) as usize)
        .map(|slot| {
            let (seq, bytes) = (rng.below(5), body(rng.below(BODIES)));
            ChunkFloorRow {
                slot,
                seq,
                seq_i64: seq as i64,
                plaintext_i64: rng.below(9) as i64,
                sha256: sha(&bytes),
                storage_kind: "inline",
                external_ref: None,
                size_bytes: bytes.len() as i64,
                bytes_inline: Some(bytes),
            }
        })
        .collect();
    let bind_as_declared = rng.below(3) > 0;
    PlannedChunkBatch {
        stream_id: rng.of(&STREAMS).into(),
        epoch_i64: rng.below(2) as i64,
        cohort_scope: SCOPES[usize::from(rng.below(6) == 0)].into(),
        tier: "plaintext".into(),
        binding: (bind_as_declared && rng.below(3) == 0).then(|| binding(rng)),
        bind_as_declared,
        claim: StreamClaim {
            community_key_id: None,
            owner_key_id: (rng.below(4) > 0)
                .then(|| PEOPLE[usize::from(rng.below(6) == 0)].to_owned()),
            stream_key: None,
        },
        tombstones: floor(),
        rows,
    }
}

/// An answer as text. What a backend says of itself is its own, and not compared.
fn say<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    let s = format!("{r:?}");
    match s.starts_with("Err(Backend") {
        true => "Err(Backend)".into(),
        false => s,
    }
}

/// One random step, the same on both.
async fn step<D>(d: &D, rng: &mut Rng) -> String
where
    D: BlobWriteStore + BlobFloorStore + TreeCacheStore,
{
    let blob = |rng: &mut Rng| match rng.below(4) {
        0 => manifest_sha(rng.below(4) as usize),
        _ => sha(&body(rng.below(BODIES))),
    };
    match rng.below(22) {
        0 | 1 => {
            let n = rng.below(BODIES);
            let planned = planned_blob(rng, n);
            format!("blob {}", say(d.store_planned_blob(planned).await))
        }
        2 | 3 => {
            let (n, stream) = (rng.below(4) as usize, rng.of(&STREAMS));
            let planned = planned_dag(n, stream);
            format!(
                "dag {n} {stream} {}",
                say(d.store_planned_dag(planned).await)
            )
        }
        4..=6 => {
            let planned = planned_chunks(rng);
            let what = format!("{planned:?}");
            format!(
                "chunks {what} {}",
                say(d.store_planned_chunk_batch(planned).await)
            )
        }
        7 | 8 => {
            let sha = blob(rng);
            let how = rng.below(3);
            let gone = match how {
                0 => say(BlobWriteStore::delete_blob_unless_claimed(d, &sha).await),
                1 => say(d.tree_cache_delete_blob(&sha).await),
                _ => say(crate::federation::BlobStorage::delete_blob(d, &sha).await),
            };
            format!("delete {} {gone}", hex::encode(sha))
        }
        9 => {
            let (stream, size) = (rng.of(&STREAMS), rng.below(4));
            let sth = sth(stream, size, rng.below(2) as u8);
            let got = d
                .store_stream_sth(PlannedSth {
                    stream_id: stream,
                    tree_size_i64: size as i64,
                    sth: &sth,
                    producer_key_id: PEOPLE[size as usize % 3],
                    signature_blob: sth.signature.clone(),
                    witness_json: "[]".into(),
                })
                .await;
            format!("head {stream} {size} {}", say(got))
        }
        10 => {
            let (sha, minute) = (blob(rng), rng.below(9) as i64);
            let own = rng.below(2) == 0;
            let size = rng.below(99);
            let got = d.tree_cache_note(&sha, "a-row", own, size, minute).await;
            format!("note {}", say(got))
        }
        11 | 17..=19 => {
            let (sha, minute) = (blob(rng), rng.below(9) as i64);
            if rng.below(4) == 0 {
                return format!("forget {}", say(d.tree_cache_forget(&sha).await));
            }
            // earlier than what is noted, or later
            let minute = minute + 10 * rng.below(3) as i64;
            format!("touch {}", say(d.tree_cache_touch(&sha, minute).await))
        }
        12 => {
            let (digest, at) = (sha(&[rng.below(5) as u8]), sha(&body(rng.below(3))));
            let (row, wrapped) = (rng.of(&["r1", "r2"]), rng.of(&["w1", "w2"]));
            let got = d
                .put_disclosure_seal(&digest, &at, row, wrapped, "self")
                .await;
            format!("seal {}", say(got))
        }
        16 => {
            let (n, symbol) = (rng.below(3), [0, 1, 256][rng.below(3) as usize]);
            let epoch = [0, 7, u64::MAX][rng.below(3) as usize];
            let sealed = body(rng.below(BODIES));
            let (nonce, tag) = ([rng.below(9) as u8; 24], [rng.below(9) as u8; 16]);
            let of = GroupDekRef::new("a-room".into(), epoch);
            let got = d
                .put_scope_blob(sha(&[n as u8]), symbol, nonce, sealed, tag, of)
                .await;
            format!("symbol {}", say(got))
        }
        13 | 14 => {
            let sha = blob(rng);
            let row = crate::federation::edition2::names::RowId([rng.below(3) as u8; 32]);
            let got = d.note_blob_received(&sha, &row).await;
            let under = d.blob_received_under(&sha).await;
            format!("received {} {}", say(got), say(under))
        }
        _ => {
            let at = sha(&body(rng.below(3)));
            let (to, wrapped) = (rng.of(&PEOPLE), rng.of(&["w3", "w4"]));
            let (alg, row) = (rng.of(&[WRAP_ALGORITHM_V2, "another"]), rng.maybe(&["g1"]));
            let got = match rng.below(4) {
                0 => d.put_at_rest_grant(&at, to, alg, wrapped, "self").await,
                1 => {
                    // only a grant without a row can be stamped
                    if rng.below(2) == 0 {
                        d.replace_at_rest_grant(&at, to, WRAP_ALGORITHM_V2, wrapped, "self", None)
                            .await
                            .unwrap();
                    }
                    let stamped = d.stamp_at_rest_grant(&at, to, wrapped, "g2").await;
                    return format!("stamp {}", say(stamped));
                }
                _ => {
                    d.replace_at_rest_grant(&at, to, alg, wrapped, "family", row.as_deref())
                        .await
                }
            };
            format!("grant {}", say(got))
        }
    }
}

fn sth(stream: &str, size: u64, root: u8) -> ciris_verify_core::transparency::SignedTreeHead {
    let at = chrono::DateTime::from_timestamp(1_700_000_000 + size as i64, 5000).unwrap();
    ciris_verify_core::transparency::SignedTreeHead {
        log_id: crate::federation::stream_sth::log_id_for_stream(stream),
        tree_size: size,
        root_hash: [root; 32],
        timestamp: crate::verify::utc::to_verify(at).unwrap(),
        signature: vec![7; 3373],
        witness_signatures: vec![],
    }
}

/// Every read of this part, over all there can be.
async fn all<D>(d: &D) -> Vec<String>
where
    D: BlobWriteStore + BlobFloorStore + TreeCacheStore + ManifestBlobs,
{
    let mut out = vec![];
    let mut shas: Vec<Sha> = (0..BODIES).map(|n| sha(&body(n))).collect();
    shas.extend((0..4).map(manifest_sha));
    for s in &shas {
        let h = hex::encode(&s[..4]);
        out.push(format!("has {h} {}", say(d.has_blob(s).await)));
        out.push(format!("head {h} {}", say(d.blob_head(s).await)));
        out.push(format!("get {h} {}", say(d.get_blob(s).await)));
        out.push(format!("from {h} {}", say(d.blob_provenance(s).await)));
        out.push(format!("rooms {h} {}", say(d.blob_associations(s).await)));
        let words = d.held_blob_is_a_disclosure(s).await;
        let seen = d.blob_first_seen_ms(s).await;
        let near = |ms: i64| (chrono::Utc::now().timestamp_millis() - ms).abs() < 600_000;
        out.push(format!("words {h} {}", say(words)));
        out.push(format!("seen {h} {}", say(seen.map(|s| s.map(near)))));
        out.push(format!("manifest {h} {}", say(d.manifest_blob(s).await)));
        for (from, to) in [(0, 0), (3, 9), (5, 500), (70, 80), (2, 1)] {
            let got = d.get_blob_range(s, from, to).await;
            // a chunk of a manifest that is missing is an error of the store on both
            out.push(format!("range {h} {from} {to} {}", say(got)));
        }
        out.push(format!(
            "places {h} {}",
            say(d.stream_positions_of_chunk(s).await)
        ));
        out.push(format!("in {h} {}", say(d.dag_manifests_of_chunk(s).await)));
        out.push(format!("naming {h} {}", say(d.dag_streams_naming(s).await)));
        out.push(format!("of {h} {}", say(d.streams_of_manifest(s).await)));
        out.push(format!(
            "chunks {h} {}",
            say(d.dag_chunks_of_manifest(s).await)
        ));
    }
    for s in STREAMS {
        out.push(format!("stream {s} {}", say(d.stream_chunks(s).await)));
        out.push(format!(
            "manifests {s} {}",
            say(d.stream_manifests(s).await)
        ));
        let head = d.latest_stream_sth(s).await;
        let head = head.map(|h| h.map(|h| (h.tree_size, h.root_hash, h.timestamp, h.log_id)));
        out.push(format!("newest {s} {}", say(head)));
        out.push(format!("producer {s} {}", say(d.stream_producer(s).await)));
        for seq in [0, 1, 4, u64::MAX] {
            out.push(format!(
                "at {s} {seq} {}",
                say(d.stream_chunk_at(s, seq).await)
            ));
        }
    }
    let cached = d.tree_cache_entries().await.map(|all| {
        let lines = all.iter();
        let mut lines: Vec<_> = lines
            .map(|e| (e.sha256, e.size_bytes, e.own, e.last_served_min))
            .collect();
        lines.sort_unstable();
        lines
    });
    out.push(format!("cached {}", say(cached)));
    out.push(format!("seals {}", say(d.list_disclosure_seals().await)));
    for n in 0..5 {
        out.push(format!(
            "seal {n} {}",
            say(d.disclosure_seal_of(&sha(&[n])).await)
        ));
    }
    for n in 0..3u8 {
        for symbol in [0, 1, 2, 256] {
            let got = d.get_scope_blob(sha(&[n]), symbol).await;
            out.push(format!("symbol {n} {symbol} {}", say(got)));
        }
    }
    for n in 0..3 {
        let at = sha(&body(n));
        out.push(format!(
            "rows {n} {}",
            say(d.disclosure_seal_rows_at(&at).await)
        ));
        let to = d.list_at_rest_grant_recipients(&at).await;
        out.push(format!("granted {n} {}", say(to)));
        for to in PEOPLE.iter().chain(["__persist_self__"].iter()) {
            out.push(format!(
                "grant {n} {to} {}",
                say(d.get_at_rest_grant(&at, to).await)
            ));
            let row = d.get_at_rest_grant_row(&at, to).await;
            out.push(format!("grant row {n} {to} {}", say(row)));
        }
    }
    out
}

/// What SQLite's tables hold and no function that is written reads yet, but for the times.
async fn tables(sqlite: &SqliteBackend) -> Vec<String> {
    let queries = [
        "SELECT 'blob', hex(sha256), quote(media_type), quote(author_key_id), quote(group_key_id), \
         external_ref IS NOT NULL FROM federation_blobs",
        "SELECT 'room', hex(sha256), cohort_scope, group_key_id, '', 0 FROM federation_blob_associations",
        "SELECT 'epoch', hex(at_rest_sha256), community_key_id, minter_key_id, '', epoch \
         FROM federation_community_blob_epoch",
        "SELECT 'stream', stream_id, cohort_scope, quote(owner_key_id), quote(community_key_id), 0 \
         FROM federation_streams",
        "SELECT 'place', stream_id, seq, hex(chunk_sha), epoch || ' ' || size_bytes, plaintext_size_bytes \
         FROM federation_stream_chunks",
        "SELECT 'count', stream_id, epoch, '', '', chunk_count FROM federation_stream_epoch_counts",
        "SELECT 'received', hex(sha256), lower(hex(row_id)), '', '', 0 FROM local_blob_received",
        "SELECT 'grant', hex(at_rest_sha256), recipient_key_id, cohort_scope, wrapped_dek, 0 \
         FROM federation_blob_key_grants",
    ];
    let mut out: Vec<String> = sqlite
        .read(move |c| -> Result<_, rusqlite::Error> {
            let mut out = vec![];
            for q in queries {
                let mut rows = c.prepare(q)?;
                let rows = rows.query_map([], |r| {
                    let text = |n| {
                        r.get::<_, rusqlite::types::Value>(n).map(|v| match v {
                            rusqlite::types::Value::Integer(n) => n.to_string(),
                            rusqlite::types::Value::Text(t) => t,
                            other => format!("{other:?}"),
                        })
                    };
                    let texts: Result<Vec<_>, _> = (0..6).map(text).collect();
                    Ok(texts?.join("|"))
                })?;
                out.extend(rows.collect::<Result<Vec<_>, _>>()?);
            }
            Ok(out)
        })
        .await
        .unwrap();
    out.sort_unstable();
    out
}

/// The same of the new store's facts.
async fn facts_like_tables(ceg: &CegBackend) -> Vec<String> {
    let quote = |t: &Option<String>| t.as_ref().map_or("NULL".into(), |t| format!("'{t}'"));
    below(ceg, move |s| {
        let hex = |k: &[u8]| hex::encode_upper(&k[..32]);
        let mut out = vec![];
        for k in under(s, spaces::BLOB, &[])? {
            let b: BlobRow = get(s, spaces::BLOB, &k)?.unwrap();
            let (media, author, group) = (quote(&b.media), quote(&b.author), quote(&b.group));
            let elsewhere = u8::from(b.external.is_some());
            out.push(format!(
                "blob|{}|{media}|{author}|{group}|{elsewhere}",
                hex(&k)
            ));
        }
        for k in under(s, spaces::BLOB_ROOM, &[])? {
            let r: Room = get(s, spaces::BLOB_ROOM, &k)?.unwrap();
            out.push(format!("room|{}|{}|{}||0", hex(&k), r.scope, r.group));
        }
        for k in under(s, spaces::BLOB_EPOCH, &[])? {
            let b: Bound = get(s, spaces::BLOB_EPOCH, &k)?.unwrap();
            out.push(format!(
                "epoch|{}|{}|{}||{}",
                hex(&k),
                b.community,
                b.minter,
                b.epoch
            ));
        }
        for k in under(s, spaces::STREAM, &[])? {
            let t: Stream = get(s, spaces::STREAM, &k)?.unwrap();
            let (owner, community) = (quote(&t.owner), quote(&t.community));
            out.push(format!(
                "stream|{}|{}|{owner}|{community}|0",
                t.stream, t.scope
            ));
            for c in under(s, spaces::STREAM_CHUNK, &k)? {
                let p: Place = get(s, spaces::STREAM_CHUNK, &c)?.unwrap();
                let (seq, chunk) = (number_of(&c)?, hex(&p.chunk));
                let size = format!("{} {}|{}", p.epoch, p.size, p.plain);
                out.push(format!("place|{}|{seq}|{chunk}|{size}", t.stream));
            }
            for c in under(s, spaces::STREAM_COUNT, &k)? {
                let n: i64 = get(s, spaces::STREAM_COUNT, &c)?.unwrap();
                out.push(format!("count|{}|{}|||{n}", t.stream, number_of(&c)?));
            }
        }
        for k in under(s, spaces::BLOBS_RECEIVED, &[])? {
            out.push(format!(
                "received|{}|{}|||0",
                hex(&k),
                hex::encode(&k[32..])
            ));
        }
        for k in under(s, spaces::BLOB_GRANT, &[])? {
            let g: serde_json::Value = get(s, spaces::BLOB_GRANT, &k)?.unwrap();
            let text = |m: &str| g[m].as_str().unwrap().to_owned();
            let (to, scope, wrapped) = (text("to"), text("scope"), text("wrapped"));
            out.push(format!("grant|{}|{to}|{scope}|{wrapped}|0", hex(&k)));
        }
        out.sort_unstable();
        Ok(out)
    })
    .await
}

/// How many different answers each read has to give.
fn answers_of(read: &str) -> usize {
    match read {
        "has" | "seen" | "producer" => 2,
        _ => 3,
    }
}

/// How often each step has to happen. A step that does nothing compares nothing, and neither does a read that always says the same.
const FLOORS: [(&str, usize); 19] = [
    ("blob", 10),
    ("dag", 10),
    ("chunks", 5),
    ("chunks refused", 5),
    ("delete", 10),
    ("delete true", 8),
    ("head", 5),
    ("note", 5),
    ("touch", 10),
    ("touched", 3),
    ("forget", 3),
    ("seal", 5),
    ("grant", 5),
    ("grant refused", 3),
    ("received", 10),
    ("stamp", 5),
    ("stamp true", 2),
    ("symbol", 3),
    ("symbol refused", 1),
];

/// Random steps on both, and every read compared after each. The new store is closed and opened now and then.
///
/// 250 steps, and more until each kind of step came often enough ([`FLOORS`]): that is for the draw to say, and under some seeds one is rare. If one
/// never comes, four times as many end it, and the floor fails.
async fn the_same_answers(seed: u64) {
    let folder = tempfile::tempdir().unwrap();
    let sqlite = SqliteBackend::open_in_memory().await.unwrap();
    crate::store::Backend::run_migrations(&sqlite)
        .await
        .unwrap();
    let mut ceg = CegBackend::open(folder.path()).await.unwrap();
    let mut steps = Rng(crate::store::ceg::shifted(seed));
    let mut did = std::collections::BTreeMap::<String, usize>::new();
    let mut said = std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    for n in 0..1_000 {
        let often = |(kind, floor): &(&str, usize)| did.get(*kind).is_some_and(|n| n >= floor);
        let many = |(read, all): (&String, &std::collections::BTreeSet<String>)| {
            all.len() >= answers_of(read)
        };
        if n >= 250 && FLOORS.iter().all(often) && said.iter().all(many) {
            break;
        }
        let seed = steps.below(u64::MAX) | 1;
        let cached = sqlite.tree_cache_entries().await.unwrap();
        let theirs = step(&sqlite, &mut Rng(seed)).await;
        if theirs.starts_with("touch") {
            let now = sqlite.tree_cache_entries().await.unwrap();
            let minutes = |all: &[_]| -> Vec<i64> {
                let all: &[crate::ask::tree_cache::CacheEntry] = all;
                all.iter().map(|e| e.last_served_min).collect()
            };
            let changed = minutes(&cached) != minutes(&now);
            *did.entry("touched".into()).or_default() += usize::from(changed);
        }
        let ours = step(&ceg, &mut Rng(seed)).await;
        assert_eq!(ours, theirs, "step {n}");
        let kind = theirs.split(' ').next().unwrap().to_owned();
        if theirs.ends_with(" Ok(true)") {
            *did.entry(format!("{kind} true")).or_default() += 1;
        }
        *did.entry(
            kind + if theirs.contains("Err") {
                " refused"
            } else {
                ""
            },
        )
        .or_default() += 1;
        if n % 40 == 39 {
            drop(ceg);
            ceg = CegBackend::open(folder.path()).await.unwrap();
        }
        let (theirs_all, ours_all) = (all(&sqlite).await, all(&ceg).await);
        for (ours, theirs) in ours_all.iter().zip(&theirs_all) {
            assert_eq!(ours, theirs, "after step {n}");
            let read = theirs.split(' ').next().unwrap().to_owned();
            let answer = theirs.rfind(" Ok(").or(theirs.rfind(" Err("));
            let answer = theirs[answer.unwrap()..].to_owned();
            said.entry(read).or_default().insert(answer);
        }
        let (theirs, ours) = (tables(&sqlite).await, facts_like_tables(&ceg).await);
        let differ = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|x| !b.contains(x)).cloned().collect()
        };
        let (more, less) = (differ(&ours, &theirs), differ(&theirs, &ours));
        assert!(
            more.is_empty() && less.is_empty() && ours.len() == theirs.len(),
            "after step {n}, only here: {more:?}, only in SQLite: {less:?}"
        );
    }
    no_text_in_a_key(&ceg).await;
    println!("{did:?}");
    let answers: Vec<_> = said.iter().map(|(r, a)| (r, a.len())).collect();
    println!("{answers:?}");
    for (kind, floor) in FLOORS {
        let n = did.get(kind).copied().unwrap_or(0);
        assert!(n >= floor, "{kind}: {did:?}");
    }
    assert_eq!(said.len(), 26, "{answers:?}");
    for (read, n) in answers {
        let floor = answers_of(read);
        assert!(n >= floor, "{read} said {n} things");
    }
}

// Four tests and not one: beside other tests, all four together ran out of time.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_answers_as_sqlite() {
    the_same_answers(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_answers_as_sqlite_2() {
    the_same_answers(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_answers_as_sqlite_3() {
    the_same_answers(3).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_answers_as_sqlite_4() {
    the_same_answers(4).await;
}

/// Every key is of one of the lengths that hashes and numbers make, and holds no text of the test.
async fn no_text_in_a_key(ceg: &CegBackend) {
    let mine = |name: &str| {
        spaces::ALL
            .iter()
            .any(|(n, s)| *n == name && *s >= spaces::BLOB)
    };
    let keys: Vec<(&str, Vec<u8>)> = ceg
        .store("test", move |store| {
            let mut keys = vec![];
            for (name, space) in spaces::ALL.iter().filter(|(n, _)| mine(n)) {
                keys.extend(under(store, *space, &[])?.into_iter().map(|k| (*name, k)));
            }
            Ok::<_, super::Failed<BlobError>>(keys)
        })
        .await
        .unwrap();
    assert!(keys.len() > 20);
    for (space, k) in keys {
        assert!(
            [1, 32, 34, 40, 64, 72, 104].contains(&k.len()),
            "{space}: {k:?}"
        );
        for text in STREAMS
            .iter()
            .chain(&PEOPLE)
            .chain(&SCOPES)
            .chain(&["r1", "a-room"])
        {
            let there = k.windows(text.len()).any(|w| w == text.as_bytes());
            assert!(!there, "{space}: {text}");
        }
    }
}

/// How many files under `folder` have these bytes in them.
fn files_with(folder: &Path, bytes: &[u8]) -> usize {
    let mut n = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        n += if path.is_dir() {
            files_with(&path, bytes)
        } else {
            let all = std::fs::read(&path).unwrap();
            usize::from(all.windows(bytes.len()).any(|w| w == bytes))
        };
    }
    n
}

/// Do something to the store itself.
async fn below<T: Send + 'static>(
    ceg: &CegBackend,
    f: impl FnOnce(&super::CegStore) -> ceg_store::Result<T> + Send + 'static,
) -> T {
    ceg.store("test", move |s| Ok::<_, super::Failed<BlobError>>(f(s)?))
        .await
        .unwrap()
}

async fn put_piece(ceg: &CegBackend, bytes: &[u8]) -> Sha {
    let (bytes, id) = (bytes.to_vec(), sha(bytes));
    below(ceg, move |s| {
        s.put_piece(&id, bytes.len() as u64, &mut &bytes[..])
    })
    .await;
    id
}

async fn put_fact(ceg: &CegBackend, space: ceg_store::types::Space, key: Vec<u8>, value: Vec<u8>) {
    below(ceg, move |s| {
        let (key, value) = (&key[..], Some(&value[..]));
        s.change(&[Change { space, key, value }])
    })
    .await;
}

fn plain(bytes: &[u8]) -> PlannedBlob {
    let mut p = planned_blob(&mut Rng(crate::store::ceg::shifted(1)), 1);
    p.row.sha256 = sha(bytes);
    p.row.storage_kind = "inline".into();
    p.row.external_ref = None;
    p.row.size_bytes = bytes.len() as i64;
    p.row.bytes_inline = Some(bytes.to_vec());
    p.row.author_key_id = Some("the-author-of-it".into());
    p
}

const MARK: &[u8] = b"BYTES THAT HAVE TO GO, OR TO STAY";

/// A write that was cut leaves a piece and nothing else: it is not held, the same write takes it, and an open removes it.
#[tokio::test]
async fn a_write_that_was_cut() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let id = put_piece(&ceg, MARK).await;
    assert!(!ceg.has_blob(&id).await.unwrap());
    assert_eq!(ceg.get_blob(&id).await.unwrap(), None);
    drop(ceg);
    assert_eq!(files_with(folder.path(), MARK), 1);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert_eq!(files_with(folder.path(), MARK), 0);

    put_piece(&ceg, MARK).await;
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    drop(ceg);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(ceg.has_blob(&id).await.unwrap());
    assert_eq!(files_with(folder.path(), MARK), 1);
}

/// After a delete the bytes are in no file, also those of a piece that has no row. One that was cut after its facts is
/// finished by an open, whatever is said about loose pieces.
#[tokio::test]
async fn a_delete_and_one_that_was_cut() {
    for kept in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let id = sha(MARK);
        let to_lose = b"the key of a fact that gets lost".to_vec();
        put_fact(&ceg, spaces::DEVICE, to_lose.clone(), vec![]).await;
        ceg.store_planned_blob(plain(MARK)).await.unwrap();
        assert_eq!(files_with(folder.path(), MARK), 1);
        assert!(ceg.delete_blob(&id).await.unwrap());
        assert_eq!(files_with(folder.path(), MARK), 0);
        assert!(!ceg.delete_blob(&id).await.unwrap());
        put_piece(&ceg, MARK).await;
        assert!(!ceg.delete_blob(&id).await.unwrap(), "it was not held");
        assert_eq!(files_with(folder.path(), MARK), 0, "a piece without a row");

        // what a delete leaves that is cut behind its change
        put_piece(&ceg, MARK).await;
        put_fact(&ceg, spaces::BLOB_GOING, id.to_vec(), vec![]).await;
        let other = put_piece(&ceg, b"another piece, without a note").await;
        drop(ceg);
        if kept {
            let log = folder.path().join("own-00000001");
            let mut facts = std::fs::read(&log).unwrap();
            let at = facts.windows(to_lose.len()).position(|w| w == to_lose);
            facts[at.unwrap()] ^= 1;
            std::fs::write(&log, facts).unwrap();
            std::fs::remove_file(folder.path().join("index")).unwrap();
        }
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        assert_eq!(files_with(folder.path(), MARK), 0);
        let there = below(&ceg, move |s| s.has_piece(&other)).await;
        assert_eq!(
            there, kept,
            "a loose piece stays only where facts were lost"
        );
        assert_eq!(
            below(&ceg, |s| under(s, spaces::BLOB_GOING, &[]))
                .await
                .len(),
            0
        );
    }
}

/// A note beside a row is of no effect: the blob was written again.
#[tokio::test]
async fn a_note_beside_a_row() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let id = sha(MARK);
    for _ in 0..2 {
        ceg.store_planned_blob(plain(MARK)).await.unwrap();
        ceg.delete_blob(&id).await.unwrap();
    }
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    assert_eq!(
        below(&ceg, |s| under(s, spaces::BLOB_GOING, &[]))
            .await
            .len(),
        0
    );
    put_fact(&ceg, spaces::BLOB_GOING, id.to_vec(), vec![]).await;
    drop(ceg);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let got = ceg.get_blob(&id).await.unwrap();
    assert_eq!(
        got,
        Some(crate::federation::BlobBody::Inline(MARK.to_vec()))
    );
}

/// What a delete could not remove is removed before the next change.
#[tokio::test]
async fn a_piece_that_is_owed() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let id = put_piece(&ceg, MARK).await;
    put_fact(&ceg, spaces::BLOB_GOING, id.to_vec(), vec![]).await;
    ceg.store_planned_blob(plain(b"something else"))
        .await
        .unwrap();
    assert!(!below(&ceg, move |s| s.has_piece(&id)).await);
    assert!(below(&ceg, |s| under(s, spaces::BLOB_GOING, &[]))
        .await
        .is_empty());
}

/// Two blobs, and then one byte of the first one's row is changed in the store's file: of its key or of its value.
/// The index goes too, so that it is made again.
async fn damaged_row(folder: &Path, the_key: bool) -> Sha {
    let ceg = CegBackend::open(folder).await.unwrap();
    let id = sha(MARK);
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    // so that it is not the last commit, which would be cut off
    ceg.store_planned_blob(plain(b"something else"))
        .await
        .unwrap();
    drop(ceg);
    let log = folder.join("own-00000001");
    let mut facts = std::fs::read(&log).unwrap();
    let text = b"the-author-of-it";
    let mut at = facts.windows(text.len()).position(|w| w == text).unwrap();
    if the_key {
        at = facts[..at].windows(32).rposition(|w| w == id).unwrap();
    }
    facts[at] ^= 1;
    std::fs::write(&log, facts).unwrap();
    std::fs::remove_file(folder.join("index")).unwrap();
    id
}

/// Where facts were lost every read and every write goes on. What finds none is counted by its name where "none" may do harm,
/// and not where it would not.
#[tokio::test]
async fn what_records_lost_counts() {
    const READS: [&str; 4] = [
        "has_blob",
        "the takedowns of a blob",
        "dag_manifests_of_chunk",
        "stream_positions_of_chunk",
    ];
    for lose in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        damaged_row(folder.path(), lose).await;
        // if it is only the value that is damaged, this row cannot be read, and nothing is lost
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let given = || READS.map(|read| ceg.absence().given(read));
        let none = sha(b"nobody has this");
        let mut chunks = planned_chunks(&mut Rng(crate::store::ceg::shifted(5)));
        chunks.binding = None;
        let mut before = given();
        assert_eq!(before, [0; 4], "nobody has asked");
        // each call, and the read that is counted by it
        let mut counts = |read: usize, what: &str| {
            let now = given();
            for (n, name) in READS.iter().enumerate() {
                let moved = now[n] > before[n];
                assert_eq!(moved, lose && n == read, "{what}: {name}");
            }
            before = now;
        };
        assert!(!ceg.has_blob(&none).await.unwrap());
        counts(0, "has_blob");
        ceg.store_planned_blob(plain(b"new")).await.unwrap();
        counts(1, "a blob");
        ceg.store_planned_dag(planned_dag(0, "s")).await.unwrap();
        counts(1, "a manifest");
        ceg.store_planned_chunk_batch(chunks).await.unwrap();
        counts(1, "chunks");
        assert!(ceg.dag_manifests_of_chunk(&none).await.unwrap().is_empty());
        counts(2, "manifests");
        let places = ceg.stream_positions_of_chunk(&none).await.unwrap();
        assert!(places.is_empty());
        counts(3, "places");
        assert_eq!(ceg.get_blob(&none).await.unwrap(), None);
        assert_eq!(ceg.disclosure_seal_of(&none).await.unwrap(), None);
        assert_eq!(ceg.get_at_rest_grant(&none, "x").await.unwrap(), None);
        // a blob that is there is there
        assert!(ceg.has_blob(&sha(b"something else")).await.unwrap());
        counts(READS.len(), "what does no harm, or is there");
    }
}

/// Each read of this part that finds nothing where facts were lost is counted, under its own name and no other. One that finds
/// what it was asked for is not, unless it is a list, which does not show what it lacks.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn each_read_that_finds_none_says_so() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.store_planned_blob(plain(&body(1))).await.unwrap();
    let (here, none) = (sha(&body(1)), sha(b"nobody has this"));
    let count = |ceg: &CegBackend| -> Vec<(&'static str, u64)> {
        let answers = ceg.news().answers.into_iter().filter(|a| a.given > 0);
        answers.map(|a| (a.read, a.given)).collect()
    };
    let mut lost = false;
    let mut ceg = ceg;
    loop {
        macro_rules! asks {
            ($($read:ident($($with:expr),*) $times:literal;)*) => {$({
                let before = count(&ceg);
                _ = say(ceg.$read($($with),*).await);
                let mut after = count(&ceg);
                after.retain(|a| !before.contains(a));
                let name = stringify!($read);
                let already = before.iter().find(|b| b.0 == name).map_or(0, |b| b.1);
                let expected = match lost && $times > 0 {
                    true => vec![(name, already + $times)],
                    false => vec![],
                };
                assert_eq!(after, expected, "{name}, lost: {lost}");
            })*};
        }
        asks! {
            has_blob(&none) 1; has_blob(&here) 0;
            blob_head(&none) 1; blob_head(&here) 0;
            blob_provenance(&none) 1; blob_provenance(&here) 0;
            blob_first_seen_ms(&none) 1; blob_first_seen_ms(&here) 0;
            get_blob(&none) 1; get_blob(&here) 0;
            get_blob_range(&none, 0, 1) 1; get_blob_range(&here, 0, 1) 0;
            held_blob_is_a_disclosure(&none) 1; held_blob_is_a_disclosure(&here) 0;
            blob_associations(&none) 1; blob_associations(&here) 1;
            dag_chunks_of_manifest(&none) 1;
            dag_manifests_of_chunk(&none) 1;
            dag_streams_naming(&none) 1;
            stream_positions_of_chunk(&none) 1;
            stream_chunks("s") 1;
            stream_chunk_at("s", 0) 1;
            stream_manifests("s") 1;
            stream_producer("s") 1;
            latest_stream_sth("s") 1;
            tree_cache_entries() 1;
            get_scope_blob(none, 0) 1;
            disclosure_seal_of(&none) 1;
            disclosure_seal_rows_at(&none) 1;
            list_disclosure_seals() 1;
            list_at_rest_grant_recipients(&none) 1;
            get_at_rest_grant(&none, "x") 1;
            get_at_rest_grant_row(&none, "x") 1;
        }
        if lost {
            break;
        }
        lost = true;
        ceg = after_a_loss(folder.path(), ceg).await;
    }
}

/// What `ask::takedown` and a steward's purge do with the bytes once the window has closed.
async fn as_a_purge_does(ceg: &CegBackend, sha: &Sha) -> bool {
    ceg.has_blob(sha).await.unwrap() && ceg.delete_blob(sha).await.unwrap()
}

/// A file of bytes that the store has no record of, once in the state "records lost" and once outside it, and a takedown
/// that names it. The purge asks `has_blob` first. Then the bytes are in no file, and the purge has an end.
#[tokio::test]
async fn bytes_that_no_record_names() {
    for state in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let id = damaged_row(folder.path(), state).await;
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        assert_eq!(ceg.absence().sure(), !state);
        ceg.delete_blob(&id).await.unwrap();
        let hex = hex::encode(id);
        let file = folder.path().join("bytes").join(&hex[..2]).join(&hex);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, MARK).unwrap();
        assert!(!below(&ceg, move |s| s.has_piece(&id)).await);
        assert!(!ceg.has_blob(&id).await.unwrap(), "nothing names it");
        assert_eq!(ceg.absence().given("has_blob"), u64::from(state));
        assert_eq!(
            files_with(folder.path(), MARK),
            1,
            "a look alone takes nothing"
        );
        take_down(&ceg, &id).await;
        assert_eq!(files_with(folder.path(), MARK), 1);
        if state {
            // the row may only be lost, and the window may be open: no question takes the bytes
            for _ in 0..2 {
                assert!(ceg.has_blob(&id).await.unwrap());
                assert_eq!(ceg.get_blob(&id).await.unwrap(), None);
                assert_eq!(files_with(folder.path(), MARK), 1, "a look takes nothing");
            }
        }
        assert_eq!(as_a_purge_does(&ceg, &id).await, state);
        assert_eq!(files_with(folder.path(), MARK), 0, "in the state: {state}");
        assert!(!as_a_purge_does(&ceg, &id).await, "and it has an end");
        if !state {
            assert!(!ceg.has_blob(&id).await.unwrap());
        }
    }
}

/// A takedown whose window is open names a blob that is held: no question deletes it.
#[tokio::test]
async fn a_takedown_that_waits() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let id = sha(MARK);
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    take_down(&ceg, &id).await;
    assert!(ceg.has_blob(&id).await.unwrap());
    assert!(ceg.has_blob(&id).await.unwrap());
    assert_eq!(files_with(folder.path(), MARK), 1);
    assert!(as_a_purge_does(&ceg, &id).await);
    assert_eq!(files_with(folder.path(), MARK), 0);
}

/// The bytes of a held blob are damaged, or gone. It is held, and every read that needs them is an error that names the
/// file; what needs the row only goes on. The same bytes put again mend nothing. A delete deletes.
#[tokio::test]
async fn bytes_that_cannot_be_read() {
    for gone in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let mut planned = plain(MARK);
        planned.row.tier = "plaintext".into();
        ceg.store_planned_blob(planned.clone()).await.unwrap();
        let id = sha(MARK);
        let hex = hex::encode(id);
        let file = folder.path().join("bytes").join(&hex[..2]).join(&hex);
        let mut bytes = std::fs::read(&file).unwrap();
        bytes[5] ^= 1;
        match gone {
            true => std::fs::remove_file(&file).unwrap(),
            false => std::fs::write(&file, bytes).unwrap(),
        }
        for again in [false, true] {
            if again {
                ceg.store_planned_blob(planned.clone()).await.unwrap();
            }
            for said in [
                say(ceg.get_blob(&id).await),
                say(ceg.get_blob_range(&id, 0, 3).await),
                say(ceg.manifest_blob(&id).await),
                say(ceg.held_blob_is_a_disclosure(&id).await),
            ] {
                assert_eq!(said, "Err(Backend)");
            }
            let named = ceg.get_blob(&id).await.unwrap_err().to_string();
            assert!(named.contains(&hex), "{named}");
            assert!(ceg.has_blob(&id).await.unwrap());
            assert!(ceg.blob_head(&id).await.unwrap().is_some());
        }
        assert!(ceg.delete_blob(&id).await.unwrap());
        assert!(!ceg.has_blob(&id).await.unwrap());
        assert_eq!(files_with(folder.path(), &MARK[8..]), 0);
    }
}

/// The store's record of the bytes is lost, and the blob's row is not. **The bytes are still in their file**, and no read finds them. Each
/// says that records were lost, by its name to the host too, and the news has the file by its address. A delete deletes.
#[tokio::test]
async fn bytes_whose_record_is_lost() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    ceg.store_planned_blob(plain(b"something else"))
        .await
        .unwrap();
    drop(ceg);
    let id = sha(MARK);
    let log = folder.path().join("own-00000001");
    let mut facts = std::fs::read(&log).unwrap();
    // the records of the bytes come before the blob's row: so many of them that the bytes are not found
    let at: Vec<_> = (0..facts.len() - 32)
        .filter(|at| facts[*at..].starts_with(&id))
        .collect();
    let mut found = None;
    for at in at {
        facts[at] ^= 1;
        std::fs::write(&log, &facts).unwrap();
        std::fs::remove_file(folder.path().join("index")).unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        if !below(&ceg, move |s| s.has_piece(&id)).await {
            found = Some(ceg);
            break;
        }
    }
    let ceg = found.unwrap();
    assert!(ceg.blob_head(&id).await.unwrap().is_some());
    assert_eq!(files_with(folder.path(), MARK), 1);
    let files = ceg.news().bytes_without_record.unwrap();
    assert!(files.iter().any(|f| f.0 == id), "{files:?}");
    for (name, said) in [
        ("get_blob", ceg.get_blob(&id).await.map(|_| ())),
        (
            "get_blob_range",
            ceg.get_blob_range(&id, 0, 3).await.map(|_| ()),
        ),
    ] {
        let said = said.unwrap_err().to_string();
        assert!(said.contains("records lost"), "{said}");
        assert!(said.contains(&hex::encode(id)), "{said}");
        let answers = ceg.news().answers;
        let counted = answers.iter().any(|a| a.read == name && a.given == 1);
        assert!(counted, "{name}: {answers:?}");
    }
    // the same bytes again mend it
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    assert!(ceg.get_blob(&id).await.unwrap().is_some());
    assert_eq!(files_with(folder.path(), MARK), 1);
    assert!(ceg.delete_blob(&id).await.unwrap());
    assert_eq!(files_with(folder.path(), MARK), 0);
}

/// A row is lost: its piece looks loose, and it stays, at that open and at the later ones, which are told of nothing.
#[tokio::test]
async fn damage_does_not_delete_bytes() {
    let folder = tempfile::tempdir().unwrap();
    let id = damaged_row(folder.path(), true).await;
    for open in 0..3 {
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        assert!(!ceg.has_blob(&id).await.unwrap(), "the row is lost");
        assert!(below(&ceg, move |s| s.has_piece(&id)).await, "open {open}");
        assert!(ceg.has_blob(&sha(b"something else")).await.unwrap());
    }
    // and a delete that is asked for removes it
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(!ceg.delete_blob(&id).await.unwrap());
    assert_eq!(files_with(folder.path(), MARK), 0);
}

/// The row is lost and a takedown names the blob: a purge finds it at its end and deletes it. Nobody is served it.
#[tokio::test]
async fn a_lost_row_under_a_takedown() {
    let folder = tempfile::tempdir().unwrap();
    let id = damaged_row(folder.path(), true).await;
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(!ceg.has_blob(&id).await.unwrap(), "it is not known");
    take_down(&ceg, &id).await;
    assert_eq!(ceg.get_blob(&id).await.unwrap(), None);
    assert_eq!(ceg.blob_head(&id).await.unwrap(), None);
    let again = ceg.store_planned_blob(plain(MARK)).await;
    assert!(matches!(again, Err(BlobError::Purged { .. })), "{again:?}");
    assert_eq!(files_with(folder.path(), MARK), 1);
    assert!(ceg.has_blob(&id).await.unwrap(), "there are bytes of it");
    assert_eq!(
        files_with(folder.path(), MARK),
        1,
        "and a look takes nothing"
    );
    assert!(as_a_purge_does(&ceg, &id).await);
    assert_eq!(files_with(folder.path(), MARK), 0);
}

/// A takedown refuses the bytes at every write: a blob, a manifest, and one chunk of a batch, whose others are kept.
#[tokio::test]
async fn a_takedown_refuses_a_write() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let refused = |r| matches!(r, Err(BlobError::Purged { .. }));
    for sha in [sha(MARK), manifest_sha(1), sha(&body(3))] {
        take_down(&ceg, &sha).await;
    }
    assert!(refused(ceg.store_planned_blob(plain(MARK)).await));
    assert!(refused(
        ceg.store_planned_dag(planned_dag(1, STREAMS[0])).await
    ));
    let mut batch = planned_chunks(&mut Rng(crate::store::ceg::shifted(5)));
    let row = batch.rows[0].clone();
    batch.binding = None;
    batch.rows = (0..3usize)
        .map(|n| ChunkFloorRow {
            slot: n,
            seq_i64: n as i64,
            sha256: sha(&body(n as u64 + 2)),
            bytes_inline: Some(body(n as u64 + 2)),
            ..row.clone()
        })
        .collect();
    let got = ceg.store_planned_chunk_batch(batch).await.unwrap();
    use crate::federation::blob_admit::ItemAppended::{Ok as Taken, Purged};
    assert_eq!(
        got,
        [(0, Taken), (1, Purged(hex::encode([0xAB; 32]))), (2, Taken)]
    );
    assert_eq!(below(&ceg, |s| Ok(s.pieces(&[0; 32], 9)?.len())).await, 2);
}

/// The store does not check that bytes hash to their address. The door does, before it asks a backend for anything.
#[tokio::test]
async fn bytes_that_are_not_the_address() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let mut wrong = sha(MARK);
    wrong[31] ^= 1;
    let floor = crate::federation::StorageFloor::resolved(
        crate::federation::types::cohort_scope::CryptoTier::Plaintext,
    );
    let put = async |at: &Sha| {
        let body = crate::federation::BlobBody::Inline(MARK.to_vec());
        let none = ReversedTakedowns::default();
        crate::federation::blob_admit::store_blob_local_planned(
            &ceg,
            at,
            body,
            None,
            "federation",
            floor,
            None,
            None,
            none,
        )
        .await
    };
    assert!(put(&wrong).await.is_err());
    let empty = below(&ceg, |s| {
        Ok(s.pieces(&[0; 32], 9)?.is_empty() && under(s, spaces::BLOB, &[])?.is_empty())
    });
    assert!(empty.await, "nothing was asked of the store");
    put(&sha(MARK)).await.unwrap();
}

/// A row that cannot be read is there: the blob is held, a read is an error, and a delete deletes.
#[tokio::test]
async fn a_row_that_cannot_be_read() {
    let folder = tempfile::tempdir().unwrap();
    let id = damaged_row(folder.path(), false).await;
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(ceg.has_blob(&id).await.unwrap());
    assert!(ceg.get_blob(&id).await.is_err());
    assert!(ceg.delete_blob(&id).await.unwrap());
    assert!(!below(&ceg, move |s| super::is_held(s, &id)).await);
    assert_eq!(files_with(folder.path(), MARK), 0);
}

/// More links than a page of keys.
#[tokio::test]
async fn a_long_manifest() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let mut planned = planned_dag(2, STREAMS[0]);
    let m = planned.manifest_sha().unwrap();
    planned.links = (0..5000i64)
        .map(|n| (n, sha(&number(n)).to_vec()))
        .collect();
    ceg.store_planned_dag(planned).await.unwrap();
    let links = ceg.dag_chunks_of_manifest(&m).await.unwrap();
    let want: Vec<_> = (0..5000).map(|n| (n as u64, sha(&number(n)))).collect();
    assert!(links == want, "{} links", links.len());
    let last = ceg.dag_manifests_of_chunk(&sha(&number(4999))).await;
    assert_eq!(last.unwrap(), vec![m]);
}

/// The same unsealed file in two streams: both have their links, the number of a chunk is said once, and what a stream lacks is
/// added to it alone.
#[tokio::test]
async fn one_manifest_of_two_streams() {
    async fn both<D>(d: &D) -> Vec<String>
    where
        D: BlobWriteStore + BlobFloorStore,
    {
        let (m, chunk) = (manifest_sha(1), sha(&body(3)));
        let mut said = vec![];
        for stream in [STREAMS[1], STREAMS[0], STREAMS[1]] {
            let mut planned = planned_dag(1, stream);
            if said.is_empty() {
                // the first time only a part of it
                planned.links.pop();
            }
            d.store_planned_dag(planned).await.unwrap();
            said.push(say(d.streams_of_manifest(&m).await));
            said.push(say(d.dag_chunks_of_manifest(&m).await));
            said.push(say(d.dag_streams_naming(&chunk).await));
            said.push(say(d.dag_manifests_of_chunk(&chunk).await));
            for stream in STREAMS {
                said.push(say(d.stream_manifests(stream).await));
            }
        }
        said.push(say(d.streams_of_manifest(&chunk).await));
        said
    }
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let said = both(&ceg).await;
    assert_eq!(said[0], say::<_, ()>(Ok(vec![STREAMS[1]])));
    assert_eq!(said[7], say::<_, ()>(Ok(vec![STREAMS[0], STREAMS[1]])));
    let sqlite = SqliteBackend::open_in_memory().await.unwrap();
    crate::store::Backend::run_migrations(&sqlite)
        .await
        .unwrap();
    assert_eq!(said, both(&sqlite).await);
}

/// Each of two streams has lost something else, and both still count as the manifest's.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_lost_stream_of_a_manifest() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let mut rng = Rng(crate::store::ceg::shifted(5));
    for stream in &STREAMS[..2] {
        ceg.store_planned_dag(planned_dag(1, stream)).await.unwrap();
        let mut chunks = planned_chunks(&mut rng);
        chunks.stream_id = (*stream).into();
        chunks.cohort_scope = "federation".into();
        ceg.store_planned_chunk_batch(chunks).await.unwrap();
    }
    ceg.store_planned_blob(plain(&body(2))).await.unwrap();
    let m = manifest_sha(1);
    let anna = key(&[&m, &hash(STREAMS[0])]);
    forget(&ceg, spaces::DAG_CHUNK, &anna).await;
    assert_eq!(ceg.streams_of_manifest(&m).await.unwrap(), [STREAMS[1]]);
    let ceg = after_a_loss(folder.path(), ceg).await;
    let counted = unsure(&ceg);
    assert_eq!(ceg.streams_of_manifest(&m).await.unwrap(), STREAMS[..2]);
    assert_eq!(unsure(&ceg), counted + 1, "it may still lack one");
    let places = ceg.stream_positions_of_chunk(&sha(&body(2))).await.unwrap();
    let at_the_start = |s: &str| places.iter().any(|(of, at)| of == s && at.seq == 0);
    assert!(at_the_start(STREAMS[0]) && at_the_start(STREAMS[1]));
}

/// The children of a root go with it, but for one that another held root has.
#[tokio::test]
async fn children_go_with_their_root() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let [root, other, child, shared] = [b"root", b"othr", b"chil", b"shar"].map(|b| (sha(b), b));
    for (_, bytes) in [root, other, child, shared] {
        ceg.store_planned_blob(plain(bytes)).await.unwrap();
    }
    for (root, index, child) in [(root, 0, child), (root, 1, shared), (other, 0, shared)] {
        let at = key(&[&root.0, &number(index)]);
        put_fact(&ceg, spaces::ROOT_CHILD, at.clone(), child.0.to_vec()).await;
        put_fact(&ceg, spaces::CHILD_ROOT, key(&[&child.0, &at]), vec![]).await;
    }
    let mut roots = vec![root.0, other.0];
    roots.sort_unstable();
    assert_eq!(ceg.dag_manifests_of_chunk(&shared.0).await.unwrap(), roots);
    assert!(ceg.delete_blob(&root.0).await.unwrap());
    for (blob, held) in [(root, false), (child, false), (shared, true), (other, true)] {
        assert_eq!(ceg.has_blob(&blob.0).await.unwrap(), held);
        let there = below(&ceg, move |s| s.has_piece(&blob.0)).await;
        assert_eq!(there, held, "its piece");
    }
    assert!(ceg.delete_blob(&other.0).await.unwrap());
    assert!(
        !ceg.has_blob(&shared.0).await.unwrap(),
        "nobody has it any more"
    );
}

/// Writes and deletes of one blob from several threads: whenever the row is there, so are the bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_beside_deletes() {
    let ceg = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    let id = sha(MARK);
    // how often a delete deleted, or a read found it, and how often not
    let mut all = [[0; 2]; 3];
    // how the threads meet is not ours to say, so again until each has happened often enough
    for _ in 0..50 {
        if all[1..].iter().flatten().all(|n| *n >= 20) {
            break;
        }
        let tasks: Vec<_> = (0..6)
            .map(|n| {
                let ceg = ceg.clone();
                tokio::spawn(async move {
                    let mut did = [0; 2];
                    for _ in 0..150 {
                        let was_there = match n % 3 {
                            0 => {
                                ceg.store_planned_blob(plain(MARK)).await.unwrap();
                                continue;
                            }
                            1 => ceg.delete_blob(&id).await.unwrap(),
                            // an error where the bytes of a row are gone
                            _ => ceg.get_blob(&id).await.unwrap().is_some(),
                        };
                        did[usize::from(was_there)] += 1;
                    }
                    (n % 3, did)
                })
            })
            .collect();
        for t in tasks {
            let (kind, did) = t.await.unwrap();
            (0..2).for_each(|n| all[kind][n] += did[n]);
        }
    }
    assert!(all[1..].iter().flatten().all(|n| *n >= 20), "{all:?}");
    let (row, piece) = below(&ceg, move |s| {
        Ok((super::is_held(s, &id)?, s.has_piece(&id)?))
    })
    .await;
    assert_eq!(row, piece);
}

/// Eight ask a new store at once for what the first of them makes. What each was given, and how many had made one too and found under the
/// lock that another was first: they took it in this function and wrote nothing.
#[cfg(feature = "ceg-under-test")]
async fn eight_at_once<T, F>(
    ceg: CegBackend,
    function: &str,
    ask: impl Fn(std::sync::Arc<CegBackend>) -> F,
) -> (Vec<T>, usize)
where
    T: Send + 'static,
    F: std::future::Future<Output = T> + Send + 'static,
{
    let ceg = std::sync::Arc::new(ceg);
    ceg.for_tests().watch();
    let asked: Vec<_> = (0..8).map(|_| tokio::spawn(ask(ceg.clone()))).collect();
    let mut given = vec![];
    for a in asked {
        given.push(a.await.unwrap());
    }
    let calls = ceg.for_tests().calls();
    let second = |(f, did): &&(&str, crate::store::ceg::watched::Did)| {
        *f == function && did.locks > 0 && did.writes.is_empty()
    };
    (given, calls.iter().filter(second).count())
}

/// The key that seals content is made once, for all that ask at the same time and after a close.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_content_master() {
    // a store where nobody came second says nothing of it, so there are more until it has happened
    let (mut second, mut rounds) = (0, 0);
    let keys = loop {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let (keys, came_second) =
            eight_at_once(ceg, "load_or_init_content_master_row", |ceg| async move {
                ceg.load_or_init_content_master().await.unwrap()
            })
            .await;
        second += came_second;
        rounds += 1;
        // not `assert_eq`, which would print them
        assert!(keys.iter().all(|k| *k == keys[0]), "two keys");
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let after = ceg.load_or_init_content_master().await.unwrap();
        assert!(after == keys[0], "two keys after a close");
        if second >= 5 || rounds == 50 {
            break keys;
        }
    };
    assert!(second >= 5, "{second} came second in {rounds} stores");
    assert!(keys[0] != [0; 32]);
}

/// The key pair for what others wrap is made once, its private halves belong to its public ones, and they lie in no file in
/// plain. Nothing here prints them.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_key_pair_for_grants() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    // a store where nobody came second says nothing of it, so there are more until it has happened
    let (mut second, mut rounds) = (0, 0);
    let (ceg, folder, pairs) = loop {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let (pairs, came_second) =
            eight_at_once(ceg, "load_or_init_content_kem_identity", |ceg| async move {
                ceg.load_or_init_content_kem_identity().await.unwrap()
            })
            .await;
        second += came_second;
        rounds += 1;
        // not `assert_eq`, which would print them
        assert!(pairs.iter().all(|k| *k == pairs[0]), "two pairs");
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let after = ceg.load_or_init_content_kem_identity().await.unwrap();
        assert!(after == pairs[0], "two pairs after a close");
        if second >= 5 || rounds == 50 {
            break (ceg, folder, pairs);
        }
    };
    assert!(second >= 5, "{second} came second in {rounds} stores");
    let private = ceg.load_content_kem_private_halves().await.unwrap();
    assert_eq!(
        b64.encode(&private.ml_kem_768_pub),
        pairs[0].ml_kem_768_pubkey_b64
    );

    // wrapped for the public halves, opened with the private ones
    use crate::federation::at_rest_cascade::{unwrap_dek_v2_json, wrap_dek_v2};
    let (x, ml) = (&pairs[0].x25519_pubkey_b64, &pairs[0].ml_kem_768_pubkey_b64);
    let wrapped = wrap_dek_v2(x, ml, &[5; 32]).unwrap();
    assert!(unwrap_dek_v2_json(&private, &wrapped).unwrap() == [5; 32]);
    for secret in [&private.x25519_priv[..], &private.ml_kem_768_priv] {
        for form in [secret.to_vec(), b64.encode(secret).into_bytes()] {
            let found = files_with(folder.path(), &form[..32.min(form.len())]);
            assert!(found == 0, "a private half is in a file in plain");
        }
    }
}

/// What reads facts that nothing writes yet says so, and does not refuse.
#[tokio::test]
async fn a_batch_under_a_present_epoch_is_not_written_yet() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let mut batch = planned_chunks(&mut Rng(crate::store::ceg::shifted(3)));
    batch.binding = Some(binding(&mut Rng(crate::store::ceg::shifted(3))));
    batch.bind_as_declared = false;
    let said = ceg.store_planned_chunk_batch(batch).await.unwrap_err();
    assert!(said
        .to_string()
        .contains("not yet: store_planned_chunk_batch"));
}

/// How long a small write waits while others write blobs of 1 MiB: they have the one lock while the bytes are written and
/// synced. It prints and checks nothing; the numbers are in `STEP2.md`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn how_long_a_small_write_waits_for_blobs() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = std::sync::Arc::new(CegBackend::open(folder.path()).await.unwrap());
    for writers in [0u8, 1, 4] {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blobs: Vec<_> = (0..writers)
            .map(|w| {
                let (ceg, stop) = (ceg.clone(), stop.clone());
                tokio::spawn(async move {
                    let (mut n, mut slowest) = (0u32, std::time::Duration::ZERO);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let mut bytes = vec![w; 1 << 20];
                        bytes[..4].copy_from_slice(&n.to_be_bytes());
                        bytes[4] = writers;
                        let start = std::time::Instant::now();
                        ceg.store_planned_blob(plain(&bytes)).await.unwrap();
                        slowest = slowest.max(start.elapsed());
                        n += 1;
                    }
                    (n, slowest)
                })
            })
            .collect();
        let mut waits = vec![];
        for n in 0..200u32 {
            let start = std::time::Instant::now();
            let key = [&[writers][..], &n.to_be_bytes()].concat();
            let write = ceg.statements("test", move |s| {
                let _alone = s.lock();
                Ok::<_, crate::store::ceg::Failed<crate::store::Error>>(s.store.change(&[
                    Change {
                        space: spaces::DEVICE,
                        key: &key,
                        value: Some(b"small"),
                    },
                ])?)
            });
            write.await.unwrap();
            waits.push(start.elapsed());
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        waits.sort();
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
        let at = |p: usize| ms(waits[waits.len() * p / 100]);
        let mut wrote = (0, 0.0f64);
        for b in blobs {
            let (n, slowest) = b.await.unwrap();
            wrote = (wrote.0 + n, wrote.1.max(ms(slowest)));
        }
        println!(
            "WAIT {writers} writers of 1 MiB ({} blobs, the slowest {:.0} ms): a small write takes {:.1} ms in the \
             middle, {:.1} ms for 95 of 100, {:.1} ms at most",
            wrote.0,
            wrote.1,
            at(50),
            at(95),
            ms(waits[waits.len() - 1])
        );
    }
}

/// A closed store, once more.
fn copy(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.path().is_dir() {
            std::fs::create_dir(&to).unwrap();
            copy(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// One damaged value in the log of facts, with the index as it was. Whatever has to read it is an error, never "none" and
/// never another answer, but for the lists that serve the rest; everything else answers as before; and an open neither refuses the store nor deletes a byte.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_fact_is_never_none() {
    const STEPS: u64 = 150;
    const LISTS: [&str; 6] = [
        "cached ", "chunks ", "granted ", "rooms ", "seals ", "stream ",
    ];
    let mut served = std::collections::BTreeSet::new();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let mut steps = Rng(crate::store::ceg::shifted(3));
    for _ in 0..STEPS {
        let seed = steps.below(u64::MAX) | 1;
        step(&ceg, &mut Rng(seed)).await;
    }
    ceg.load_or_init_content_kem_identity().await.unwrap();
    // one manifest is of one stream alone: else another stream's link says the same as the damaged one
    let links = below(&ceg, |s| under(s, spaces::DAG_CHUNK, &[])).await;
    let first = links[0][..64].to_vec();
    for k in links
        .iter()
        .filter(|k| k[..32] == first[..32] && k[..64] != first)
    {
        forget(&ceg, spaces::DAG_CHUNK, k).await;
    }
    let before = all(&ceg).await;
    // the first facts of each space and the last one, where a value was written
    let facts = below(&ceg, |s| {
        let mut facts = vec![];
        for (name, space) in spaces::ALL.iter().filter(|(_, s)| *s >= spaces::BLOB) {
            let mut keys = under(s, *space, &[])?;
            if keys.len() > 4 {
                keys.drain(3..keys.len() - 1);
            }
            for k in keys {
                let value = s.fact(*space, &k)?.unwrap();
                if !value.is_empty() {
                    facts.push((*name, *space, k, value));
                }
            }
        }
        // so that none of them is in the last commit
        s.change(&[Change {
            space: spaces::DEVICE,
            key: b"the last fact",
            value: Some(&[]),
        }])?;
        Ok(facts)
    })
    .await;
    drop(ceg);
    let whole = std::fs::read(folder.path().join("own-00000001")).unwrap();
    let mut told = std::collections::BTreeMap::<&str, bool>::new();
    for (name, space, k, value) in facts {
        let damaged = tempfile::tempdir().unwrap();
        copy(folder.path(), damaged.path());
        let log = damaged.path().join("own-00000001");
        // the value stands behind its key, which is filled up to 8 bytes, and the last copy is the one that counts
        let fact = [
            &k[..],
            &vec![0; k.len().next_multiple_of(8) - k.len()],
            &value,
        ]
        .concat();
        let mut bad = whole.clone();
        let at = bad.windows(fact.len()).rposition(|w| w == fact);
        let at = at.unwrap_or_else(|| panic!("{name}: a value of {} bytes", value.len()));
        bad[at + fact.len() - value.len().div_ceil(2)] ^= 1;
        std::fs::write(&log, bad).unwrap();
        let ceg = CegBackend::open(damaged.path()).await.unwrap();
        assert!(ceg.absence().sure(), "{name}: nothing is lost");
        let said = below(&ceg, move |s| Ok(s.fact(space, &k))).await;
        assert!(
            matches!(said, Err(ceg_store::Error::Damaged { .. })),
            "{name}"
        );
        // whoever meets it, it is counted by its kind and the host is told, before anything else is asked
        let news = ceg.news().damaged;
        assert!(
            matches!(&news[..], [d] if d.kind == name && d.met == 1),
            "{name}: {news:?}"
        );
        let kind = crate::store::ceg::Signal::Damaged { kind: name };
        assert_eq!(ceg.signals().try_recv(), Ok(kind), "{name}");
        let after = all(&ceg).await;
        let differ: Vec<_> = before.iter().zip(&after).filter(|(b, a)| a != b).collect();
        for (b, a) in &differ {
            // where a missing entry only holds back, a list serves the rest
            let list = LISTS.iter().any(|l| b.starts_with(l));
            let rest = list && a.contains(" Ok(") && a.len() < b.len();
            // Whoever asks these before a delete has to hear of what can only be read in part. They are counted by name.
            let read = [
                ("places ", "stream_positions_of_chunk"),
                ("producer ", "stream_producer"),
                ("newest ", "latest_stream_sth"),
                ("stream ", "stream_chunks"),
            ];
            let read = read.iter().find(|r| b.starts_with(r.0));
            let named = read.is_some_and(|r| {
                let answers = ceg.news().answers;
                a.contains(" Ok(") && answers.iter().any(|a| a.read == r.1 && a.given > 0)
            });
            assert!(
                rest || named || a.ends_with("Err(Backend)"),
                "{name}: {b} became {a}"
            );
            if rest {
                served.insert(b.split(' ').next().unwrap().to_owned());
            }
        }
        // what no read of `all` needs
        let told_here = match name {
            "CONTENT_MASTER" => ceg.load_or_init_content_master().await.is_err(),
            "CONTENT_KEM" => ceg.load_or_init_content_kem_identity().await.is_err(),
            _ => !differ.is_empty(),
        };
        *told.entry(name).or_default() |= told_here;
        drop(ceg);
        // no byte was deleted, and none is damaged by it: with the good log all is as before
        // The notes that say how far the log goes come with it, for a question can have written something: a log that is shorter than they say has
        // lost records. The files of bytes stay as they are now.
        for name in ["own-00000001", "newest-own", "newest-log", "confirmed"] {
            std::fs::copy(folder.path().join(name), damaged.path().join(name)).unwrap();
        }
        std::fs::remove_file(damaged.path().join("index")).unwrap();
        let ceg = CegBackend::open(damaged.path()).await.unwrap();
        assert_eq!(all(&ceg).await, before, "{name}");
    }
    let served: Vec<_> = served.iter().map(|s| &s[..]).collect();
    assert_eq!(served, LISTS.map(str::trim));
    // read by a write of chunks only
    let silent: Vec<_> = told.iter().filter(|t| !*t.1).map(|t| *t.0).collect();
    // The second is only a name, and other facts say it: the answers are whole.
    assert_eq!(silent, ["STREAM_COUNT", "STREAM_OF_CHUNK"]);
    assert!(told.len() >= 15, "{told:?}");
}

/// Let a call panic behind a step, on a thread of its own.
async fn panics<T: Send + 'static>(work: impl std::future::Future<Output = T> + Send + 'static) {
    let ended = tokio::spawn(work).await;
    assert!(ended.is_err_and(|e| e.is_panic()), "it did not panic");
}

/// A write that panics between its pieces and its facts, in a process that goes on. Nothing of it is held, and the same
/// call made again gives what one call gives.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_panicked() {
    use super::work::cut::{at, Behind};
    // of its own, for the tests run beside each other and share the places to panic at
    const MARK: &[u8] = b"BYTES OF A WRITE THAT PANICKED";
    let batch = || {
        let mut c = planned_chunks(&mut Rng(crate::store::ceg::shifted(5)));
        c.binding = None;
        for row in &mut c.rows {
            let bytes = [MARK, row.bytes_inline.as_ref().unwrap()].concat();
            row.sha256 = sha(&bytes);
            row.size_bytes = bytes.len() as i64;
            row.bytes_inline = Some(bytes);
        }
        c
    };
    for deleted_before in [false, true] {
        let whole = CegBackend::open_in_memory().await.unwrap();
        let ceg = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        if deleted_before {
            // so that there is a note of each
            for d in [&whole, &*ceg] {
                d.store_planned_blob(plain(MARK)).await.unwrap();
                assert!(d.delete_blob(&sha(MARK)).await.unwrap());
            }
        }
        at(Behind::Piece, sha(MARK));
        let other = ceg.clone();
        panics(async move { say(other.store_planned_blob(plain(MARK)).await) }).await;
        assert!(below(&ceg, |s| s.has_piece(&sha(MARK))).await);
        assert!(!ceg.has_blob(&sha(MARK)).await.unwrap(), "nobody stored it");

        let chunk = batch().rows[0].sha256;
        at(Behind::Piece, chunk);
        let other = ceg.clone();
        panics(async move { say(other.store_planned_chunk_batch(batch()).await) }).await;
        assert!(!ceg.has_blob(&chunk).await.unwrap());

        for d in [&whole, &*ceg] {
            d.store_planned_blob(plain(MARK)).await.unwrap();
        }
        let theirs = say(whole.store_planned_chunk_batch(batch()).await);
        assert_eq!(say(ceg.store_planned_chunk_batch(batch()).await), theirs);
        assert_eq!(all(&*ceg).await, all(&whole).await);
        assert_eq!(
            facts_like_tables(&ceg).await,
            facts_like_tables(&whole).await
        );
        assert!(ceg.has_blob(&sha(MARK)).await.unwrap());
    }
}

/// A delete that panics between its facts and the piece. The same call finishes it, and so do any write and the
/// question `has_blob`, which whoever deletes asks first.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_that_panicked() {
    use super::work::cut::{at, Behind};
    const START: &[u8] = b"BYTES OF A DELETE THAT PANICKED: ";
    for how in ["again", "question", "write", "the same bytes"] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = std::sync::Arc::new(CegBackend::open(folder.path()).await.unwrap());
        // of its own, for the tests run beside each other and share the places to panic at
        let bytes = [START, how.as_bytes()].concat();
        let id = sha(&bytes);
        ceg.store_planned_blob(plain(&bytes)).await.unwrap();
        at(Behind::Facts, id);
        let other = ceg.clone();
        panics(async move { other.delete_blob(&id).await.unwrap() }).await;
        assert_eq!(
            ceg.get_blob(&id).await.unwrap(),
            None,
            "nobody is served it"
        );
        assert_eq!(files_with(folder.path(), &bytes), 1);
        match how {
            "again" => {
                let other = ceg.clone();
                let deleted = tokio::spawn(async move { other.delete_blob(&id).await });
                assert!(deleted.await.unwrap().unwrap(), "this one deleted it");
            }
            "question" => assert!(!ceg.has_blob(&id).await.unwrap()),
            "write" => ceg.store_planned_blob(plain(b"another")).await.unwrap(),
            _ => ceg.store_planned_blob(plain(&bytes)).await.unwrap(),
        }
        let held = how == "the same bytes";
        assert_eq!(ceg.get_blob(&id).await.unwrap().is_some(), held, "{how}");
        assert_eq!(
            files_with(folder.path(), &bytes),
            usize::from(held),
            "{how}"
        );
        assert_eq!(ceg.has_blob(&id).await.unwrap(), held, "{how}");
        assert_eq!(ceg.delete_blob(&id).await.unwrap(), held, "{how}");
    }
}

async fn forget(ceg: &CegBackend, space: ceg_store::types::Space, prefix: &[u8]) {
    let prefix = prefix.to_vec();
    below(ceg, move |s| {
        for key in under(s, space, &prefix)? {
            let (key, value) = (&key[..], None);
            s.change(&[Change { space, key, value }])?;
        }
        Ok(())
    })
    .await;
}

/// Open again, in the state "records lost".
#[cfg(feature = "ceg-under-test")]
async fn after_a_loss(folder: &Path, ceg: CegBackend) -> CegBackend {
    drop(ceg);
    crate::store::ceg::for_tests::say_facts_were_lost(folder).unwrap();
    CegBackend::open(folder).await.unwrap()
}

/// The deletes that waited since the open: for what, and how often.
#[cfg(feature = "ceg-under-test")]
fn waits(ceg: &CegBackend) -> Vec<(&'static str, u64)> {
    let waiting = ceg.news().waiting;
    waiting.iter().map(|w| (w.read, w.times)).collect()
}

/// A signed file row that names these bytes.
#[cfg(feature = "ceg-under-test")]
fn file_row(n: u64, of: &Sha) -> crate::federation::edition2::door::AdmittedRow {
    let digest = format!("sha256:{}", hex::encode(of));
    row_with(n, ciris_verify_core::cde::Value::Text(digest))
}

/// A signed file row that states this as its digest.
#[cfg(feature = "ceg-under-test")]
fn row_with(
    n: u64,
    digest: ciris_verify_core::cde::Value,
) -> crate::federation::edition2::door::AdmittedRow {
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::namespace_match::family_id;
    let t = |s: &str| Value::Text(s.to_owned());
    let seeds = (&[0x54; 32], &[1; 32]);
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(seeds.0, seeds.1);
    let me = "urn:ietf:params:oauth:ckt:sha-256:me";
    let payload = Value::Map(vec![
        (t("asserted_at"), Value::Uint(1_000 + n)),
        (t("author"), t(me)),
        (t("body"), Value::Map(vec![(t("digest"), digest)])),
    ]);
    let family = family_id("file:{version}");
    let bytes = ciris_verify_core::edition2::sign_row_statement(
        &key,
        me,
        me,
        "scores",
        &family,
        &payload,
        vec![],
    );
    crate::ask::rows::decode_statement(&bytes.unwrap()).unwrap()
}

/// A row is held that names these bytes, and it cannot be read. Whoever deletes them "for nothing names them" has not seen it.
/// So the delete waits, with no record lost, and also behind a withdrawal's tombstone. A takedown takes the bytes, and
/// so does whoever has judged the row, but nothing that is not in the list. When the row can be read again nothing waits.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_delete_waits_for_a_damaged_row() {
    use crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS;
    let folder = tempfile::tempdir().unwrap();
    let mut ceg = CegBackend::open(folder.path()).await.unwrap();
    let (bytes, words) = (
        "bytes left: a damaged row may still need them",
        "withdrawn words left: a damaged row may still need them",
    );
    for (n, end) in ["judged", "read again", "a takedown", "read again too"]
        .into_iter()
        .enumerate()
    {
        let n = n as u64;
        let blob = sha(&body(n));
        let row = file_row(n, &blob);
        ceg.store_planned_blob(plain(&body(n))).await.unwrap();
        ceg.put_edition2_statement(&row).await.unwrap();
        assert!(!ceg.delete_bytes_left(&blob).await.unwrap(), "{end}");
        assert_eq!(ceg.bytes_left().await.unwrap(), [], "{end}");
        let id = row.statement_id;
        ceg.for_tests().damage_statement(&id).await.unwrap();
        // nobody asked for them to go
        assert!(!ceg.delete_bytes_left(&blob).await.unwrap(), "{end}");
        assert_eq!(ceg.bytes_left().await.unwrap(), [], "{end}");

        // the first two without a tombstone
        let tombstone = n >= 2;
        let name = match tombstone {
            true => words,
            false => bytes,
        };
        if tombstone {
            tombstone_of(&ceg, &blob, n as u8, WITHDRAWAL_DESCENT_BASIS).await;
        }
        let of = |all: Vec<(&'static str, u64)>| {
            all.into_iter().find(|w| w.0 == name).map_or(0, |w| w.1)
        };
        let before = of(waits(&ceg));
        assert!(!ceg.delete_blob(&blob).await.unwrap(), "{end}: it waits");
        assert_eq!(of(waits(&ceg)), before + 1, "{end}");
        assert!(ceg.has_blob(&blob).await.unwrap(), "{end}");
        let left = ceg.bytes_left().await.unwrap();
        assert_eq!(left.len(), 1, "{end}");
        let row_id = row.row_id.0;
        assert_eq!(left[0].why, WhyLeft::ADamagedRowMayNeedThem { row: row_id });
        assert_eq!((left[0].sha256, left[0].len), (blob, body(n).len() as u64));
        assert_eq!(left[0].notices.len(), usize::from(tombstone), "{end}");

        // What a tombstone names is in the list at the next open too, and the rest when somebody asks again.
        drop(ceg);
        ceg = CegBackend::open(folder.path()).await.unwrap();
        // a reader meets the damage
        assert_eq!(ceg.edition2_statement(&id).await.unwrap(), None);
        let still = ceg.bytes_left().await.unwrap();
        assert_eq!(still.len(), usize::from(tombstone), "{end}");
        assert!(!ceg.delete_blob(&blob).await.unwrap(), "{end}");
        assert_eq!(ceg.bytes_left().await.unwrap(), left, "{end}");
        assert_eq!(files_with(folder.path(), &body(n)), 1, "{end}");

        match end {
            "judged" => assert!(ceg.delete_bytes_left(&blob).await.unwrap()),
            "a takedown" => {
                tombstone_of(&ceg, &blob, 0xAB, "court_order").await;
                assert!(ceg.delete_blob(&blob).await.unwrap());
            }
            _ => {
                ceg.put_edition2_statement(&row).await.unwrap();
                assert_eq!(ceg.bytes_left().await.unwrap(), [], "{end}");
                assert!(!ceg.delete_bytes_left(&blob).await.unwrap(), "{end}");
                // whether that row needs them the asker sees now
                assert!(ceg.delete_blob(&blob).await.unwrap(), "{end}");
            }
        }
        assert_eq!(files_with(folder.path(), &body(n)), 0, "{end}");
        assert_eq!(ceg.bytes_left().await.unwrap(), [], "{end}");
    }
}

/// A signed row with this digest among its hidden words.
#[cfg(feature = "ceg-under-test")]
fn quote(n: u64, digest: &Sha) -> crate::federation::edition2::door::AdmittedRow {
    use ciris_verify_core::cde::Value;
    let hidden = Value::Simple(crate::federation::erasable::SIMPLE_REDACTED_KEYS);
    let digests = Value::Array(vec![Value::Bytes(digest.to_vec())]);
    row_with(n, Value::Map(vec![(hidden, digests)]))
}

/// How long a delete takes where facts were lost and nobody knows which, by how many statements are held. It prints and checks
/// nothing; the numbers are in `BLOBS.md`. In a release build, by hand, for it signs every statement.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn how_long_a_delete_takes_after_a_loss() {
    let ms = |from: std::time::Instant| from.elapsed().as_secs_f64() * 1e3;
    for many in [10_000u64, 100_000] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        for from in (0..many).step_by(1_000) {
            let part = |n: u64| {
                let mine = from + n * 250..from + (n + 1) * 250;
                std::thread::spawn(move || {
                    let digest = |n: u64| sha(&n.to_be_bytes());
                    mine.map(|n| quote(n, &digest(n))).collect::<Vec<_>>()
                })
            };
            let parts = [0, 1, 2, 3].map(part).map(|p| p.join().unwrap());
            let rows = parts.concat();
            let put = ceg.statements("test", move |s| {
                let new = rows.iter().map(|r| crate::store::ceg::held::New {
                    statement: r.statement_id,
                    row: r.row_id.0,
                    bytes: &r.bytes,
                });
                let new: Vec<_> = new.collect();
                Ok::<_, crate::store::ceg::Failed<BlobError>>(s.put(&mut s.lock(), &new)?)
            });
            put.await.unwrap();
        }
        for n in 0..3 {
            ceg.store_planned_blob(plain(&body(n))).await.unwrap();
        }
        let ceg = after_a_loss(folder.path(), ceg).await;
        let mut took = vec![];
        for n in 0..3 {
            let start = std::time::Instant::now();
            assert!(ceg.delete_blob(&sha(&body(n))).await.unwrap());
            took.push(ms(start));
        }
        println!("DELETE after a loss, {many} statements: {took:.1?} ms");
    }
}

/// What the note of a store that is left alone writes, by the statements that came since the last one. It prints and checks nothing;
/// the numbers are in `STEP2.md`. By hand, on Linux.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn how_much_the_note_writes() {
    let written = || -> u64 {
        let io = std::fs::read_to_string("/proc/self/io").unwrap();
        let line = io.lines().find_map(|l| l.strip_prefix("wchar: "));
        line.unwrap().parse().unwrap()
    };
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let put = async |from: u64, many: u64| {
        let rows: Vec<_> = (from..from + many)
            .map(|n| quote(n, &sha(&n.to_be_bytes())))
            .collect();
        let put = ceg.statements("test", move |s| {
            let new = rows.iter().map(|r| crate::store::ceg::held::New {
                statement: r.statement_id,
                row: r.row_id.0,
                bytes: &r.bytes,
            });
            let new: Vec<_> = new.collect();
            Ok::<_, crate::store::ceg::Failed<BlobError>>(s.put(&mut s.lock(), &new)?)
        });
        put.await.unwrap();
    };
    let mut held = 0;
    for many in [100, 17_000] {
        while held < many {
            let part = (many - held).min(500);
            put(held, part).await;
            held += part;
        }
        for burst in [1, 1, 1, 5, 5, 30, 30, 60] {
            // the backend's own note of what came before
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            let before = written();
            put(held, burst).await;
            held += burst;
            let (put, start) = (written(), std::time::Instant::now());
            below(&ceg, |s| s.note_the_end()).await;
            let ms = start.elapsed().as_secs_f64() * 1e3;
            let index = std::fs::metadata(folder.path().join("index"))
                .unwrap()
                .len();
            println!(
                "NOTE {held} statements, index {} KB: burst of {burst}: put {} KB, note {} bytes in {ms:.1} ms",
                index / 1024,
                (put - before) / 1024,
                written() - put
            );
        }
    }
}

/// Words that are kept as a sealed copy, at an address that is not their digest. Where facts were lost and nobody knows which, the
/// delete of the copy waits for a held row that has the digest in it, until the record says that the row had them.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_sealed_copy_waits_for_a_row_without_its_record() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let (copy, digest) = (sha(&body(1)), [9; 32]);
    ceg.store_planned_blob(plain(&body(1))).await.unwrap();
    let of = hex::encode([8; 32]);
    let seal = ceg.put_disclosure_seal(&digest, &copy, &of, "wrapped", "self");
    seal.await.unwrap();
    let row = quote(1, &digest);
    ceg.put_edition2_statement(&row).await.unwrap();
    let erased = quote(3, &sha(&body(3)));
    ceg.put_edition2_statement(&erased).await.unwrap();
    ceg.store_planned_blob(plain(&body(3))).await.unwrap();
    let ceg = after_a_loss(folder.path(), ceg).await;
    assert!(!ceg.delete_blob(&copy).await.unwrap());
    // a row that is gone since needs nothing
    assert!(!ceg.delete_blob(&sha(&body(3))).await.unwrap());
    let gone = ceg.for_tests().erase_row(&erased.row_id.0).await;
    assert_eq!(gone.unwrap(), 1);
    assert!(ceg.delete_blob(&sha(&body(3))).await.unwrap());
    // one that comes now has no record because it had no words
    let later = [7; 32];
    ceg.store_planned_blob(plain(&body(2))).await.unwrap();
    let copy_of_it = sha(&body(2));
    let seal = ceg.put_disclosure_seal(&later, &copy_of_it, &of, "wrapped", "self");
    seal.await.unwrap();
    ceg.put_edition2_statement(&quote(2, &later)).await.unwrap();
    assert!(ceg.delete_blob(&copy_of_it).await.unwrap());
    let left = ceg.bytes_left().await.unwrap();
    let row = row.row_id.0;
    assert_eq!(left[0].why, WhyLeft::ItsRecordMayBeLost { row });
    // on record: whoever deletes has heard of it
    let id = crate::federation::edition2::names::RowId(row);
    ceg.note_blob_received(&copy, &id).await.unwrap();
    assert_eq!(ceg.bytes_left().await.unwrap(), []);
    assert!(ceg.delete_blob(&copy).await.unwrap());
}

/// A list of files in the cache is evicted though its own row states its digest and facts were lost, for a row that only names bytes
/// is seen by whoever asks. Where that row is damaged the delete waits, and from then on the list is not offered for it.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_cached_list_that_waits_is_asked_for_once() {
    use ciris_verify_core::cde::Value;
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let cached = async |ceg: &CegBackend| {
        let all = ceg.tree_cache_entries().await.unwrap();
        all.into_iter().map(|e| e.sha256).collect::<Vec<_>>()
    };
    for n in 1..=2 {
        let of = sha(&body(n));
        ceg.store_planned_blob(plain(&body(n))).await.unwrap();
        ceg.tree_cache_note(&of, "row", false, 1, 1).await.unwrap();
    }
    let (first, second) = (sha(&body(1)), sha(&body(2)));
    let names_it = row_with(1, Value::Bytes(first.to_vec()));
    ceg.put_edition2_statement(&names_it).await.unwrap();
    let its_row = file_row(2, &second);
    ceg.put_edition2_statement(&its_row).await.unwrap();
    let ceg = after_a_loss(folder.path(), ceg).await;
    assert!(ceg.tree_cache_delete_blob(&first).await.unwrap());

    let id = its_row.statement_id;
    ceg.for_tests().damage_statement(&id).await.unwrap();
    assert_eq!(cached(&ceg).await, [second]);
    assert!(!ceg.tree_cache_delete_blob(&second).await.unwrap());
    assert!(cached(&ceg).await.is_empty(), "not again");
    assert_eq!(waits(&ceg)[0].1, 1);
    ceg.put_edition2_statement(&its_row).await.unwrap();
    assert_eq!(cached(&ceg).await, [second]);
    assert!(ceg.tree_cache_delete_blob(&second).await.unwrap());
}

/// A header that cannot be read does not say that this is a takedown, so the bytes stay. A child of a root waits with its root.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_delete_waits_where_the_header_is_damaged_and_for_a_child() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let (root, child) = (sha(&body(1)), sha(&body(2)));
    for n in [1, 2] {
        ceg.store_planned_blob(plain(&body(n))).await.unwrap();
    }
    let at = |a: &Sha, b: &Sha| key(&[a, b]);
    let [down, up] = [at(&root, &child), at(&child, &root)];
    put_fact(&ceg, spaces::ROOT_CHILD, down, child.to_vec()).await;
    put_fact(&ceg, spaces::CHILD_ROOT, up, vec![]).await;
    let row = file_row(1, &child);
    ceg.put_edition2_statement(&row).await.unwrap();
    let damaged = ceg.for_tests().damage_statement(&row.statement_id).await;
    damaged.unwrap();
    assert!(!ceg.delete_blob(&root).await.unwrap());
    assert_eq!(files_with(folder.path(), &body(2)), 1);

    take_down(&ceg, &root).await;
    assert_eq!(ceg.bytes_left().await.unwrap(), [], "a takedown");
    let notice = [0xAB; 32];
    let good = ceg.for_tests().fact("PURGE_NOTICES", &notice).await;
    put_fact(&ceg, spaces::PURGE_NOTICES, notice.to_vec(), vec![]).await;
    assert!(ceg.delete_blob(&root).await.is_err(), "a header of no form");
    ceg.for_tests()
        .delete_fact("PURGE_NOTICES", &notice)
        .await
        .unwrap();
    assert!(!ceg.delete_blob(&root).await.unwrap(), "no header");
    assert_eq!(ceg.bytes_left().await.unwrap().len(), 1);
    let good = good.unwrap().unwrap();
    put_fact(&ceg, spaces::PURGE_NOTICES, notice.to_vec(), good).await;
    assert!(ceg.delete_blob(&root).await.unwrap());
    for n in [1, 2] {
        assert_eq!(files_with(folder.path(), &body(n)), 0);
    }
}

/// How many answers since the open may have been wrong.
#[cfg(feature = "ceg-under-test")]
fn unsure(ceg: &CegBackend) -> u64 {
    ceg.news().answers.iter().map(|a| a.given).sum()
}

/// A stream's row, its files and the places of its chunks each say its name. Any one of them is enough, and with none left nobody
/// knows it.
#[tokio::test]
async fn a_stream_has_its_name_from_any_fact_that_is_left() {
    const NAME: &str = "s-0";
    let says = [
        spaces::STREAM,
        spaces::DAG_OF_STREAM,
        spaces::STREAM_OF_CHUNK,
    ];
    for left in says.iter().map(Some).chain([None]) {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        for stream in ["s-1", NAME] {
            let mut chunks = planned_chunks(&mut Rng(crate::store::ceg::shifted(5)));
            chunks.binding = None;
            chunks.stream_id = stream.into();
            ceg.store_planned_chunk_batch(chunks).await.unwrap();
        }
        ceg.store_planned_dag(planned_dag(0, NAME)).await.unwrap();
        for space in says {
            assert!(!below(&ceg, move |s| under(s, space, &[])).await.is_empty());
            if Some(&space) != left {
                forget(&ceg, space, &[]).await;
            }
        }
        let name = below(&ceg, |s| super::name_of(s, &hash(NAME))).await;
        assert_eq!(name.as_deref(), left.map(|_| NAME), "{left:?}");
    }
}

/// The links and places of a chunk are lost, one after the other. As long as a manifest is held that lists it, both reads
/// still know the file. Outside the state nobody looks.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_lost_link_is_read_from_the_manifest() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let chunk = sha(&body(2));
    ceg.store_planned_blob(plain(&body(2))).await.unwrap();
    ceg.store_planned_dag(planned_dag(0, "s-0")).await.unwrap();
    ceg.store_planned_dag(planned_dag(1, "s-1")).await.unwrap();
    // a manifest that cannot be read is passed over
    ceg.store_planned_dag(planned_dag(3, "s-3")).await.unwrap();
    let hex = hex::encode(manifest_sha(3));
    let bad = folder.path().join("bytes").join(&hex[..2]).join(&hex);
    std::fs::write(bad, b"no manifest").unwrap();
    let (m0, m1) = (manifest_sha(0), manifest_sha(1));
    let both: std::collections::BTreeSet<Sha> = [m0, m1].into();
    let manifests = async |ceg: &CegBackend| {
        let of = ceg.dag_manifests_of_chunk(&chunk).await.unwrap();
        of.into_iter().collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(manifests(&ceg).await, both);
    forget(&ceg, spaces::DAG_OF_CHUNK, &key(&[&chunk, &m1])).await;
    assert_eq!(manifests(&ceg).await, [m0].into(), "nothing is lost here");
    assert!(ceg
        .stream_positions_of_chunk(&chunk)
        .await
        .unwrap()
        .is_empty());

    let ceg = after_a_loss(folder.path(), ceg).await;
    let counted = unsure(&ceg);
    assert_eq!(manifests(&ceg).await, both);
    let streams = |at: Vec<(String, crate::federation::StreamChunkRef)>| {
        at.into_iter()
            .map(|(s, at)| (s, at.seq))
            .collect::<Vec<_>>()
    };
    let places = streams(ceg.stream_positions_of_chunk(&chunk).await.unwrap());
    assert_eq!(places, [("s-0".to_owned(), 1), ("s-1".to_owned(), 0)]);
    assert_eq!(unsure(&ceg), counted + 2, "each may still lack one");
    let naming = ceg.dag_streams_naming(&chunk).await.unwrap().unwrap();
    assert_eq!(naming, ["s-0", "s-1"]);

    // no link at all of the second one, and no stream: its manifest is known, and not whose it is
    forget(&ceg, spaces::DAG_CHUNK, &m1).await;
    assert_eq!(manifests(&ceg).await, both);
    let places = streams(ceg.stream_positions_of_chunk(&chunk).await.unwrap());
    assert_eq!(places, [("s-0".to_owned(), 1)]);
    // A delete now leaves a chunk that this file may need, and says so. Not so where every manifest that lists the chunk is
    // known by its stream: then whoever deletes was told.
    ceg.store_planned_blob(plain(&body(1))).await.unwrap();
    assert!(ceg.delete_blob(&sha(&body(1))).await.unwrap());
    assert_eq!(waits(&ceg), [], "only s-0 has it");
    for n in 1..=2 {
        assert!(!ceg.delete_blob(&chunk).await.unwrap(), "it waits");
        let name = "a chunk left that a held file may still need";
        assert_eq!(waits(&ceg), [(name, n)]);
        assert!(ceg.get_blob(&chunk).await.unwrap().is_some());
    }
    let [left] = &ceg.bytes_left().await.unwrap()[..] else {
        panic!("one")
    };
    assert_eq!((left.sha256, &left.notices[..]), (chunk, &[][..]));
    assert_eq!(left.why, WhyLeft::AFileMayNeedThem { manifest: m1 });
    // a takedown that names the chunk itself takes it all the same
    take_down(&ceg, &chunk).await;
    assert_eq!(ceg.bytes_left().await.unwrap(), []);
    assert!(as_a_purge_does(&ceg, &chunk).await);
    assert_eq!(files_with(folder.path(), &body(2)), 0);
    // and nothing of it
    forget(&ceg, spaces::BLOB, &m1).await;
    assert_eq!(manifests(&ceg).await, [m0].into());
}

/// **`has_blob` answers on a disk that takes no write**, though it takes away bytes that a takedown names and that have no row: there is no
/// such blob. The bytes go with the upkeep once there is room, and the host is told until then.
#[tokio::test]
async fn a_question_is_answered_by_a_store_that_has_stopped() {
    use ceg_store::sim::SimFiles;
    for there in [false, true] {
        let files = SimFiles::new().deletes_are_safe();
        let ceg = CegBackend::open_on(&files).unwrap();
        let id = match there {
            true => put_piece(&ceg, MARK).await,
            false => sha(MARK),
        };
        take_down(&ceg, &id).await;
        files.fail_at(files.operations(), ceg_store::sim::Fault::ShortWrite);
        let refused = below(&ceg, |s| {
            let (key, value) = (&b"no"[..], Some(&b"write"[..]));
            let space = spaces::DEVICE;
            Ok(s.change(&[Change { space, key, value }]).is_err())
        });
        assert!(refused.await, "the disk takes nothing");
        assert!(!ceg.has_blob(&id).await.expect("an answer"));
        let told = ceg.news().unfinished;
        assert_eq!(told.len(), usize::from(there), "{told:?}");
        assert!(told.iter().all(|u| u.left == 1), "{told:?}");
        ceg.maintain().await.ok();
        assert_eq!(ceg.news().unfinished, told, "still so");
    }
}

/// The same while the disk is full, and then there is room.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn bytes_that_could_not_go_go_with_the_upkeep() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let id = put_piece(&ceg, MARK).await;
    take_down(&ceg, &id).await;
    ceg.for_tests().disk_is_full(true);
    assert!(!ceg.has_blob(&id).await.expect("an answer"));
    ceg.maintain().await.expect("no error");
    assert_eq!(files_with(folder.path(), MARK), 1);
    assert_eq!(ceg.news().unfinished.len(), 1);
    ceg.for_tests().disk_is_full(false);
    ceg.maintain().await.expect("room");
    assert_eq!(files_with(folder.path(), MARK), 0);
    assert!(ceg.news().unfinished.is_empty());
}

/// **The use time of a list in the cache is not worth its read**: where it cannot be written it stays as it was, and that is no error.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_use_time_that_cannot_be_written_is_no_error() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let id = sha(MARK);
    ceg.store_planned_blob(plain(MARK)).await.unwrap();
    ceg.tree_cache_note(&id, &"ab".repeat(32), false, 9, 1)
        .await
        .unwrap();
    let minute = async || ceg.tree_cache_entries().await.unwrap()[0].last_served_min;
    ceg.for_tests().disk_is_full(true);
    ceg.tree_cache_touch(&id, 2)
        .await
        .expect("the bytes are read next");
    assert_eq!(minute().await, 1);
    ceg.for_tests().disk_is_full(false);
    ceg.tree_cache_touch(&id, 3).await.unwrap();
    assert_eq!(minute().await, 3);
}

/// **A purge is final when its bytes are gone, and not before.** The removal of the bytes is refused and other writes go through: to a
/// question they are not held, but the purge stays open, and that is no error. It closes when the upkeep has taken them, when a new start
/// has, or by the same call once it can.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_purge_whose_bytes_lie_there_is_not_final() {
    let now = crate::host::clock::now;
    let notice = hex::encode([0xAB; 32]);
    for end in ["upkeep", "a new start", "asked again"] {
        for has_a_row in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let mut ceg = CegBackend::open(folder.path()).await.unwrap();
            let id = match has_a_row {
                true => {
                    ceg.store_planned_blob(plain(MARK)).await.unwrap();
                    sha(MARK)
                }
                false => put_piece(&ceg, MARK).await,
            };
            take_down(&ceg, &id).await;
            ceg.for_tests().bytes_stay(true);
            if has_a_row {
                assert!(ceg.has_blob(&id).await.unwrap());
                assert!(ceg.delete_blob(&id).await.is_err());
            }
            for _ in 0..2 {
                assert!(!ceg.has_blob(&id).await.unwrap(), "nobody is given them");
                let closed = ceg.purge_mark_finalized(&notice, now()).await;
                assert!(!closed.expect("no error"), "{end}: they are there");
                let header = ceg.purge_execution(&notice).await.unwrap().unwrap();
                assert_eq!(header.finalized_at, None, "{end}");
                assert_eq!(files_with(folder.path(), MARK), 1);
                assert_eq!(ceg.news().unfinished.len(), 1);
            }
            ceg.for_tests().bytes_stay(false);
            match end {
                "upkeep" => _ = ceg.maintain().await.unwrap(),
                "a new start" => {
                    drop(ceg);
                    ceg = CegBackend::open(folder.path()).await.unwrap();
                }
                _ => {}
            }
            let closed = ceg.purge_mark_finalized(&notice, now()).await.unwrap();
            assert!(closed, "{end}");
            assert_eq!(files_with(folder.path(), MARK), 0, "{end}");
            assert!(ceg.news().unfinished.is_empty(), "{end}");
        }
    }
}

/// Bytes that the purge does not name, for a steward's purge names rows and not their words: their delete was refused, or cut in this process
/// after its facts, and none is final.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_purge_whose_bytes_lie_there_without_its_naming_them_is_not_final() {
    for cut in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        take_down(&ceg, &sha(b"something else")).await;
        ceg.for_tests().bytes_stay(true);
        if cut {
            // as a delete leaves it that got no further: the piece and the note of it
            let id = put_piece(&ceg, MARK).await;
            put_fact(&ceg, spaces::BLOB_GOING, id.to_vec(), vec![]).await;
        } else {
            ceg.store_planned_blob(plain(MARK)).await.unwrap();
            assert!(ceg.delete_blob(&sha(MARK)).await.is_err());
        }
        let notice = hex::encode([0xAB; 32]);
        let close = async || {
            let now = crate::host::clock::now();
            ceg.purge_mark_finalized(&notice, now).await.unwrap()
        };
        assert!(!close().await, "{cut}");
        ceg.for_tests().bytes_stay(false);
        assert!(close().await, "{cut}");
        assert_eq!(files_with(folder.path(), MARK), 0, "{cut}");
    }
}

/// Bytes that have to go at an open: those that a takedown names, those of a delete that was cut, and those that a write left.
const TO_GO: [&str; 3] = ["named", "going", "loose"];

async fn put_to_go(ceg: &CegBackend, case: &str) -> Sha {
    let id = put_piece(ceg, MARK).await;
    match case {
        "named" => take_down(ceg, &id).await,
        "going" => put_fact(ceg, spaces::BLOB_GOING, id.to_vec(), vec![]).await,
        _ => {}
    }
    id
}

/// The disk is full when the store is opened. The host is told that bytes are left, and the first open with room takes them away.
#[tokio::test]
async fn an_open_on_a_full_disk_says_that_bytes_are_left() {
    use ceg_store::sim::SimFiles;
    for case in TO_GO {
        let files = SimFiles::new().deletes_are_safe();
        let ceg = CegBackend::open_on(&files).unwrap();
        let id = put_to_go(&ceg, case).await;
        drop(ceg);
        files.set_free(Some(0));
        let ceg = CegBackend::open_on(&files).expect("a full disk stops no open");
        assert!(ceg.absence().sure(), "{case}: nothing is lost");
        assert!(below(&ceg, move |s| s.has_piece(&id)).await, "{case}");
        let told = ceg.news().unfinished;
        assert!(matches!(&told[..], [u] if u.left == 1), "{case}: {told:?}");
        ceg.maintain().await.ok();
        assert_eq!(ceg.news().unfinished, told, "{case}: still so");
        drop(ceg);
        files.heal();
        let ceg = CegBackend::open_on(&files).unwrap();
        assert!(!below(&ceg, move |s| s.has_piece(&id)).await, "{case}");
        assert!(ceg.news().unfinished.is_empty(), "{case}");
    }
}

/// Where the store itself goes on once there is room, no new open is needed: the upkeep does what the open could not.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn the_upkeep_does_what_an_open_could_not() {
    for case in TO_GO {
        let ceg = CegBackend::open_in_memory().await.unwrap();
        let held = sha(&body(1));
        ceg.store_planned_blob(plain(&body(1))).await.unwrap();
        // the last write: the next one would finish a delete that was cut
        let id = put_to_go(&ceg, case).await;
        ceg.open.waits.open_left_some(&ceg.absence());
        ceg.for_tests().disk_is_full(true);
        ceg.maintain().await.expect("no error");
        assert!(below(&ceg, move |s| s.has_piece(&id)).await, "{case}");
        assert_eq!(ceg.news().unfinished.len(), 1, "{case}");
        ceg.for_tests().disk_is_full(false);
        ceg.maintain().await.expect("room");
        assert!(!below(&ceg, move |s| s.has_piece(&id)).await, "{case}");
        assert!(ceg.news().unfinished.is_empty(), "{case}");
        assert!(ceg.get_blob(&held).await.unwrap().is_some(), "{case}");
    }
}
