use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ceg_store::types::Space;
use rusqlite::Connection;
use sha2::{Digest as _, Sha256};

use super::super::super::CegBackend;
use super::super::both::{
    an_old_store, columns_without_a_fact, differ, facts_of, kept, lines_of, moved, pieces_of, set,
    takes_a_default_for,
};
use super::*;
use crate::ask::tree_cache::TreeCacheStore;
use crate::federation::blob_admit::{
    BlobFloorStore, BlobWriteStore, ChunkFloorRow, ItemAppended, PlannedBlob, PlannedBlobRow,
    PlannedChunkBatch, PlannedDag, PlannedSth,
};
use crate::federation::blobs::{
    prepare_manifest_row, ChunkManifest, ChunkRef, ManifestBlobs, StreamClaim,
};
use crate::federation::steward_purge::{ReversedTakedowns, TombstoneFloor};
use crate::federation::{BlobStorage, EpochBinding, FederationDirectory};
use crate::store::sqlite::SqliteBackend;

const ANNA: &str = "person-anna";
const BERT: &str = "person-bert";
const ROOM: &str = "room-a";
const STREAMS: [&str; 3] = ["stream-one", "stream-two", "stream-three"];

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn body(n: u64) -> Vec<u8> {
    format!("BODY-{n} ").repeat(n as usize % 7 + 1).into_bytes()
}

/// An answer as text. What a backend says of itself is its own, and not compared.
fn say<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    let s = format!("{r:?}");
    match s.starts_with("Err(Backend") {
        true => "Err(Backend)".into(),
        false => s,
    }
}

fn floor() -> TombstoneFloor {
    TombstoneFloor::new(true, ReversedTakedowns::default())
}

/// Four blobs with all that a row can have, each once set and once empty: a public file with everything, one kept elsewhere (no bytes, no media, no
/// author, no group), one sealed for a community, and one for the person alone.
fn a_blob(n: u64) -> PlannedBlob {
    let bytes = body(n);
    let (sha256, size_bytes) = (sha(&bytes), bytes.len() as i64);
    let binding = |minter: &str, epoch| {
        Some(EpochBinding {
            community_key_id: ROOM.into(),
            minter_key_id: minter.into(),
            epoch,
        })
    };
    let (row, associate, binding) = match n {
        0 => (
            PlannedBlobRow {
                sha256,
                storage_kind: "inline".into(),
                external_ref: None,
                size_bytes,
                bytes_inline: Some(bytes),
                media_type: Some("text/plain".into()),
                cohort_scope: "federation".into(),
                tier: "plaintext".into(),
                author_key_id: Some(ANNA.into()),
                group_key_id: Some(ROOM.into()),
            },
            true,
            binding(ANNA, 1),
        ),
        1 => (
            PlannedBlobRow {
                sha256: sha(b"kept elsewhere"),
                storage_kind: "s3".into(),
                external_ref: Some("s3://bucket/key".into()),
                size_bytes: 99,
                bytes_inline: None,
                media_type: None,
                cohort_scope: "federation".into(),
                tier: "plaintext".into(),
                author_key_id: None,
                group_key_id: None,
            },
            true,
            None,
        ),
        2 => (
            PlannedBlobRow {
                sha256,
                storage_kind: "inline".into(),
                external_ref: None,
                size_bytes,
                bytes_inline: Some(bytes),
                media_type: None,
                cohort_scope: "community".into(),
                tier: "community_dek".into(),
                author_key_id: None,
                group_key_id: Some(ROOM.into()),
            },
            false,
            binding(BERT, 0),
        ),
        _ => (
            PlannedBlobRow {
                sha256,
                storage_kind: "inline".into(),
                external_ref: None,
                size_bytes,
                bytes_inline: Some(bytes),
                media_type: Some("application/octet-stream".into()),
                cohort_scope: "self".into(),
                tier: "invisible_encrypted".into(),
                author_key_id: Some(BERT.into()),
                group_key_id: None,
            },
            true,
            None,
        ),
    };
    PlannedBlob {
        row,
        associate,
        binding,
        tombstones: floor(),
        door: "put_blob",
    }
}

/// Chunks of a stream: (place, which body, plain size).
fn chunks(
    stream: &str,
    epoch: i64,
    scope: &str,
    owner: Option<&str>,
    community: Option<&str>,
    rows: &[(u64, u64, i64)],
) -> PlannedChunkBatch {
    let rows = rows
        .iter()
        .enumerate()
        .map(|(slot, (seq, n, plain))| {
            let bytes = body(*n);
            ChunkFloorRow {
                slot,
                seq: *seq,
                seq_i64: *seq as i64,
                plaintext_i64: *plain,
                sha256: sha(&bytes),
                storage_kind: "inline",
                external_ref: None,
                size_bytes: bytes.len() as i64,
                bytes_inline: Some(bytes),
            }
        })
        .collect();
    PlannedChunkBatch {
        stream_id: stream.into(),
        epoch_i64: epoch,
        cohort_scope: scope.into(),
        tier: "plaintext".into(),
        binding: None,
        bind_as_declared: true,
        claim: StreamClaim {
            community_key_id: community.map(Into::into),
            owner_key_id: owner.map(Into::into),
            stream_key: None,
        },
        tombstones: floor(),
        rows,
    }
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

const TWO: &[u64] = &[11, 12];
const ONE: &[u64] = &[13];

fn manifest_sha(of: &[u64]) -> [u8; 32] {
    sha(&manifest(of).to_jcs_bytes())
}

fn a_dag(of: &[u64], stream: &str) -> PlannedDag {
    let m = manifest(of);
    let (links, _) = crate::federation::blobs::manifest_chunk_links(&m);
    PlannedDag {
        rows: vec![prepare_manifest_row(&m, 1 << 20).unwrap()],
        held_chunks: vec![],
        links,
        link_stream: stream.into(),
        tombstones: floor(),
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

/// **What SQLite's doors and the new store's doors are both asked, one after the other.** Nothing here is for one of them.
async fn the_doors<D>(d: &D)
where
    D: BlobWriteStore + BlobFloorStore + TreeCacheStore,
{
    for n in 0..4 {
        d.store_planned_blob(a_blob(n)).await.expect("a blob");
    }
    // two streams share a chunk and a third is the one that is abandoned later
    let batches = [
        chunks(
            "stream-one",
            0,
            "federation",
            Some(ANNA),
            None,
            &[(0, 11, 5), (1, 12, 6), (2, 13, 7)],
        ),
        chunks(
            "stream-two",
            1,
            "community",
            None,
            Some(ROOM),
            &[(0, 11, 5), (1, 14, 0)],
        ),
        chunks(
            "stream-three",
            0,
            "federation",
            Some(BERT),
            None,
            &[(0, 15, 3)],
        ),
    ];
    for batch in batches {
        let done = d.store_planned_chunk_batch(batch).await.expect("chunks");
        assert!(
            done.iter().all(|(_, a)| *a == ItemAppended::Ok),
            "a chunk was refused"
        );
    }
    // one manifest under two streams (V320), and another under one
    for (of, stream) in [
        (TWO, "stream-one"),
        (TWO, "stream-two"),
        (ONE, "stream-one"),
    ] {
        d.store_planned_dag(a_dag(of, stream))
            .await
            .expect("a manifest");
    }
    for (stream, size, root, producer, witnesses) in [
        ("stream-one", 1_u64, 1_u8, ANNA, "[]"),
        ("stream-one", 3, 3, ANNA, "[]"),
        ("stream-two", 2, 2, BERT, r#"[{"x":1}]"#),
    ] {
        let head = sth(stream, size, root);
        let put = d.store_stream_sth(PlannedSth {
            stream_id: stream,
            tree_size_i64: size as i64,
            sth: &head,
            producer_key_id: producer,
            signature_blob: head.signature.clone(),
            witness_json: witnesses.into(),
        });
        assert!(put.await.expect("a head").is_none());
    }
    // the file-tree cache: a blob that is held, one that is held and not its own, and a line of a blob that is not held at all
    for (sha, own, size, minute) in [
        (sha(&body(0)), true, 10, 5),
        (sha(&body(2)), false, 20, 6),
        (sha(b"gone"), true, 30, 7),
    ] {
        d.tree_cache_note(&sha, "a-row", own, size, minute)
            .await
            .expect("a line");
    }
    d.tree_cache_touch(&sha(&body(0)), 9)
        .await
        .expect("a touch");
    // two seals at one address, and one at another; and grants, with and without the row they came from
    let (at_a, at_b) = (sha(&body(2)), sha(b"another sealed"));
    for (digest, at, row, wrapped, scope) in [
        (sha(b"d1"), at_a, "r1", "w1", "self"),
        (sha(b"d2"), at_a, "r2", "w2", "self"),
        (sha(b"d3"), at_b, "r3", "w3", "family"),
    ] {
        let put = d.put_disclosure_seal(&digest, &at, row, wrapped, scope);
        put.await.expect("a seal");
    }
    let at_c = sha(&body(3));
    d.put_at_rest_grant(&at_a, ANNA, WRAP_ALGORITHM_V2, "wrap-1", "self")
        .await
        .expect("a grant");
    let with_row = d.replace_at_rest_grant(
        &at_a,
        BERT,
        WRAP_ALGORITHM_V2,
        "wrap-2",
        "family",
        Some("g1"),
    );
    with_row.await.expect("a grant");
    let without = d.replace_at_rest_grant(
        &at_b,
        ANNA,
        WRAP_ALGORITHM_CONTENT_MASTER,
        "wrap-3",
        "self",
        None,
    );
    without.await.expect("a grant");
    d.put_at_rest_grant(&at_c, ANNA, WRAP_ALGORITHM_V2, "wrap-4", "self")
        .await
        .expect("a grant");
    // the blob of a grant goes, and the place of a chunk whose blob goes stays
    for gone in [sha(&body(3)), sha(&body(14))] {
        let gone = BlobWriteStore::delete_blob_unless_claimed(d, &gone).await;
        assert!(gone.expect("a delete"));
    }
}

/// SQLite's own doors write a store; and, with `extras`, what no door writes: the mark of an evicted binding, an abandoned stream, the children of a root, a
/// first time long ago, and the two content keys (no door gives the same ones twice: one makes them from the host's key store).
async fn the_old_store(extras: bool) -> SqliteBackend {
    let old = an_old_store().await;
    if extras {
        fill(&old).await;
    } else {
        the_doors(&old).await;
    }
    old
}

/// The same in a store that is there: with the lines of the other parts, for the test of the whole move.
pub(in crate::store::ceg) async fn fill(old: &SqliteBackend) {
    the_doors(old).await;
    let one = |sql: &str, values: &[rusqlite::types::Value]| {
        assert_eq!(set(old, sql, values), 1, "{sql}")
    };
    one(
        "UPDATE federation_community_blob_epoch SET evicted_at = '2026-02-03 04:05:06.789' WHERE at_rest_sha256 = ?1",
        &[sha(&body(2)).to_vec().into()],
    );
    one(
        "UPDATE federation_streams SET abandoned_at = '2026-03-04T05:06:07Z' WHERE stream_id = 'stream-three'",
        &[],
    );
    one(
        "UPDATE federation_blobs SET first_seen_at = '2001-01-01 00:00:00.000' WHERE sha256 = ?1",
        &[sha(&body(2)).to_vec().into()],
    );
    for (index, child) in [(0_i64, sha(&body(11))), (1, sha(&body(12)))] {
        let values: [rusqlite::types::Value; 3] = [
            sha(&body(0)).to_vec().into(),
            index.into(),
            child.to_vec().into(),
        ];
        one(
            "INSERT INTO federation_manifest_children VALUES (?1, ?2, ?3)",
            &values,
        );
    }
    let key = B64.encode([5_u8; 32]);
    one(
        "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) \
         VALUES (0, 'software', ?1, 'software content-at-rest master (a test)')",
        &[key.into()],
    );
    one(
        "INSERT INTO federation_content_kem_identity (id, key_kind, content_x25519_pubkey_b64, content_ml_kem_768_pubkey_b64, \
         content_x25519_privkey_sealed_b64, content_ml_kem_768_privkey_sealed_b64) \
         VALUES (0, 'software', 'eA==', 'bWw=', 'c2VhbGVkLXg=', 'c2VhbGVkLW1s')",
        &[],
    );
}

/// Every read of this part, for what is there and for what is not. A key that is read is not printed: only its hash.
async fn answers<D>(d: &D) -> Vec<String>
where
    D: BlobWriteStore + BlobFloorStore + TreeCacheStore + ManifestBlobs,
{
    let mut out = vec![];
    let mut shas: Vec<[u8; 32]> = (0..16).map(|n| sha(&body(n))).collect();
    shas.extend([sha(b"kept elsewhere"), manifest_sha(TWO), manifest_sha(ONE)]);
    for s in &shas {
        let h = hex::encode(&s[..4]);
        out.push(format!("has {h} {}", say(d.has_blob(s).await)));
        out.push(format!("head {h} {}", say(d.blob_head(s).await)));
        out.push(format!("get {h} {}", say(d.get_blob(s).await)));
        out.push(format!("from {h} {}", say(d.blob_provenance(s).await)));
        // the time that was kept, to the millisecond: SQLite reads its column
        out.push(format!("seen {h} {}", say(d.blob_first_seen_ms(s).await)));
        out.push(format!("manifest {h} {}", say(d.manifest_blob(s).await)));
        for (from, to) in [(0, 0), (3, 9), (5, 500), (70, 80)] {
            out.push(format!(
                "range {h} {from} {to} {}",
                say(d.get_blob_range(s, from, to).await)
            ));
        }
        out.push(format!(
            "places {h} {}",
            say(d.stream_positions_of_chunk(s).await)
        ));
        out.push(format!("in {h} {}", say(d.dag_manifests_of_chunk(s).await)));
        out.push(format!("naming {h} {}", say(d.dag_streams_naming(s).await)));
        out.push(format!("of {h} {}", say(d.streams_of_manifest(s).await)));
        out.push(format!("list {h} {}", say(d.chunk_manifest(s).await)));
        out.push(format!("holds {h} {}", say(d.holds_blob(s).await)));
    }
    for s in STREAMS.iter().chain(&["stream-none"]) {
        out.push(format!("stream {s} {}", say(d.stream_chunks(s).await)));
        out.push(format!(
            "manifests {s} {}",
            say(d.stream_manifests(s).await)
        ));
        out.push(format!("producer {s} {}", say(d.stream_producer(s).await)));
        let head = d.latest_stream_sth(s).await;
        let head = head.map(|h| h.map(|h| (h.tree_size, h.root_hash, h.timestamp, h.log_id)));
        out.push(format!("newest {s} {}", say(head)));
        for seq in [0, 1, 2, u64::MAX] {
            out.push(format!(
                "at {s} {seq} {}",
                say(d.stream_chunk_at(s, seq).await)
            ));
        }
    }
    let cached = d.tree_cache_entries().await.map(|all| {
        let mut lines: Vec<_> = all
            .iter()
            .map(|e| (e.sha256, e.size_bytes, e.own, e.last_served_min))
            .collect();
        lines.sort_unstable();
        lines
    });
    out.push(format!("cached {}", say(cached)));
    out.push(format!("seals {}", say(d.list_disclosure_seals().await)));
    for digest in ["d1", "d2", "d3", "d4"] {
        out.push(format!(
            "seal {}",
            say(d.disclosure_seal_of(&sha(digest.as_bytes())).await)
        ));
    }
    for at in [
        sha(&body(2)),
        sha(b"another sealed"),
        sha(&body(3)),
        sha(&body(0)),
    ] {
        let h = hex::encode(&at[..4]);
        out.push(format!(
            "rows {h} {}",
            say(d.disclosure_seal_rows_at(&at).await)
        ));
        out.push(format!(
            "granted {h} {}",
            say(d.list_at_rest_grant_recipients(&at).await)
        ));
        for to in [ANNA, BERT, "__persist_self__"] {
            out.push(format!(
                "grant {h} {to} {}",
                say(d.get_at_rest_grant(&at, to).await)
            ));
            out.push(format!(
                "grant row {h} {to} {}",
                say(d.get_at_rest_grant_row(&at, to).await)
            ));
        }
    }
    out
}

/// The two content keys, as the doors give them: the row of the master (its key is only shown as a hash), and the public halves of the pair.
async fn content_keys<D: BlobFloorStore>(d: &D) -> Vec<String> {
    let key = d.load_or_init_content_master().await;
    vec![
        say(d.load_or_init_content_master_row().await),
        say(key.map(|k| hex::encode(sha(&k)))),
        say(d.load_or_init_content_kem_identity().await),
    ]
}

/// The spaces of this part that a store of `the_old_store(true)` has facts in, and how many each has at least.
const SPACES: &[(Space, usize)] = &[
    (BLOB, 2),
    (BLOB_ROOM, 2),
    (BLOB_EPOCH, 2),
    (DAG_CHUNK, 2),
    (DAG_OF_CHUNK, 2),
    (DAG_OF_STREAM, 2),
    (ROOT_CHILD, 2),
    (CHILD_ROOT, 2),
    (STREAM, 2),
    (STREAM_CHUNK, 2),
    (STREAM_OF_CHUNK, 2),
    (STREAM_COUNT, 2),
    (STREAM_HEAD, 2),
    (BLOB_GRANT, 2),
    (CONTENT_MASTER, 1),
    (CONTENT_KEM, 1),
    (SEAL, 2),
    (SEAL_AT, 2),
    (TREE_CACHE, 2),
];

/// The moved facts give the answers of SQLite.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let facts = facts_of(&old, TABLES, &given);
    for (space, at_least) in SPACES {
        let n = facts.keys().filter(|(s, _)| s == space).count();
        assert!(
            n >= *at_least,
            "{}: {n}",
            crate::store::ceg::spaces::name_of(*space)
        );
    }
    let new = moved(&old, TABLES, &given).await;
    let (was, is) = (answers(&old).await, answers(&new).await);
    assert_eq!(was.len(), is.len());
    for (a, b) in was.iter().zip(&is) {
        assert_eq!(a, b);
    }
    // it is not a list of "none" and of errors
    let there =
        |start: &str, has: &str| was.iter().any(|a| a.starts_with(start) && a.contains(has));
    assert!(there("has ", "Ok(true)") && there("get ", "Inline") && there("get ", "External"));
    assert!(there("stream stream-one", "sth_tree_size: Some(3)") && there("cached", "true"));
    assert!(there("seals", "r1") && there("grant row", "g1") && there("in ", "Ok([["));
    assert!(
        there("of ", "stream-one\", \"stream-two"),
        "one manifest under two streams"
    );
    // the master and the pair of the host's key store, as a door gives them
    assert_eq!(content_keys(&old).await, content_keys(&new).await);
}

/// The content keys that SQLite's own door makes (the pair is sealed under the master) move, and **the sealed private halves open under the moved master**: they were
/// copied as they were, and never opened or sealed again.
#[tokio::test]
async fn the_content_keys_of_the_door_move_sealed() {
    let (old, given) = (an_old_store().await, Given::default());
    old.load_or_init_content_kem_identity().await.expect("made");
    let new = moved(&old, TABLES, &given).await;
    assert_eq!(content_keys(&old).await, content_keys(&new).await);
    let (was, is) = (
        old.load_content_kem_private_halves().await.expect("opens"),
        new.load_content_kem_private_halves().await.expect("opens"),
    );
    assert!(was.x25519_priv == is.x25519_priv && was.ml_kem_768_priv == is.ml_kem_768_priv);
    // what lies in a store's value is the key in plain, and no `Debug` of a fact or a line shows it
    let conn = old.conn_handle();
    let conn = conn.lock();
    let master = TABLES
        .iter()
        .find(|t| t.name == "federation_content_master");
    let lines = lines_of(&conn, master.expect("a table"), &given);
    let key: String = conn
        .query_row(
            "SELECT master_key_b64 FROM federation_content_master",
            [],
            |r| r.get(0),
        )
        .unwrap_or_default();
    assert!(!format!("{lines:?}").contains(&key));
}

/// A master that is the hardware's has no key, and moves so.
#[tokio::test]
async fn a_hardware_master_has_no_key() {
    let (old, given) = (an_old_store().await, Given::default());
    let sql = "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, 'hardware', NULL, 'a hardware root')";
    assert_eq!(set(&old, sql, &[]), 1);
    let facts = facts_of(&old, TABLES, &given);
    let (_, master) = facts
        .iter()
        .find(|((s, _), _)| *s == CONTENT_MASTER)
        .expect("a fact");
    let master: serde_json::Value = serde_json::from_slice(master).expect("json");
    assert_eq!(master["kind"], "hardware");
    assert!(master["key"].is_null());
    let new = moved(&old, TABLES, &given).await;
    assert_eq!(
        say(new.load_or_init_content_master_row().await),
        say(old.load_or_init_content_master_row().await)
    );
}

/// The spaces that the doors of the new store write for the same calls. The root and its children are not among them: no door writes those yet.
const OF: &[Space] = &[
    BLOB,
    BLOB_ROOM,
    BLOB_EPOCH,
    DAG_CHUNK,
    DAG_OF_CHUNK,
    DAG_OF_STREAM,
    STREAM,
    STREAM_CHUNK,
    STREAM_OF_CHUNK,
    STREAM_COUNT,
    STREAM_HEAD,
    BLOB_GRANT,
    SEAL,
    SEAL_AT,
    TREE_CACHE,
];

/// What the clock gives, by space: the time that the door took when it wrote.
fn of_the_clock(space: Space) -> &'static [&'static str] {
    match space {
        BLOB => &["first_seen"],
        BLOB_EPOCH | STREAM | STREAM_CHUNK | BLOB_GRANT | SEAL | CONTENT_MASTER | CONTENT_KEM => {
            &["made"]
        }
        _ => &[],
    }
}

/// The facts as they are but for the times that the clock gave.
fn without_the_clock(
    all: BTreeMap<(Space, Vec<u8>), Vec<u8>>,
) -> BTreeMap<(Space, Vec<u8>), Vec<u8>> {
    let mut out = BTreeMap::new();
    for ((space, key), value) in all {
        let value = match of_the_clock(space) {
            [] => value,
            fields => {
                let mut json: serde_json::Value =
                    serde_json::from_slice(&value).expect("a JSON value");
                for f in fields {
                    json.as_object_mut().expect("an object").remove(*f);
                }
                serde_json::to_vec(&json).expect("a value")
            }
        };
        out.insert((space, key), value);
    }
    out
}

/// The new store's own doors write the same facts for the same calls, so there is one encoding. **But for what the clock gives:** the time of a blob's first sight,
/// of a binding, a stream, a place, a grant and a seal. The others are the same bytes.
#[tokio::test]
async fn the_facts_are_those_that_the_doors_write() {
    let (old, given) = (the_old_store(false).await, Given::default());
    let own = CegBackend::open_in_memory().await.expect("open");
    the_doors(&own).await;
    let was = without_the_clock(facts_of(&old, TABLES, &given));
    let is = without_the_clock(kept(&own, OF).await);
    // the content keys are another case: a door makes them at random
    let was: BTreeMap<_, _> = was
        .into_iter()
        .filter(|((s, _), _)| OF.contains(s))
        .collect();
    let said = differ(&was, &is);
    assert!(said.is_empty(), "{said:#?}");
    assert!(was.len() > 40);
    // the children of a root: no door writes them, so the test writes the keys by hand, as `a_root_goes_with_its_children` does
    let (old, root, child) = (the_old_store(true).await, sha(&body(0)), sha(&body(11)));
    let all = facts_of(&old, TABLES, &given);
    let n = 0_u64.to_be_bytes();
    assert_eq!(
        all.get(&(ROOT_CHILD, [&root[..], &n].concat())),
        Some(&child.to_vec())
    );
    assert_eq!(
        all.get(&(CHILD_ROOT, [&child[..], &root, &n].concat())),
        Some(&vec![])
    );
}

/// The key pair has the shape of the door's, field for field. The door makes it at random, so only its names are compared.
#[tokio::test]
async fn the_pair_has_the_shape_of_the_doors() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let own = CegBackend::open_in_memory().await.expect("open");
    own.load_or_init_content_kem_identity().await.expect("made");
    let fields = |facts: &BTreeMap<(Space, Vec<u8>), Vec<u8>>| -> BTreeSet<String> {
        let (_, value) = facts
            .iter()
            .find(|((s, _), _)| *s == CONTENT_KEM)
            .expect("a pair");
        let json: serde_json::Value = serde_json::from_slice(value).expect("json");
        json.as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect()
    };
    let (is, was) = (
        kept(&own, &[CONTENT_KEM]).await,
        facts_of(&old, TABLES, &given),
    );
    assert_eq!(fields(&is), fields(&was));
    // and the master the same, with the same record of the same row
    let own = CegBackend::open_in_memory().await.expect("open");
    let key = B64.encode([5_u8; 32]);
    own.seed_content_master(
        "software",
        Some(key),
        "software content-at-rest master (a test)".into(),
    )
    .await;
    let (is, was) = (
        kept(&own, &[CONTENT_MASTER]).await,
        facts_of(&old, TABLES, &given),
    );
    let master: BTreeMap<_, _> = was
        .into_iter()
        .filter(|((s, _), _)| *s == CONTENT_MASTER)
        .collect();
    assert_eq!(without_the_clock(is), without_the_clock(master));
}

fn has(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// No text of a person is in a key, nor in the name of a line.
#[tokio::test]
async fn no_text_is_in_a_key() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let texts = [
        "stream-",
        ANNA,
        BERT,
        ROOM,
        "s3://",
        "person",
        "kept elsewhere",
    ];
    for ((space, key), _) in facts_of(&old, TABLES, &given) {
        for text in texts {
            assert!(
                !has(&key, text),
                "{} has {text}",
                crate::store::ceg::spaces::name_of(space)
            );
        }
    }
    let conn = old.conn_handle();
    let conn = conn.lock();
    for table in TABLES {
        for (name, _) in lines_of(&conn, table, &given) {
            let name = hex::decode(name).expect("hex");
            for text in texts {
                assert!(!has(&name, text), "{} has {text}", table.name);
            }
        }
    }
}

/// Every column has a fact, but those that are in `LEFT_OUT`, and a value of another kind is an error, never a default.
#[tokio::test]
async fn every_column_counts() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let names: BTreeSet<_> = TABLES.iter().map(|t| t.name).collect();
    assert_eq!(names.len(), 14);
    for table in names {
        let left: BTreeSet<String> = LEFT_OUT
            .iter()
            .filter(|(t, _, _)| *t == table)
            .map(|(_, c, _)| (*c).to_owned())
            .collect();
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        assert_eq!(without, left, "{table}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
    assert!(LEFT_OUT
        .iter()
        .all(|(t, c, why)| !t.is_empty() && !c.is_empty() && why.len() > 20));
}

/// What every line says that has a form: a time, JSON, one word of several.
#[tokio::test]
async fn a_text_with_a_form_is_an_error_when_it_is_wrong() {
    let given = Given::default();
    for (table, column, wrong) in [
        ("federation_blobs", "first_seen_at", "soon"),
        ("federation_blobs", "storage_kind", "another"),
        ("federation_blobs", "cohort_scope", "elsewhere"),
        ("federation_blobs", "crypto_tier", "another"),
        (
            "federation_community_blob_epoch",
            "created_at",
            "2026-01-02",
        ),
        ("federation_streams", "created_at", "soon"),
        ("federation_streams", "abandoned_at", "soon"),
        ("federation_stream_chunks", "created_at", "soon"),
        ("federation_stream_sth", "signed_at", "soon"),
        ("federation_stream_sth", "witness_signatures", "not json"),
        ("federation_blob_key_grants", "wrap_algorithm", "another"),
        ("federation_blob_key_grants", "created_at", "soon"),
        ("disclosure_seals", "created_at", "soon"),
        ("federation_content_master", "key_kind", "another"),
        ("federation_content_master", "created_at", "soon"),
        ("federation_content_kem_identity", "created_at", "soon"),
    ] {
        let sql = format!(
            "UPDATE {table} SET {column} = ?1 WHERE rowid = (SELECT min(rowid) FROM {table})"
        );
        let old = the_old_store(true).await;
        // some of them SQLite's own rules refuse, and then there is no such line
        let conn = old.conn_handle();
        let conn = conn.lock();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON")
            .expect("no rules");
        conn.execute(&sql, [wrong]).expect("set");
        let of = TABLES.iter().filter(|t| t.name == table);
        let wrong: Vec<_> = of
            .flat_map(|t| lines_of(&conn, t, &given))
            .filter_map(|(_, facts)| facts.err())
            .collect();
        assert!(
            wrong.contains(&NotRead(column)),
            "{table}.{column}: {wrong:?}"
        );
    }
}

/// A line gives its bytes under its own address, whatever they are: the mover looks whether they are its own (`tests/move_over.rs`). A blob kept elsewhere has none.
#[tokio::test]
async fn bytes_come_under_the_address_of_their_line() {
    let old = the_old_store(true).await;
    let pieces = pieces_of(&old, TABLES);
    assert!(!pieces.contains_key(&sha(b"kept elsewhere")));
    assert_eq!(pieces.get(&sha(&body(0))), Some(&body(0)));
    assert!(pieces.iter().all(|(hash, bytes)| *hash == sha(bytes)));
    let other = "UPDATE federation_blobs SET bytes_inline = x'0101' WHERE sha256 = ?1";
    assert_eq!(set(&old, other, &[sha(&body(0)).to_vec().into()]), 1);
    let pieces = pieces_of(&old, TABLES);
    assert_eq!(pieces.get(&sha(&body(0))), Some(&vec![1, 1]));
}

/// A blob keeps the time that it was first held, though it is moved long after; and an epoch binding that was evicted is moved like one that is not.
#[tokio::test]
async fn the_first_time_stays_and_an_evicted_binding_is_moved() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let facts = facts_of(&old, TABLES, &given);
    let long_ago = facts.get(&(BLOB, sha(&body(2)).to_vec())).expect("a blob");
    let row: BlobRow = serde_json::from_slice(long_ago).expect("a row");
    assert_eq!(row.first_seen, "2001-01-01T00:00:00+00:00");
    assert_eq!(
        (row.kind.as_str(), row.piece),
        ("inline", Some(body(2).len() as u64))
    );
    let new = moved(&old, TABLES, &given).await;
    let (was, is) = (
        old.blob_first_seen_ms(&sha(&body(2))).await,
        new.blob_first_seen_ms(&sha(&body(2))).await,
    );
    assert_eq!(
        (was.expect("read"), is.expect("read")),
        (Some(978_307_200_000), Some(978_307_200_000))
    );
    // the evicted binding and the one that is not have each a fact, of the same shape
    for (n, community, minter, epoch) in [(2, ROOM, BERT, 0), (0, ROOM, ANNA, 1)] {
        let bound = facts
            .get(&(BLOB_EPOCH, sha(&body(n)).to_vec()))
            .expect("a binding");
        let bound: Bound = serde_json::from_slice(bound).expect("a binding");
        assert_eq!(
            (bound.community.as_str(), bound.minter.as_str(), bound.epoch),
            (community, minter, epoch)
        );
    }
}

/// The newest head of a stream comes first in the order of keys; the stream that was abandoned stays so; two seals are at one address; the grant of a blob that
/// is gone stays, and so does the place of a chunk whose blob is gone.
#[tokio::test]
async fn the_edges_of_the_tables() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let facts = facts_of(&old, TABLES, &given);
    let of = |space: Space, prefix: &[u8]| -> Vec<(&Vec<u8>, &Vec<u8>)> {
        let all = facts
            .iter()
            .filter(|((s, k), _)| *s == space && k.starts_with(prefix));
        all.map(|((_, k), v)| (k, v)).collect()
    };
    // the newest first: the key of size 3 is before that of size 1
    let heads = of(STREAM_HEAD, &hash("stream-one"));
    assert_eq!(heads.len(), 2);
    let sizes: Vec<i64> = heads
        .iter()
        .map(|(_, v)| serde_json::from_slice::<Head>(v).expect("a head").size)
        .collect();
    assert_eq!(sizes, [3, 1]);
    // abandoned
    let stream = facts
        .get(&(STREAM, hash("stream-three").to_vec()))
        .expect("a stream");
    let stream: Stream = serde_json::from_slice(stream).expect("a stream");
    assert_eq!(
        stream.abandoned.as_deref(),
        Some("2026-03-04T05:06:07+00:00")
    );
    let open = facts
        .get(&(STREAM, hash("stream-one").to_vec()))
        .expect("a stream");
    assert!(serde_json::from_slice::<Stream>(open)
        .expect("a stream")
        .abandoned
        .is_none());
    // two seals at one address
    assert_eq!(of(SEAL_AT, &sha(&body(2))).len(), 2);
    assert_eq!(of(SEAL, &[]).len(), 3);
    // a grant of a blob that is gone
    assert!(!facts.contains_key(&(BLOB, sha(&body(3)).to_vec())));
    assert_eq!(of(BLOB_GRANT, &sha(&body(3))).len(), 1);
    // a place whose blob is gone, and the way back from the chunk
    assert!(!facts.contains_key(&(BLOB, sha(&body(14)).to_vec())));
    let at = [&hash("stream-two")[..], &1_i64.to_be_bytes()].concat();
    assert!(facts.contains_key(&(STREAM_CHUNK, at.clone())));
    assert!(facts.contains_key(&(STREAM_OF_CHUNK, [&sha(&body(14))[..], &at].concat())));
    // the room of a blob that is gone went with it, and the rooms of the two that are held stay, one of them with no group
    assert_eq!(of(BLOB_ROOM, &[]).len(), 2);
    let none = facts.get(&(
        BLOB_ROOM,
        [&sha(b"kept elsewhere")[..], &room("federation", "")].concat(),
    ));
    let none: Room = serde_json::from_slice(none.expect("a room")).expect("a room");
    assert_eq!(
        (none.scope.as_str(), none.group.as_str()),
        ("federation", "")
    );
    // one manifest under two streams: two sets of links
    assert_eq!(of(DAG_CHUNK, &manifest_sha(TWO)).len(), 4);
    assert_eq!(of(DAG_OF_STREAM, &hash("stream-two")).len(), 1);
    // a blob that is kept elsewhere has a row and no piece
    let row = facts
        .get(&(BLOB, sha(b"kept elsewhere").to_vec()))
        .expect("a blob");
    let row: BlobRow = serde_json::from_slice(row).expect("a row");
    assert_eq!(
        (row.piece, row.external.as_deref()),
        (None, Some("s3://bucket/key"))
    );
}

/// A root with children goes with them, on both stores, and the way back from a child names its root before.
#[tokio::test]
async fn children_go_with_their_root() {
    let (old, given) = (the_old_store(true).await, Given::default());
    let new = moved(&old, TABLES, &given).await;
    let (root, child) = (sha(&body(0)), sha(&body(11)));
    assert_eq!(
        say(BlobStorage::has_blob(&old, &child).await),
        say(BlobStorage::has_blob(&new, &child).await)
    );
    assert_eq!(
        say(old.dag_manifests_of_chunk(&child).await),
        say(new.dag_manifests_of_chunk(&child).await)
    );
    let (was, is) = (
        BlobStorage::delete_blob(&old, &root).await,
        BlobStorage::delete_blob(&new, &root).await,
    );
    assert_eq!(say(was), say(is));
    for gone in [root, child, sha(&body(12))] {
        let (was, is) = (
            BlobStorage::has_blob(&old, &gone).await,
            BlobStorage::has_blob(&new, &gone).await,
        );
        assert_eq!(
            (was.expect("read"), is.expect("read")),
            (false, false),
            "{}",
            hex::encode(&gone[..4])
        );
    }
    // the other blobs are still there, on both
    let (was, is) = (answers(&old).await, answers(&new).await);
    assert_eq!(was, is);
}
