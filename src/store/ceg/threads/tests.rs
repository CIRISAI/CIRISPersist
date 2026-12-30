//! The one lock of the backend under threads (`design/ceg-store/STEP2.md`, "The one lock of the backend").
//!
//! **How "the same as in some order" is checked.** Each write takes the lock once, and `watched.rs` counts the turns with it.
//! So the order there was is known. The same writes are made once more in that order, one after the other, on **SQLite**,
//! and every answer and every read has to be the same. If a write let go of the lock between its look and its change, or
//! two writes were mixed, there is no such order and the two differ.
//!
//! Everything here is made up. What was seen to fail is said in `design/ceg-store/step2/ROWS.md`, section 15.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, row_ref, sign_row_statement};
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest as _, Sha256};

use super::watched::{self, Did};
use super::CegBackend;
use crate::ask::agent_record_notes::{
    AgentRecordNotes, Heard, Note, Origin, Seen, StoreMark, View, Writer,
};
use crate::ask::removal_ack::RemovalAckStore;
use crate::ask::rows::decode_statement;
use crate::ask::tree_cache::TreeCacheStore;
use crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
use crate::federation::blob_admit::{
    BlobFloorStore, BlobWriteStore, ChunkFloorRow, PlannedBlob, PlannedBlobRow, PlannedChunkBatch,
    PlannedDag, PlannedSth,
};
use crate::federation::blobs::{
    prepare_manifest_row, ChunkManifest, ChunkRef, ManifestBlobs, StreamClaim,
};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::fold::{FoldRecord, HeldReason};
use crate::federation::edition2::genesis::{GenesisWrite, GENESIS_BUNDLE_TYP};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::projection::{KeyProjection, ProjectionSet};
use crate::federation::edition2::receipts::with_receipts;
use crate::federation::edition2::store::{HeldObject, StatementCursor};
use crate::federation::self_at_login::BindingProvenance;
use crate::federation::steward_purge::{
    PurgeExecution, PurgePlane, PurgeTombstone, ReversedTakedowns, TombstoneFloor,
};
use crate::federation::{BlobBody, BlobStorage, FederationDirectory, TransportDestination};
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend;

type Sha = [u8; 32];

/// All that both backends can be asked here.
trait All:
    BlobWriteStore
    + BlobFloorStore
    + TreeCacheStore
    + ManifestBlobs
    + AgentRecordNotes
    + RemovalAckStore
    + Backend
{
    /// SQLite at v63.9.0 writes a stub by a purge also for a row that is not held. Step 3 mends that (3184629d): this goes then.
    const STUBS_WHAT_IS_NOT_HELD: bool = false;
}
impl All for CegBackend {}
impl All for SqliteBackend {
    const STUBS_WHAT_IS_NOT_HELD: bool = true;
}

fn sha(b: &[u8]) -> Sha {
    Sha256::digest(b).into()
}

/// An answer as text. What a backend says of itself is its own, and not compared.
fn say<T: Debug, E: Debug>(r: Result<T, E>) -> String {
    let s = format!("{r:?}");
    match s.starts_with("Err(Backend") {
        true => "Err(Backend)".into(),
        false => s,
    }
}

// ---- the things that are written. `of` says whose they are: threads with another number never meet there.

const OBJECTS: u64 = 6;

/// Body `n`: each has another length, some above the 64 KiB that the store writes at once.
fn body(of: u64, n: u64) -> Vec<u8> {
    format!("BODY-{of}-{n} ")
        .repeat(1 << (n * 3 % 14))
        .into_bytes()
}

fn manifest(of: u64, n: u64) -> ChunkManifest {
    let chunks: Vec<_> = [n, (n + 1) % OBJECTS, n]
        .iter()
        .map(|n| ChunkRef {
            sha: sha(&body(of, *n)),
            size: body(of, *n).len() as u32,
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

fn manifest_sha(of: u64, n: u64) -> Sha {
    sha(&manifest(of, n).to_jcs_bytes())
}

fn blob_sha(of: u64, n: u64, a_manifest: bool) -> Sha {
    if a_manifest {
        manifest_sha(of, n % 3)
    } else {
        sha(&body(of, n))
    }
}

fn floor() -> TombstoneFloor {
    TombstoneFloor::new(true, ReversedTakedowns::default())
}

fn plain(bytes: Vec<u8>) -> PlannedBlob {
    PlannedBlob {
        row: PlannedBlobRow {
            sha256: sha(&bytes),
            storage_kind: "inline".into(),
            external_ref: None,
            size_bytes: bytes.len() as i64,
            bytes_inline: Some(bytes),
            media_type: None,
            cohort_scope: "federation".into(),
            tier: "plaintext".into(),
            author_key_id: None,
            group_key_id: None,
        },
        associate: true,
        binding: None,
        tombstones: floor(),
        door: "put_blob",
    }
}

fn dag(of: u64, n: u64, stream: String) -> PlannedDag {
    let m = manifest(of, n % 3);
    let (links, _) = crate::federation::blobs::manifest_chunk_links(&m);
    PlannedDag {
        rows: vec![prepare_manifest_row(&m, 1 << 20).unwrap()],
        held_chunks: vec![],
        links,
        link_stream: stream,
        tombstones: floor(),
    }
}

fn stream(of: u64, n: u64) -> String {
    format!("stream-{of}-{}", n % 2)
}

/// Pieces of a stream: two or three places at once.
fn chunks(of: u64, a: u64, b: u64) -> PlannedChunkBatch {
    let rows = (0..=(b % 3) as usize)
        .map(|slot| {
            let (seq, bytes) = ((a + slot as u64) % 5, body(of, (b + slot as u64) % OBJECTS));
            ChunkFloorRow {
                slot,
                seq,
                seq_i64: seq as i64,
                plaintext_i64: b as i64,
                sha256: sha(&bytes),
                storage_kind: "inline",
                external_ref: None,
                size_bytes: bytes.len() as i64,
                bytes_inline: Some(bytes),
            }
        })
        .collect();
    PlannedChunkBatch {
        stream_id: stream(of, a),
        epoch_i64: (b % 2) as i64,
        cohort_scope: "federation".into(),
        tier: "plaintext".into(),
        binding: None,
        bind_as_declared: false,
        claim: StreamClaim {
            community_key_id: None,
            owner_key_id: Some("person-anna".into()),
            stream_key: None,
        },
        tombstones: floor(),
        rows,
    }
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn receipt(n: u64) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n as u8])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![n as u8; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// Which statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum What {
    /// Row `n` in the voice of this key.
    Talk(u64, u64),
    /// It names row `n` as its target, which lets that row be dropped.
    Target(u64),
    /// A file row that states the address of body `n`.
    File(u64),
}

/// What was signed, by whose it is and which.
type Signed = HashMap<(u64, What), Vec<u8>>;

/// The statement, with these receipts. Each is signed once.
fn statement(of: u64, what: What, receipts: &[u64]) -> AdmittedRow {
    static MADE: Mutex<Option<Signed>> = Mutex::new(None);
    let mut made = MADE.lock().unwrap();
    let made = made.get_or_insert_default();
    if !made.contains_key(&(of, what)) {
        let me = "urn:ietf:params:oauth:ckt:sha-256:me";
        let (seed, family, n, more) = match what {
            What::Talk(voice, n) => (voice as u8 + 1, "chat:general", n, None),
            What::Target(n) => {
                let row = talk_row(made, of, n);
                let refs = Value::Map(vec![(t("target"), row_ref(&row.0))]);
                (1, "chat:general", 100 + n, Some(("refs", refs)))
            }
            What::File(n) => {
                let digest = format!("sha256:{}", hex::encode(sha(&body(of, n))));
                let body = Value::Map(vec![(t("digest"), t(&digest))]);
                (1, "file:{version}", 200 + n, Some(("body", body)))
            }
        };
        let mut payload = vec![
            (t("asserted_at"), Value::Uint(1_000 * (of + 1) + n)),
            (t("author"), t(me)),
        ];
        payload.extend(more.map(|(k, v)| (t(k), v)));
        let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(
            &[seed ^ 0x55; 32],
            &[seed; 32],
        );
        let family = family_id(family);
        let signed = sign_row_statement(
            &key,
            me,
            me,
            "scores",
            &family,
            &Value::Map(payload),
            vec![],
        );
        made.insert((of, what), signed.unwrap());
    }
    let receipts: Vec<_> = receipts.iter().map(|n| receipt(*n)).collect();
    decode_statement(&with_receipts(&made[&(of, what)], &receipts).unwrap()).unwrap()
}

/// The row of `Talk(_, n)`: all its voices are of one row.
fn talk_row(made: &mut Signed, of: u64, n: u64) -> RowId {
    let me = "urn:ietf:params:oauth:ckt:sha-256:me";
    let bytes = made.entry((of, What::Talk(0, n))).or_insert_with(|| {
        let key =
            ciris_crypto::composite::CompositeSigningKey::from_seeds(&[1 ^ 0x55; 32], &[1; 32]);
        let payload = Value::Map(vec![
            (t("asserted_at"), Value::Uint(1_000 * (of + 1) + n)),
            (t("author"), t(me)),
        ]);
        let family = family_id("chat:general");
        sign_row_statement(&key, me, me, "scores", &family, &payload, vec![]).unwrap()
    });
    RowId::of_statement(bytes).unwrap()
}

fn row_of(of: u64, n: u64) -> RowId {
    statement(of, What::Talk(0, n), &[]).row_id
}

fn at(s: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000 + s, 0).unwrap()
}

fn notice(of: u64, n: u64) -> String {
    hex::encode(sha(format!("notice {of} {n}").as_bytes()))
}

/// Notice `n` takes down what `record` names.
fn purge(of: u64, n: u64, record: String) -> (PurgeExecution, PurgeTombstone) {
    let header = PurgeExecution {
        notice_id: notice(of, n),
        selection_digest: hex::encode([0xd0; 32]),
        claimant_key_id: "claimant".into(),
        legal_basis: "a basis".into(),
        record_count: 1,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: "node".into(),
        origin: "local".into(),
        executed_at: at(1),
        admitted_at: at(2),
        finalized_at: None,
    };
    let tombstone = PurgeTombstone {
        notice_id: notice(of, n),
        ordinal: 0,
        plane: PurgePlane::Blob,
        record_ref: record,
        derived_from: None,
    };
    (header, tombstone)
}

fn key(of: u64, n: u64) -> KeyProjection {
    let id = identity_ref(&sha(format!("key {of} {n}").as_bytes()));
    KeyProjection {
        key_id: id.clone(),
        pubkey_ed25519_base64: "A".repeat(44),
        pubkey_ml_dsa_65_base64: "B".repeat(2604),
        identity_type: "user".into(),
        valid_from: at(0),
        valid_until: None,
        registration_envelope: serde_json::json!({}),
        original_content_hash: "cd".repeat(32),
        scrub_signature_classical: "s".into(),
        scrub_key_id: id,
        scrub_timestamp: at(1),
        persist_row_hash: hex::encode([n as u8; 32]),
        attestation_evidence: serde_json::Value::Null,
        record_row_id: [n as u8; 32],
        kid: [n as u8; 32],
    }
}

fn route(of: u64, a: u64, b: u64) -> TransportDestination {
    TransportDestination {
        occurrence_key_id: format!("who-{of}-{a}"),
        transport_kind: ["tcp", "udp"][(b % 2) as usize].into(),
        destination: format!("to-{}", b % 3),
        asserted_at: at(b as i64),
        last_seen_at: None,
        transport_ed25519_pubkey_base64: Some("ed".into()),
        transport_x25519_pubkey_base64: None,
        binding_provenance: BindingProvenance::Rooted,
        epoch: b / 3,
        retired_at: None,
    }
}

fn writer(n: u64) -> Writer {
    Writer {
        key: format!("key-{}", n % 2),
        store: StoreMark::of("x", "0"),
    }
}

fn agent(of: u64) -> String {
    format!("agent-{of}")
}

fn name(n: u64) -> Sha {
    sha(format!("name {n}").as_bytes())
}

fn note(of: u64, a: u64, b: u64) -> Note {
    let mut seen = Seen::default();
    seen.count_in(&writer(b), 100 + a);
    Note {
        row: RowId(sha(format!("note {of} {a}").as_bytes())),
        name_key: name(b % 3),
        name: Some(format!("graph/node/LOCAL/user/{b}")),
        by: writer(b),
        seen,
        origin: None,
    }
}

/// Voice `n` of an object.
fn object(of: u64, n: u64) -> HeldObject {
    let typ = GENESIS_BUNDLE_TYP;
    let protected = Value::Map(vec![(Value::int(16), t(typ))]);
    let parts = vec![
        Value::Bytes(cde::encode(&protected)),
        Value::Map(vec![]),
        Value::Bytes(cde::encode(&Value::Map(vec![(t("of"), Value::Uint(of))]))),
        Value::Bytes(vec![n as u8; 8]),
    ];
    HeldObject {
        object_id: RowId(sha(format!("object {of}").as_bytes())),
        statement_id: sha(format!("voice {of} {n}").as_bytes()),
        typ: typ.into(),
        kid: [n as u8; 32],
        iss: "me".into(),
        bytes: cde::encode(&Value::Tag(18, Box::new(Value::Array(parts)))),
    }
}

// ---- the writes

/// One write: which, of whom, and three numbers that say of what.
#[derive(Clone, Copy, Debug)]
struct Op {
    kind: u64,
    of: u64,
    a: u64,
    b: u64,
    c: u64,
}

const KINDS: u64 = 37;

/// Make the write. **One call of the backend that changes something**, so that it has one turn.
async fn write<D: All>(d: &D, op: Op) -> String {
    let Op { kind, of, a, b, c } = op;
    let put = async |what, receipts: &[u64]| {
        let row = statement(of, what, receipts);
        say(d.put_edition2_statement(&row).await)
    };
    let row = row_of(of, a);
    let blob = blob_sha(of, a, c % 4 == 0);
    let note_row = note(of, a, b).row;
    let grant = sha(&body(of, a));
    match kind {
        0..=2 => put(What::Talk(b % 2, a), &[]).await,
        3 | 4 => put(What::Talk(b % 2, a), &[c]).await,
        5 => put(What::Target(a), &[]).await,
        6 => put(What::File(a), &[]).await,
        7 => say(d
            .drop_erased_row(&row, &row_of(of, b), &format!("stub {c}"))
            .await),
        8 => {
            // blob 5 is taken down by its hash, and rows by a name
            let record = match a {
                5 => hex::encode(sha(&body(of, 5))),
                _ => format!("record {of} {a}"),
            };
            let (header, tombstone) = purge(of, a, record);
            say(d.put_erasure_execution(&header, &[tombstone]).await)
        }
        9 => {
            let (record, stub) = (format!("record {of} {a}"), format!("purged {c}"));
            let notice = notice(of, a);
            let nobody =
                D::STUBS_WHAT_IS_NOT_HELD && d.edition2_voices(&row).await.unwrap().is_empty();
            let stub = (!nobody).then_some(&*stub);
            let drop = d.purge_drop_tombstoned_row(
                &row.0,
                "blob",
                &record,
                &notice,
                stub.filter(|_| c % 2 == 0),
            );
            say(drop.await)
        }
        10 => say(d.purge_mark_finalized(&notice(of, a), at(c as i64)).await),
        11 => {
            let record = FoldRecord {
                row_id: row,
                family: "chat:general".into(),
                tier: "local".into(),
                replicated: false,
                plane: "p".into(),
                slot: "s".into(),
                held: (c % 2 == 0).then(|| (format!("why {b}"), "detail".into())),
                reads: [row.hex()].into(),
            };
            say(d.put_fold_record(&record).await)
        }
        12 | 13 => say(d.store_planned_blob(plain(body(of, a))).await),
        14 => say(d.store_planned_dag(dag(of, a, stream(of, b))).await),
        15 | 16 => say(d.store_planned_chunk_batch(chunks(of, a, b)).await),
        17 | 18 => say(BlobStorage::delete_blob(d, &blob).await),
        19 => say(d.discard_trace_blob(&sha(&body(of, a))).await),
        20 => {
            let sth = ciris_verify_core::transparency::SignedTreeHead {
                log_id: crate::federation::stream_sth::log_id_for_stream(&stream(of, a)),
                tree_size: b,
                root_hash: [c as u8; 32],
                timestamp: crate::verify::utc::to_verify(at(b as i64)).unwrap(),
                signature: vec![7; 3373],
                witness_signatures: vec![],
            };
            let planned = PlannedSth {
                stream_id: &stream(of, a),
                tree_size_i64: b as i64,
                sth: &sth,
                producer_key_id: "person-anna",
                signature_blob: sth.signature.clone(),
                witness_json: "[]".into(),
            };
            say(d.store_stream_sth(planned).await)
        }
        21 => say(d.tree_cache_note(&blob, "a-row", b == 0, c, b as i64).await),
        22 => say(d.tree_cache_touch(&blob, c as i64).await),
        23 => say(d.tree_cache_forget(&blob).await),
        24 => {
            // few of them, for a stamp takes only the one that is held, and only where no row is noted
            let wrapped = format!("w{}", c % 2);
            let row = format!("grant {b}");
            let to = ["person-anna", "person-bert"][usize::from(c > 2)];
            let alg = WRAP_ALGORITHM_V2;
            match b % 3 {
                0 => say(d.put_at_rest_grant(&grant, to, alg, &wrapped, "self").await),
                1 => say(d.stamp_at_rest_grant(&grant, to, &wrapped, &row).await),
                _ => say(d
                    .replace_at_rest_grant(
                        &grant,
                        to,
                        alg,
                        &wrapped,
                        "self",
                        (c > 3).then_some(&*row),
                    )
                    .await),
            }
        }
        25 => say(d
            .note_blob_received(&sha(&body(of, a)), &RowId([b as u8; 32]))
            .await),
        26 => {
            let set = ProjectionSet {
                keys: vec![key(of, a)],
                revocations: vec![],
            };
            say(d.upsert_edition2_key_projection(&set).await)
        }
        27 => {
            let (accord, halt) = (format!("accord {of} {}", a % 2), format!("halt {}", b % 3));
            let latch = (c > 2).then(|| c.to_string());
            match c {
                0 | 1 => say(d.clear_active_halt(&accord, &halt).await),
                _ => say(d.set_active_halt(&accord, &halt, latch.as_deref()).await),
            }
        }
        28 => say(d.removal_ack_put(&row, c as i64).await),
        29 => {
            let (id, key) = (
                format!("peer-{of}-{a}"),
                ["key", "another"][usize::from(b == 5)],
            );
            say(d
                .record_announced_peer(&id, key, None, None, at(c as i64))
                .await)
        }
        30 => {
            let r = route(of, a, b);
            match c {
                0 | 1 => {
                    let (who, kind) = (&r.occurrence_key_id, &r.transport_kind);
                    say(d
                        .remove_transport_destination(who, kind, &r.destination)
                        .await)
                }
                _ => say(d.put_transport_destination(&r).await),
            }
        }
        // it goes only if its fold record says that it waits
        36 => say(d.drop_held_row(&row).await),
        33 => {
            let digest = sha(format!("words {of} {a}").as_bytes());
            let row = format!("r{b}");
            say(d
                .put_disclosure_seal(&digest, &grant, &row, "w", "self")
                .await)
        }
        34 => say(d.put_edition2_object(&object(of, b % 4)).await),
        35 => {
            // rows, an object, and one voice of it that goes
            let row = |n| statement(of, What::Talk(c % 2, n), &[c]);
            let genesis = GenesisWrite {
                rows: vec![row(a), row(b)],
                objects: vec![object(of, b % 4)],
                drop_voices: vec![object(of, a % 4).statement_id],
                ..GenesisWrite::default()
            };
            say(d.put_edition2_genesis(&genesis).await)
        }
        31 => match c {
            0 => say(d.agent_record_gone(&note_row, Some(&grant)).await),
            1 | 2 => say(d.agent_record_granted(&note_row, &name(b)).await),
            _ => say(d.agent_record_note(&agent(of), &note(of, a, b)).await),
        },
        _ => match c {
            0 => {
                let read_to = StatementCursor {
                    admitted_us: b as i64,
                    statement_id: name(a),
                };
                say(d.set_agent_record_feed(&agent(of), &read_to).await)
            }
            1 => {
                let heard = Heard {
                    origin: Origin {
                        since_ms: b,
                        store: writer(a).store,
                    },
                    at_us: a as i64,
                };
                say(d.set_agent_record_origin(&agent(of), &heard).await)
            }
            _ => {
                let view = View {
                    shown: [note_row].into_iter().collect(),
                    graph_version: b as i32,
                };
                let view = (c > 2).then_some(&view);
                say(d
                    .set_agent_record_view(&agent(of), &name(a % 3), view)
                    .await)
            }
        },
    }
}

fn why(held: Option<HeldReason>) -> Option<(String, String)> {
    held.map(|h| (h.reason, h.detail))
}

/// Every read of what [`write`] can change, but for the times that a clock gave.
async fn read_all<D: All>(d: &D, of: u64) -> Vec<String> {
    let mut out = vec![];
    for n in 0..OBJECTS {
        let row = row_of(of, n);
        let mut rows = vec![("talk", row)];
        rows.push(("target", statement(of, What::Target(n), &[]).row_id));
        rows.push(("file", statement(of, What::File(n), &[]).row_id));
        for (what, row) in rows {
            let voices = d.edition2_voices(&row).await.map(|mut v| {
                v.sort();
                v.iter().map(|b| (b.len(), sha(b))).collect::<Vec<_>>()
            });
            out.push(format!("voices of {what} {n} {}", say(voices)));
            let first = d.edition2_first_held_us(&row).await;
            out.push(format!(
                "held {what} {n} {}",
                say(first.map(|f| f.is_some()))
            ));
        }
        let named = d.edition2_rows_naming(&row, "target").await.map(|mut r| {
            r.sort();
            r
        });
        out.push(format!("naming {n} {}", say(named)));
        out.push(format!(
            "stub {n} {}",
            say(d.purge_row_stub(&row.hex()).await)
        ));
        let header = d.purge_execution(&notice(of, n)).await.map(|h| {
            h.map(|h| PurgeExecution {
                admitted_at: at(0),
                ..h
            })
        });
        out.push(format!("purge {n} {}", say(header)));
        out.push(format!(
            "tombstones {n} {}",
            say(d.purge_tombstones_of(&notice(of, n)).await)
        ));
        let record = format!("record {of} {n}");
        out.push(format!(
            "notices {n} {}",
            say(d.purge_tombstone_notices("blob", &record).await)
        ));
        out.push(format!(
            "fold {n} {}",
            say(d
                .fold_state(&row)
                .await
                .map(|f| f.map(|f| (f.replicated, why(f.held)))))
        ));
        out.push(format!(
            "fold held {n} {}",
            say(d.fold_held(&row).await.map(why))
        ));
        out.push(format!(
            "answered {n} {}",
            say(d.removal_acks_among(&[row]).await)
        ));

        for s in [blob_sha(of, n, false), blob_sha(of, n, true)] {
            out.push(format!("has {n} {}", say(d.has_blob(&s).await)));
            out.push(format!("head {n} {}", say(d.blob_head(&s).await)));
            let get = d
                .get_blob(&s)
                .await
                .map(|b| b.map(|b| sha(format!("{b:?}").as_bytes())));
            out.push(format!("get {n} {}", say(get)));
            out.push(format!(
                "places {n} {}",
                say(d.stream_positions_of_chunk(&s).await)
            ));
            out.push(format!(
                "in {n} {}",
                say(d.dag_manifests_of_chunk(&s).await)
            ));
            out.push(format!(
                "chunks {n} {}",
                say(d.dag_chunks_of_manifest(&s).await)
            ));
            let under = d.blob_received_under(&s).await;
            out.push(format!("under {n} {}", say(under)));
            for of in ["person-anna", "person-bert"] {
                let grant = d.get_at_rest_grant_row(&s, of).await;
                out.push(format!("grant {n} {}", say(grant)));
            }
        }
        let id = key(of, n).key_id;
        let key = d.lookup_public_key(&id).await;
        out.push(format!("key {n} {}", say(key.map(|k| k.map(|k| k.key_id)))));
        let to = d
            .list_transport_destinations_for_unfolded(&format!("who-{of}-{n}"))
            .await;
        out.push(format!("routes {n} {}", say(to)));
        let noted = d.agent_record_noted(&note(of, n, 0).row).await;
        out.push(format!("noted {n} {}", say(noted)));
        out.push(format!(
            "view {n} {}",
            say(d.agent_record_view(&agent(of), &name(n)).await)
        ));
        for by in 0..2 {
            let owed = d
                .agent_records_to_grant(&agent(of), &writer(by), &name(n), 100)
                .await;
            out.push(format!("owed {n} {by} {}", say(owed)));
        }
    }
    let seals = d.list_disclosure_seals().await.map(|mut all| {
        let ours: Vec<_> = (0..OBJECTS)
            .map(|a| sha(format!("words {of} {a}").as_bytes()))
            .collect();
        all.retain(|seal| ours.contains(&seal.0));
        all.sort();
        all
    });
    out.push(format!("seals {}", say(seals)));
    let cached = d.tree_cache_entries().await.map(|all| {
        let ours: BTreeSet<Sha> = (0..2 * OBJECTS)
            .map(|n| blob_sha(of, n / 2, n % 2 == 0))
            .collect();
        let all = all.into_iter().filter(|e| ours.contains(&e.sha256));
        all.map(|e| (e.sha256, e.size_bytes, e.own, e.last_served_min))
            .collect::<BTreeSet<_>>()
    });
    out.push(format!("cached {}", say(cached)));
    for n in 0..2 {
        let s = stream(of, n);
        out.push(format!("stream {n} {}", say(d.stream_chunks(&s).await)));
        let head = d.latest_stream_sth(&s).await;
        let head = head.map(|h| h.map(|h| (h.tree_size, h.root_hash)));
        out.push(format!("tree {n} {}", say(head)));
        let accord = format!("accord {of} {n}");
        let halt = d.get_active_halt(&accord).await;
        let halt = halt.map(|h| h.map(|h| (h.active_halt_id, h.latch_json)));
        out.push(format!("halt {n} {}", say(halt)));
    }
    let peers = d.list_announced_peers().await.map(|all| {
        let ours = format!("peer-{of}-");
        let ours = all.into_iter().filter(|p| p.key_id.starts_with(&ours));
        ours.map(|p| (p.key_id, p.last_seen_at, p.announce_count))
            .collect::<Vec<_>>()
    });
    out.push(format!("peers {}", say(peers)));
    out.push(format!(
        "feed of the agent {}",
        say(d.agent_record_feed(&agent(of)).await)
    ));
    out.push(format!(
        "origin {}",
        say(d.agent_record_origin(&agent(of)).await)
    ));
    out
}

/// What is of the whole store and not of one owner.
async fn read_common<D: All>(d: &D) -> Vec<String> {
    let objects = d.edition2_objects(GENESIS_BUNDLE_TYP).await.map(|mut all| {
        all.sort();
        all
    });
    vec![
        format!("objects {}", say(objects)),
        format!("feed {:?}", feed(d).await),
    ]
}

/// The statements in the order of the feed, by pages of seven.
async fn feed<D: All>(d: &D) -> Vec<String> {
    let (mut ids, mut from): (Vec<String>, Option<StatementCursor>) = (vec![], None);
    loop {
        let page = d.edition2_statements_since(from.as_ref(), 7).await.unwrap();
        let Some(last) = page.last() else { break ids };
        from = Some(last.cursor);
        ids.extend(
            page.iter()
                .map(|s| hex::encode(&s.cursor.statement_id[..6])),
        );
    }
}

/// The same numbers at every run.
#[derive(Clone)]
struct Dice(u64);

impl Dice {
    /// With `SHIFT` other numbers.
    fn from(seed: u64) -> Self {
        Self(seed + super::rule::tests::shift() * 1000)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn op(&mut self, of: u64) -> Op {
        self.op_among(of, &(0..KINDS).collect::<Vec<_>>(), OBJECTS)
    }

    /// A write of one of these kinds, on one of so many things.
    fn op_among(&mut self, of: u64, kinds: &[u64], things: u64) -> Op {
        Op {
            kind: kinds[self.below(kinds.len() as u64) as usize],
            of,
            a: self.below(things),
            b: self.below(OBJECTS),
            c: self.below(6),
        }
    }
}

async fn sqlite() -> SqliteBackend {
    let d = SqliteBackend::open_in_memory().await.unwrap();
    d.run_migrations().await.unwrap();
    d
}

/// The first lines that differ, for a list too long to read.
fn same(ours: &[String], theirs: &[String], what: &str) {
    let differ: Vec<_> = ours.iter().zip(theirs).filter(|(a, b)| a != b).collect();
    assert!(
        differ.is_empty() && ours.len() == theirs.len(),
        "{what}: {} of {} lines differ (ours, theirs): {:#?}",
        differ.len(),
        ours.len(),
        &differ[..differ.len().min(4)]
    );
}

// ---- threads

/// Threads that have to come to an end. A thread that waits for ever cannot be joined, so the process ends then.
struct Threads {
    names: Vec<(String, Arc<AtomicUsize>, std::thread::JoinHandle<()>)>,
    done: (mpsc::Sender<()>, mpsc::Receiver<()>),
}

impl Threads {
    fn new() -> Self {
        Self {
            names: vec![],
            done: mpsc::channel(),
        }
    }

    /// `work` counts what it has done in the number it is given.
    fn start(&mut self, name: String, work: impl FnOnce(&AtomicUsize) + Send + 'static) {
        struct Ends(mpsc::Sender<()>);
        impl Drop for Ends {
            fn drop(&mut self) {
                _ = self.0.send(());
            }
        }
        let (n, ends) = (Arc::new(AtomicUsize::new(0)), Ends(self.done.0.clone()));
        let count = n.clone();
        let thread = std::thread::spawn(move || {
            let _ends = ends;
            work(&count);
        });
        self.names.push((name, n, thread));
    }

    /// Wait for the next `n` of them to end.
    fn wait(&self, n: usize, until: Instant) {
        for _ in 0..n {
            let left = until.saturating_duration_since(Instant::now());
            if self.done.1.recv_timeout(left).is_err() {
                eprintln!("A DEADLOCK, or far too slow. What each thread had done:");
                for (name, n, thread) in &self.names {
                    let ended = thread.is_finished();
                    eprintln!("  {name}: {}, ended: {ended}", n.load(Ordering::SeqCst));
                }
                std::process::exit(101);
            }
        }
    }

    /// What each did. A thread that panicked fails the test.
    fn join(self) -> Vec<(String, usize)> {
        let ended = self.names.into_iter().map(|(name, n, thread)| {
            thread.join().unwrap_or_else(|_| panic!("{name} panicked"));
            (name, n.load(Ordering::SeqCst))
        });
        ended.collect()
    }
}

const PATIENCE: Duration = Duration::from_secs(120);

/// What was written: the number of the call, the write, the answer.
type Written = Arc<Mutex<Vec<(u64, Op, String)>>>;

/// The turns by call. **Each write took the lock once**, or its answer came before it.
fn turns_of(ceg: &CegBackend) -> BTreeMap<u64, u64> {
    let mut turns = BTreeMap::new();
    for turn in ceg.for_tests().turns() {
        let twice = turns.insert(turn.call, turn.turn);
        assert_eq!(twice, None, "a write with two turns: {turn:?}");
    }
    turns
}

/// What the reads may do, and how each function took the lock.
fn check_what_was_seen(ceg: &CegBackend, writes: &BTreeSet<&'static str>) -> Ways {
    let seen = ceg.for_tests().seen();
    for (function, ways) in &seen {
        for (did, times) in ways {
            println!(
                "SEEN {function}: {times} times {} locks, {:?}",
                did.locks, did.writes
            );
            let alone = did.writes.iter().all(|w| !w.starts_with('!'));
            assert!(alone, "{function} writes without the lock: {did:?}");
            assert!(did.locks <= 1, "{function} takes the lock twice: {did:?}");
            // the reads that may take it, by `STEP2.md`
            let may = ["has_blob", "stream_chunks", "get_blob", "get_blob_range"];
            if did.locks == 1 && !writes.contains(function) {
                assert!(may.contains(function), "the read {function} takes the lock");
            }
            if function != &"has_blob" && !writes.contains(function) {
                assert!(did.writes.is_empty(), "the read {function} writes: {did:?}");
            }
        }
    }
    seen
}

/// How many calls of this function wrote something, and how many there were.
fn wrote(seen: &Ways, function: &str) -> (usize, usize) {
    let ways = || seen.get(function).into_iter().flatten();
    let wrote = ways().filter(|(did, _)| !did.writes.is_empty());
    (wrote.map(|w| w.1).sum(), ways().map(|w| w.1).sum())
}

/// The functions of [`write`], by the names they give themselves.
fn write_functions() -> BTreeSet<&'static str> {
    [
        "put_edition2_statement",
        "put_edition2_object",
        "put_edition2_genesis",
        "put_disclosure_seal",
        "drop_erased_row",
        "drop_held_row",
        "put_erasure_execution",
        "purge_drop_tombstoned_row",
        "purge_mark_finalized",
        "put_fold_record",
        "store_planned_blob",
        "store_planned_dag",
        "store_planned_chunk_batch",
        "delete_blob",
        "discard_trace_blob",
        "store_stream_sth",
        "tree_cache_note",
        "tree_cache_touch",
        "tree_cache_forget",
        "put_at_rest_grant",
        "stamp_at_rest_grant",
        "replace_at_rest_grant",
        "note_blob_received",
        "upsert_edition2_key_projection",
        "clear_active_halt",
        "set_active_halt",
        "removal_ack_put",
        "record_announced_peer",
        "remove_transport_destination",
        "store_planned_destination",
        "agent_record_gone",
        "agent_record_granted",
        "agent_record_note",
        "set_agent_record_feed",
        "set_agent_record_origin",
        "set_agent_record_view",
    ]
    .into()
}

/// One reader's round over everything. Whatever the writers do, a read is no error, and what it gives is whole.
async fn read_round(ceg: &CegBackend, of: u64, count: &AtomicUsize) {
    for line in read_all(ceg, of).await {
        assert!(!line.contains("Err("), "a read beside writers: {line}");
        count.fetch_add(1, Ordering::Relaxed);
    }
    for n in 0..OBJECTS {
        let bytes = body(of, n);
        match ceg.get_blob(&sha(&bytes)).await.unwrap() {
            None => {}
            Some(BlobBody::Inline(b)) => assert!(b == bytes, "a blob that is not whole"),
            other => panic!("{other:?}"),
        }
        for voice in ceg.edition2_voices(&row_of(of, n)).await.unwrap() {
            assert_eq!(decode_statement(&voice).unwrap().row_id, row_of(of, n));
        }
        count.fetch_add(2, Ordering::Relaxed);
    }
}

/// A reader that keeps what it read, as Persist does, and reads anew only the rows that changed.
struct Keeper {
    at: crate::federation::edition2::store::Generation,
    kept: BTreeMap<RowId, Vec<Vec<u8>>>,
}

impl Keeper {
    async fn voices(ceg: &CegBackend, row: &RowId) -> Vec<Vec<u8>> {
        let mut voices = FederationDirectory::edition2_voices(ceg, row)
            .await
            .unwrap();
        voices.sort();
        voices
    }

    async fn new(ceg: &CegBackend) -> Self {
        let at = FederationDirectory::edition2_generation(ceg)
            .await
            .unwrap()
            .unwrap();
        let mut kept = BTreeMap::new();
        for n in 0..OBJECTS {
            let row = row_of(0, n);
            kept.insert(row, Self::voices(ceg, &row).await);
        }
        Self { at, kept }
    }

    async fn follow(&mut self, ceg: &CegBackend) {
        let changed = FederationDirectory::edition2_changed_since(ceg, &self.at).await;
        let (now, rows) = changed.unwrap().expect("not that many changes");
        for row in rows {
            if let Some(kept) = self.kept.get_mut(&row) {
                *kept = Self::voices(ceg, &row).await;
            }
        }
        self.at = now;
    }
}

/// Writers of every group on the same few things, and readers beside them.
#[tokio::test(flavor = "multi_thread")]
async fn writes_from_many_threads_are_as_in_one_order() {
    let mut all = BTreeMap::new();
    for seed in [1389, 7] {
        let seen = as_in_one_order(seed, &(0..KINDS).collect::<Vec<_>>(), OBJECTS, 400).await;
        for function in write_functions() {
            assert!(seen.contains_key(function), "nobody called {function}");
            let (wrote, called) = wrote(&seen, function);
            println!("WROTE {function}: {wrote} of {called}");
            *all.entry(function).or_insert(0) += wrote;
        }
        // a write of several steps that has no scene is not tested with a panic
        for (function, _) in seen
            .iter()
            .filter(|(_, ways)| ways.keys().any(|d| d.writes.len() > 1))
        {
            let known = SCENES.iter().any(|scene| scene.0 == *function);
            assert!(known, "{function} has several steps and no scene");
        }
    }
    // few of some kinds here, so both runs together; the test below has many of each
    for (function, wrote) in all {
        assert!(wrote >= 1, "{function} wrote nothing");
    }
}

/// The same with writes of one kind or a few on two things, so that they meet at nearly every turn. A function that takes
/// no lock is found here and seldom above.
#[tokio::test(flavor = "multi_thread")]
async fn writes_that_always_meet_are_as_in_one_order() {
    // the kinds, on how many things, and how many writes of each thread
    let runs: &[(&[u64], u64, u64)] = &[
        // statements and what erases them
        (&[0, 3, 5, 7, 11], 2, 60),
        (&[0, 3, 8, 9, 10], 2, 60),
        (&[0, 3, 11, 36], 2, 90),
        (&[0, 34, 35], 2, 60),
        // bytes, and a file row that keeps them
        (&[12, 13, 17, 18], 2, 60),
        (&[0, 5, 7, 12, 14, 15, 17, 25], 2, 60),
        (&[6, 12, 19, 19], 2, 90),
        (&[12, 17, 21, 23, 23], 2, 90),
        (&[12, 21, 21, 21], 2, 90),
        (&[12, 21, 22, 22, 22], 2, 90),
        // one kind for itself
        (&[8, 10], 2, 60),
        (&[11], 2, 60),
        (&[20], 2, 60),
        (&[24], 2, 90),
        (&[24, 31], 2, 60),
        // what came under a row is noted only for bytes that are held
        (&[12, 25], 2, 60),
        (&[26], 5, 90),
        (&[27], 2, 60),
        (&[28], 2, 60),
        (&[29], 2, 60),
        (&[30], 2, 60),
        (&[31], 2, 60),
        (&[32], 2, 180),
        (&[33], 2, 60),
    ];
    let all: BTreeSet<u64> = runs.iter().flat_map(|r| r.0.iter().copied()).collect();
    // kinds 1, 2, 4 and 16 are others again
    assert_eq!(all.len() as u64, KINDS - 4);
    for (n, (kinds, things, each)) in runs.iter().enumerate() {
        println!("KINDS {kinds:?}");
        let seen = as_in_one_order(n as u64, kinds, *things, *each).await;
        // each of them wrote something here, or two stores agree on nothing
        for function in write_functions() {
            if seen.contains_key(function) {
                let (wrote, called) = wrote(&seen, function);
                println!("WROTE {function}: {wrote} of {called}");
                assert!(wrote >= 5, "{function} wrote {wrote} times of {called}");
            }
        }
        // how many reads of bytes found them gone and looked once more: that is chance, and below it is brought about
        let looked = seen.get("get_blob").into_iter().flatten();
        let looked: usize = looked.filter(|(d, _)| d.locks == 1).map(|(_, n)| n).sum();
        println!("LOOKED AGAIN {looked}");
    }
}

/// A blob is deleted between a read's look at its row and its bytes. The read looks once more, with the lock, and says that
/// it is not held.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_whose_bytes_go_meanwhile_looks_again() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    let (bytes, row) = (body(0, 1), RowId([1; 32]));
    let id = sha(&bytes);
    let runtime = tokio::runtime::Handle::current();
    for (n, read) in ["get_blob", "get_blob_range", "held_blob_is_a_disclosure"]
        .iter()
        .enumerate()
    {
        ceg.store_planned_blob(plain(bytes.clone())).await.unwrap();
        ceg.note_blob_received(&id, &row).await.unwrap();
        ceg.for_tests().watch();
        let (other, rt) = (ceg.clone(), runtime.clone());
        ceg.for_tests().before_bytes(move || {
            assert!(rt.block_on(other.delete_blob(&id)).unwrap());
        });
        let none = match n {
            0 => ceg.get_blob(&id).await.unwrap().is_none(),
            1 => ceg.get_blob_range(&id, 0, 3).await.unwrap().is_none(),
            _ => ceg.held_blob_is_a_disclosure(&id).await.unwrap().is_none(),
        };
        assert!(none, "{read}");
        let did = ceg.for_tests().seen()[read].clone();
        assert_eq!(
            did.into_keys().map(|d| d.locks).collect::<Vec<_>>(),
            [1],
            "{read}"
        );
    }
}

/// The place of each key in the order of serving is later than all before it. No function that is written reads it yet,
/// so the facts are asked.
async fn keys_have_their_places(ceg: &CegBackend) {
    let read: Result<_, crate::store::Error> = ceg
        .store("for_tests", |store| {
            let (mut places, mut last) = (vec![], String::new());
            for key in store.facts(super::spaces::KEYS, &[], usize::MAX)? {
                let fact = store.fact(super::spaces::KEYS, &key)?.unwrap();
                match serde_json::from_slice(&fact).unwrap() {
                    serde_json::Value::String(place) => last = place,
                    key => places.push(key["admitted_at"].as_str().unwrap().to_owned()),
                }
            }
            Ok((places, last))
        })
        .await;
    let (mut places, last) = read.unwrap();
    places.sort();
    let n = places.len();
    places.dedup();
    assert_eq!(places.len(), n, "two keys at one place");
    assert!(
        places.last().is_none_or(|p| *p == last),
        "a key behind the last place"
    );
}

type Ways = BTreeMap<&'static str, BTreeMap<Did, usize>>;

/// Eight threads make `each` writes, readers read beside them, and all is as on SQLite in the order of the turns. What each
/// function did.
async fn as_in_one_order(seed: u64, kinds: &[u64], things: u64, each: u64) -> Ways {
    const WRITERS: u64 = 8;
    // All threads rest after so many writes of each, and every read is asked then too: many a write says nothing but
    // "ok", and the next one hides what it did.
    let few = things < OBJECTS;
    let steps = if few { 6 } else { 50 };
    // and with few things they begin again on new ones, where the first write of all is one of eight at once
    let of = move |n: u64| if few { n / steps } else { 0 };
    let folder = tempfile::tempdir().unwrap();
    let ceg = Arc::new(CegBackend::open(folder.path()).await.unwrap());
    // what changed since a store never held anything cannot be said
    let first = Op {
        kind: 0,
        of: 9,
        a: 0,
        b: 0,
        c: 0,
    };
    write(&*ceg, first).await;
    ceg.for_tests().watch();
    let written = Written::default();
    let rest = Arc::new(Barrier::new(WRITERS as usize));
    let rested = Arc::new(Mutex::new(vec![]));
    if few {
        ceg.for_tests().pause_before_bytes(300);
    }
    let runtime = tokio::runtime::Handle::current();
    let (stop, start) = (Arc::new(AtomicBool::new(false)), Instant::now());
    let mut threads = Threads::new();
    for w in 0..WRITERS {
        let (ceg, written, runtime) = (ceg.clone(), written.clone(), runtime.clone());
        let (rest, rested) = (rest.clone(), rested.clone());
        let kinds = kinds.to_vec();
        threads.start(format!("writer {w}"), move |count| {
            let mut dice = Dice::from(seed * 100 + w);
            for n in 0..each {
                let (op, call) = (dice.op_among(of(n), &kinds, things), w * each + n);
                watched::number(Some(call));
                let said = runtime.block_on(write(&*ceg, op));
                written.lock().unwrap().push((call, op, said));
                count.fetch_add(1, Ordering::Relaxed);
                if (n + 1).is_multiple_of(steps) {
                    if rest.wait().is_leader() {
                        watched::number(None);
                        let all = runtime.block_on(read_all(&*ceg, of(n)));
                        rested.lock().unwrap().push(all);
                        runtime.block_on(keys_have_their_places(&ceg));
                    }
                    rest.wait();
                }
            }
        });
    }
    let mut readers = Threads::new();
    for r in 0..3 {
        let (ceg, stop, runtime) = (ceg.clone(), stop.clone(), runtime.clone());
        let written = written.clone();
        readers.start(format!("reader {r}"), move |count| {
            while !stop.load(Ordering::Relaxed) {
                // of what is written now
                let now = of(written.lock().unwrap().len() as u64 / WRITERS);
                runtime.block_on(async {
                    read_round(&ceg, now, count).await;
                    feed(&*ceg).await;
                });
            }
        });
    }
    // nothing but bytes, again and again: a row that is there and bytes that are gone would be an error
    let (c, s, rt) = (ceg.clone(), stop.clone(), runtime.clone());
    let w = written.clone();
    readers.start("reader of bytes".into(), move |count| {
        rt.block_on(async {
            while !s.load(Ordering::Relaxed) {
                let now = of(w.lock().unwrap().len() as u64 / WRITERS);
                for (bytes, id) in [0, 1].map(|n| (body(now, n), sha(&body(now, n)))) {
                    match c.get_blob(&id).await.unwrap() {
                        None => {}
                        Some(BlobBody::Inline(b)) => assert!(b == bytes, "not whole"),
                        other => panic!("{other:?}"),
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    });
    let (c, s, rt) = (ceg.clone(), stop.clone(), runtime.clone());
    readers.start("keeper".into(), move |count| {
        rt.block_on(async {
            let mut keeper = Keeper::new(&c).await;
            while !s.load(Ordering::Relaxed) {
                keeper.follow(&c).await;
                count.fetch_add(1, Ordering::Relaxed);
            }
            keeper.follow(&c).await;
            for (row, kept) in &keeper.kept {
                assert!(
                    kept == &Keeper::voices(&c, row).await,
                    "an old answer was kept"
                );
            }
        });
    });
    tokio::task::block_in_place(|| {
        threads.wait(WRITERS as usize, start + PATIENCE);
        stop.store(true, Ordering::Relaxed);
        readers.wait(5, start + PATIENCE);
    });
    let took = start.elapsed();
    for (name, n) in threads.join().into_iter().chain(readers.join()) {
        println!("DONE {name}: {n} in {took:.1?}");
        assert!(n > 0, "{name} did nothing");
    }
    let seen = check_what_was_seen(&ceg, &write_functions());
    keys_have_their_places(&ceg).await;
    let turns = turns_of(&ceg);
    let mut written = std::mem::take(&mut *written.lock().unwrap());
    assert_eq!(written.len() as u64, WRITERS * each);
    written.sort_by_key(|(call, op, _)| {
        *turns
            .get(call)
            .unwrap_or_else(|| panic!("without the lock: {op:?}"))
    });
    // the threads did take turns
    let mixed = written
        .windows(2)
        .filter(|w| w[0].0 / each != w[1].0 / each)
        .count();
    println!("MIXED {mixed} of {}", written.len());
    assert!(
        mixed > written.len() / 3,
        "nearly one after the other: {mixed}"
    );

    let rested = std::mem::take(&mut *rested.lock().unwrap());
    let model = sqlite().await;
    write(&model, first).await;
    for (n, (_, op, said)) in written.iter().enumerate() {
        let theirs = write(&model, *op).await;
        if said != &theirs {
            // what came before it on the same things
            for (call, before, said) in &written[n.saturating_sub(12)..n] {
                println!("BEFORE by {}: {before:?} {said}", call / each);
            }
        }
        assert_eq!(said, &theirs, "write {n} in the order: {op:?}");
        let done = n as u64 + 1;
        if done.is_multiple_of(steps * WRITERS) {
            let n = done / (steps * WRITERS) - 1;
            let ours = &rested[n as usize];
            same(
                ours,
                &read_all(&model, op.of).await,
                &format!("after {done} writes, the last {op:?}"),
            );
        }
    }
    same(
        &read_all(&*ceg, 0).await,
        &read_all(&model, 0).await,
        "all reads",
    );
    same(
        &read_common(&*ceg).await,
        &read_common(&model).await,
        "the feed",
    );
    seen
}

// ---- panics

/// All that the store holds, but for what a clock gave and for the notes of bytes that had to go: a cut may leave one,
/// and it says nothing once the bytes have gone.
async fn all_held(ceg: &CegBackend) -> Vec<String> {
    let read: Result<_, crate::store::Error> = ceg
        .store("for_tests", |store| {
            let mut out = vec![];
            for (name, space) in super::spaces::ALL {
                if *name == "BLOB_GOING" {
                    continue;
                }
                for key in store.facts(*space, &[], usize::MAX)? {
                    let value = store.fact(*space, &key)?.unwrap_or_default();
                    // the order of the headers and the merged receipts begin with a time
                    let key = &key[if *name == "PURGE_ORDER" { 8 } else { 0 }..];
                    let value = &value[if *name == "RECEIPTS" { 8 } else { 0 }..];
                    let value = without_times(&String::from_utf8_lossy(value));
                    out.push(format!("{name} {} {value}", hex::encode(key)));
                }
            }
            for sha in store.pieces(&[0; 32], usize::MAX)? {
                out.push(format!("piece {}", hex::encode(sha)));
            }
            Ok(out)
        })
        .await;
    read.unwrap()
}

/// Each time of this hour in a fact becomes "now": a date in words, or microseconds.
fn without_times(text: &str) -> String {
    let now = Utc::now();
    let day = now.format("%Y-%m-%dT").to_string();
    let micros = now.timestamp_micros().to_string();
    let mut text = text.to_owned();
    for begins in [&day[..], &micros[..6]] {
        let mut out = String::new();
        let mut rest = &text[..];
        while let Some(i) = rest.find(begins) {
            let end = rest[i..].find(|c: char| !(c.is_ascii_digit() || "-:.TZ+".contains(c)));
            let end = i + end.unwrap_or(rest.len() - i);
            out.push_str(&rest[..i]);
            out.push_str(if end - i >= 16 { "now" } else { &rest[i..end] });
            rest = &rest[end..];
        }
        text = out + rest;
    }
    text
}

/// What comes before a write whose steps are to be cut, and that write.
type Scene = (
    &'static str,
    &'static [(u64, u64, u64, u64)],
    (u64, u64, u64, u64),
);

/// **The writes of more than one step**, each in the longest form that [`write`] can give it.
/// `writes_from_many_threads_are_as_in_one_order` finds one that is missing.
const SCENES: &[Scene] = &[
    (
        "drop_erased_row",
        // two voices, receipts for one, a fold record, a row that names it
        &[
            (0, 0, 0, 0),
            (0, 0, 1, 0),
            (3, 0, 1, 2),
            (5, 0, 0, 0),
            (11, 0, 0, 1),
        ],
        (7, 0, 1, 1),
    ),
    (
        "drop_held_row",
        // two voices, receipts for one, and a fold record that says the row waits
        &[(0, 0, 0, 0), (0, 0, 1, 0), (3, 0, 1, 2), (11, 0, 0, 0)],
        (36, 0, 0, 0),
    ),
    (
        "purge_drop_tombstoned_row",
        &[(0, 0, 0, 0), (0, 0, 1, 0), (3, 0, 1, 2), (8, 0, 0, 0)],
        (9, 0, 0, 2),
    ),
    // voices 1 and 2 stay, 3 goes, 0 is new; row 3 is new, and row 4 is held and gets a receipt
    (
        "put_edition2_genesis",
        &[(0, 4, 0, 0), (34, 0, 1, 0), (34, 0, 2, 0), (34, 0, 3, 0)],
        (35, 3, 4, 2),
    ),
    // the last delete leaves a note, which gives each of these one step before its own
    (
        "store_planned_blob",
        &[(12, 3, 0, 0), (17, 3, 0, 1)],
        (12, 1, 0, 0),
    ),
    (
        "store_planned_dag",
        &[(12, 0, 0, 0), (12, 3, 0, 0), (17, 3, 0, 1)],
        (14, 0, 1, 0),
    ),
    (
        "store_planned_chunk_batch",
        &[(12, 3, 0, 0), (17, 3, 0, 1)],
        (15, 1, 2, 0),
    ),
    (
        "delete_blob",
        &[(12, 0, 0, 0), (25, 0, 1, 0), (12, 3, 0, 0), (17, 3, 0, 1)],
        (17, 0, 0, 1),
    ),
    (
        "discard_trace_blob",
        &[(12, 0, 0, 0), (12, 3, 0, 0), (17, 3, 0, 1)],
        (19, 0, 0, 0),
    ),
];

fn op_of(of: u64, (kind, a, b, c): (u64, u64, u64, u64)) -> Op {
    Op { kind, of, a, b, c }
}

/// Writes of every group on other things, that come after somebody panicked.
const OTHERS: &[(u64, u64, u64, u64)] = &[
    (0, 4, 0, 0),
    (3, 4, 0, 1),
    (12, 4, 0, 0),
    (17, 4, 0, 1),
    (15, 4, 4, 0),
    (11, 4, 0, 0),
    (26, 4, 0, 0),
    (27, 1, 0, 4),
    (29, 4, 0, 0),
    (30, 4, 0, 2),
    (31, 4, 0, 3),
];

async fn writes_so(ceg: &CegBackend, function: &str) -> Vec<Did> {
    let seen = ceg.for_tests().seen();
    seen.get(function)
        .into_iter()
        .flatten()
        .map(|(did, _)| did.clone())
        .collect()
}

/// Somebody panics behind each step of each write of several, with the lock. The lock goes on, other writers and all reads
/// go on in the same process, and the same call made again from another thread leaves what one whole call leaves.
#[tokio::test(flavor = "multi_thread")]
async fn a_panic_behind_every_step_is_mended_by_the_same_call() {
    const OF: u64 = 0;
    let begin = async |scene: &Scene| {
        let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
        write(&*ceg, op_of(9, (0, 0, 0, 0))).await;
        for step in scene.1 {
            let said = write(&*ceg, op_of(OF, *step)).await;
            assert!(!said.contains("Err"), "{}: {step:?}: {said}", scene.0);
        }
        ceg.for_tests().watch();
        ceg
    };
    let others = async |ceg: &CegBackend| {
        for step in OTHERS {
            let said = write(ceg, op_of(1, *step)).await;
            assert!(!said.contains("Err"), "{step:?}: {said}");
        }
    };
    let state = async |ceg: &CegBackend| {
        let mut all = all_held(ceg).await;
        for of in [0, 1] {
            all.extend(read_all(ceg, of).await);
        }
        // what is put after the others has its place behind them, so the place is not compared
        let mut common = read_common(ceg).await;
        common.retain(|line| !line.starts_with("feed"));
        all.extend(common);
        let mut ids = feed(ceg).await;
        ids.sort();
        all.extend(ids);
        all
    };
    let mut cuts = 0;
    for scene in SCENES {
        let (function, last) = (scene.0, op_of(OF, scene.2));
        let whole = begin(scene).await;
        let answer = write(&*whole, last).await;
        let did = writes_so(&whole, function).await;
        let steps = did[0].writes.len();
        println!("STEPS {function}: {:?}", did[0].writes);
        assert!(did.len() == 1 && steps > 1, "{function}: {did:?}");
        others(&whole).await;
        let (store, whole) = (whole.clone(), state(&whole).await);
        // what the same call says when all is done already
        let second = write(&*store, last).await;

        for step in 1..=steps {
            let ceg = begin(scene).await;
            ceg.for_tests().panics_behind(function, step);
            let other = ceg.clone();
            let ended = tokio::spawn(async move { write(&*other, last).await }).await;
            assert!(
                ended.is_err_and(|e| e.is_panic()),
                "{function} behind {step}"
            );
            // the half-done thing is met by every read and by other writers
            for of in [0, 1] {
                for line in read_all(&*ceg, of).await {
                    assert!(!line.contains("Err("), "{function} behind {step}: {line}");
                }
            }
            others(&ceg).await;
            let other = ceg.clone();
            let again = tokio::spawn(async move { write(&*other, last).await });
            let again = again.await.expect("the lock goes on");
            // the one that panicked told nobody what it had done
            assert!(
                again == answer || again == second,
                "{function} behind {step}: {again}"
            );
            if again != answer {
                println!(
                    "ANSWER {function} behind {step}: {again}, as a second call, not {answer}"
                );
            }
            same(
                &state(&ceg).await,
                &whole,
                &format!("{function} behind {step}"),
            );
            cuts += 1;
        }
    }
    println!("CUTS {cuts}");
    assert!(cuts >= 25, "{cuts} cuts");
}

/// A row whose drop was cut is put again, and not dropped again: another door meets the half-done work. The receipts that
/// were merged before the drop are not those of the statement that comes now.
#[tokio::test(flavor = "multi_thread")]
async fn another_write_meets_a_drop_that_was_cut() {
    let before = [(0, 0, 0, 0), (3, 0, 0, 2), (5, 0, 0, 0)];
    let (drop, put) = (op_of(0, (7, 0, 1, 1)), op_of(0, (0, 0, 0, 0)));
    // the drop panics behind its second step, and the put behind this one of its own
    for step in 0..=2 {
        let (ceg, model) = (
            Arc::new(CegBackend::open_in_memory().await.unwrap()),
            sqlite().await,
        );
        for op in before.map(|op| op_of(0, op)) {
            assert_eq!(write(&*ceg, op).await, write(&model, op).await);
        }
        for (op, function, step) in [
            (drop, "drop_erased_row", 2),
            (put, "put_edition2_statement", step),
        ] {
            ceg.for_tests().panics_behind(function, step);
            let other = ceg.clone();
            let ended = tokio::spawn(async move { write(&*other, op).await }).await;
            assert_eq!(ended.is_err(), step > 0, "{function} behind {step}");
            write(&model, op).await;
        }
        write(&*ceg, put).await;
        same(
            &read_all(&*ceg, 0).await,
            &read_all(&model, 0).await,
            &format!("behind {step}"),
        );
    }
}

/// Threads whose writes panic now and then, behind any step, each on things of its own, and each makes the call again.
/// Nobody waits for ever, and what each finds in the end is what SQLite has after the same writes.
#[tokio::test(flavor = "multi_thread")]
async fn panics_among_threads_are_mended() {
    const WRITERS: u64 = 6;
    const EACH: u64 = 1_000;
    // every kind, and more of those that have steps to panic behind
    // On new things again and again, for what is held already is not written once more.
    let of_whom = |of: u64, n: u64| of + WRITERS * (n / 100);
    let kinds: Vec<u64> = (0..KINDS)
        .chain([7, 9, 9, 14, 14, 15, 15, 19, 19, 19, 35, 36, 36])
        .collect();
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    // of nobody who writes below: the model does not get it
    write(&*ceg, op_of(WRITERS * EACH, (0, 0, 0, 0))).await;
    // the panics are planted, and their words would fill pages
    let words = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let planted = info.payload().downcast_ref::<String>();
        if !planted.is_some_and(|p| p.starts_with("planted behind")) {
            words(info);
        }
    }));
    let runtime = tokio::runtime::Handle::current();
    let (stop, start) = (Arc::new(AtomicBool::new(false)), Instant::now());
    // behind a step of which function, and how often
    let panicked = Arc::new(Mutex::new(BTreeMap::<&'static str, usize>::new()));
    let mut threads = Threads::new();
    for of in 0..WRITERS {
        let (ceg, runtime, panicked) = (ceg.clone(), runtime.clone(), panicked.clone());
        let kinds = kinds.clone();
        threads.start(format!("writer {of}"), move |count| {
            let (mut dice, mut plant) = (Dice::from(77 + of), Dice::from(5 + of));
            for n in 0..EACH {
                let op = dice.op_among(of_whom(of, n), &kinds, OBJECTS);
                // for whoever comes to it. One that nobody comes to gives way to another
                if !ceg.for_tests().is_to_panic() || plant.below(8) == 0 {
                    // one of those that have had the fewest
                    let had = panicked.lock().unwrap().clone();
                    let had = |f: &str| had.get(f).copied().unwrap_or(0);
                    let least = SCENES.iter().map(|s| had(s.0)).min().unwrap();
                    let few: Vec<_> = SCENES.iter().filter(|s| had(s.0) == least).collect();
                    let function = few[plant.below(few.len() as u64) as usize].0;
                    ceg.for_tests()
                        .panics_behind(function, [1, 1, 1, 2, 3][plant.below(5) as usize]);
                }
                loop {
                    let one = ceg.clone();
                    let ended =
                        runtime.block_on(runtime.spawn(async move { write(&*one, op).await }));
                    match ended {
                        Ok(_) => break,
                        // it panicked: once more
                        Err(e) => {
                            let words = e.into_panic().downcast::<String>().expect("words");
                            let scene = SCENES
                                .iter()
                                .find(|s| words.contains(&format!("\"{}\"", s.0)));
                            let function = scene.expect("a planted one").0;
                            *panicked.lock().unwrap().entry(function).or_default() += 1;
                        }
                    }
                }
                count.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    let mut readers = Threads::new();
    let (c, s, rt) = (ceg.clone(), stop.clone(), runtime.clone());
    readers.start("reader".into(), move |count| {
        let mut of = 0;
        while !s.load(Ordering::Relaxed) {
            rt.block_on(read_round(&c, of % (WRITERS * EACH / 100), count));
            of += 1;
        }
    });
    tokio::task::block_in_place(|| {
        threads.wait(WRITERS as usize, start + PATIENCE);
        // the reads below are not to come to one
        ceg.for_tests().panics_behind("nobody", 0);
        stop.store(true, Ordering::Relaxed);
        readers.wait(1, start + PATIENCE);
    });
    for (name, n) in threads.join().into_iter().chain(readers.join()) {
        println!("DONE {name}: {n}");
        assert!(n > 40, "{name} did too little: {n}");
    }
    let panicked = panicked.lock().unwrap().clone();
    println!("PANICKED {panicked:?}");
    for (function, ..) in SCENES {
        let n = panicked.get(function).copied().unwrap_or(0);
        assert!(n >= 4, "{function}: {n} panics");
    }
    for of in 0..WRITERS {
        let (model, mut dice) = (sqlite().await, Dice::from(77 + of));
        for n in 0..EACH {
            write(&model, dice.op_among(of_whom(of, n), &kinds, OBJECTS)).await;
        }
        for n in (0..EACH).step_by(100) {
            let whom = of_whom(of, n);
            same(
                &read_all(&*ceg, whom).await,
                &read_all(&model, whom).await,
                &format!("writer {of}, things of {whom}"),
            );
        }
    }
}

// ---- how long a write waits

/// How long small writes wait beside others that write without a pause. It checks nothing; run it by hand, in a debug and
/// in a release build. The numbers are in `design/ceg-store/step2/ROWS.md`, section 15.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn how_long_a_small_write_waits() {
    println!("| others | busy with | their writes in a second | middle | 95 of 100 | at most |");
    for (what, big) in [
        ("small writes of every group", false),
        ("blobs of 1 MiB", true),
    ] {
        for busy in [0u64, 1, 4, 8] {
            if busy == 0 && big {
                continue;
            }
            let folder = tempfile::tempdir().unwrap();
            let ceg = Arc::new(CegBackend::open(folder.path()).await.unwrap());
            let runtime = tokio::runtime::Handle::current();
            let stop = Arc::new(AtomicBool::new(false));
            let mut threads = Threads::new();
            for of in 0..busy {
                let (ceg, stop, runtime) = (ceg.clone(), stop.clone(), runtime.clone());
                threads.start(format!("busy {of}"), move |count| {
                    let mut dice = Dice(of + 1);
                    // signed before the clock runs
                    for n in 0..OBJECTS {
                        _ = (row_of(of, n), statement(of, What::Talk(1, n), &[]));
                        _ = (
                            statement(of, What::Target(n), &[]),
                            statement(of, What::File(n), &[]),
                        );
                    }
                    while !stop.load(Ordering::Relaxed) {
                        let n = count.fetch_add(1, Ordering::Relaxed);
                        if big {
                            let mut bytes = vec![of as u8; 1 << 20];
                            bytes[..8].copy_from_slice(&n.to_be_bytes());
                            runtime
                                .block_on(ceg.store_planned_blob(plain(bytes)))
                                .unwrap();
                        } else {
                            runtime.block_on(write(&*ceg, dice.op(of)));
                        }
                    }
                });
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            let before: usize = threads
                .names
                .iter()
                .map(|t| t.1.load(Ordering::Relaxed))
                .sum();
            let (start, mut waits) = (Instant::now(), vec![]);
            for n in 0..400u64 {
                // a fact of a few bytes, and never one that is there already
                let row = RowId(sha(&n.to_be_bytes()));
                let one = Instant::now();
                ceg.removal_ack_put(&row, 1).await.unwrap();
                waits.push(one.elapsed());
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            let took = start.elapsed().as_secs_f64();
            let after: usize = threads
                .names
                .iter()
                .map(|t| t.1.load(Ordering::Relaxed))
                .sum();
            stop.store(true, Ordering::Relaxed);
            tokio::task::block_in_place(|| {
                threads.wait(busy as usize, Instant::now() + PATIENCE);
            });
            threads.join();
            waits.sort();
            let ms = |n: usize| waits[n].as_secs_f64() * 1e3;
            println!(
                "| {busy} | {what} | {:.0} | {:.1} ms | {:.1} ms | {:.1} ms |",
                (after - before) as f64 / took,
                ms(200),
                ms(380),
                ms(399)
            );
        }
    }
}
