//! The sequences, one test for each group. All in them is made up.
use chrono::{DateTime, Duration, Utc};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use sha2::{Digest as _, Sha256};

use super::super::spaces;
use super::*;
use crate::ask::rows::decode_statement;
use crate::ask::tree_cache::TreeCacheStore as _;
use crate::federation::blob_admit::{
    BlobFloorStore as _, ChunkFloorRow, PlannedBlob, PlannedBlobRow, PlannedChunkBatch, PlannedDag,
    PlannedSth,
};
use crate::federation::blobs::{prepare_manifest_row, ChunkManifest, ChunkRef, StreamClaim};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::fold::FoldRecord;
use crate::federation::edition2::genesis::GenesisWrite;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::projection::{KeyProjection, ProjectionSet, RevocationProjection};
use crate::federation::edition2::receipts::with_receipts;
use crate::federation::edition2::store::{HeldObject, StatementCursor};
use crate::federation::self_at_login::BindingProvenance;
use crate::federation::steward_purge::{
    PurgeExecution, PurgePlane, PurgeTombstone, ReversedTakedowns, TombstoneFloor,
};
use crate::federation::transport_admit::PlannedDestination;
use crate::federation::{EpochBinding, TransportDestination};

fn at(day: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_600_000_000, 0).unwrap() + Duration::days(day)
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hx(n: u8) -> String {
    hex::encode([n; 32])
}

// ---- keys and fold, halts, peers and routes

fn fold(row: u8, held: Option<&str>) -> FoldRecord {
    FoldRecord {
        row_id: RowId([row; 32]),
        family: "chat:general".into(),
        tier: "federation".into(),
        replicated: true,
        plane: "a plane".into(),
        slot: "a slot".into(),
        held: held.map(|why| (why.into(), "a detail".into())),
        reads: Default::default(),
    }
}

#[test]
fn fold_records() {
    let put = |name, row, why: Option<&'static str>| {
        step(name, move |c| say(c.put_fold_record(&fold(row, why))))
    };
    holds(&Sequence {
        name: "fold records",
        steps: vec![
            put("hold", 1, Some("waits")),
            put("hold another", 2, Some("waits")),
            put("another reason", 1, Some("short")),
            put("conclude", 1, None),
        ],
        reads: |c| {
            let mut said = vec![say(c.fold_held_page(None, 9))];
            for n in 1..=2 {
                said.push(say(c.fold_held(&RowId([n; 32]))));
                said.push(say(c.fold_state(&RowId([n; 32]))));
            }
            said
        },
    });
}

#[test]
fn the_halt_and_its_latch() {
    let set = |name, halt: &'static str, latch: Option<&'static str>| {
        step(name, move |c| say(c.set_active_halt("accord", halt, latch)))
    };
    holds(&Sequence {
        name: "the halt and its latch",
        steps: vec![
            set("latch", "halt-1", Some(r#"{"elapsed_ms":1}"#)),
            set("checkpoint", "halt-1", Some(r#"{"elapsed_ms":2}"#)),
            step("clear", |c| say(c.clear_active_halt("accord", "halt-1"))),
            set("latch anew", "halt-2", None),
            step("answer a removal", |c| {
                say(c.removal_ack_put(&RowId([7; 32]), 30))
            }),
        ],
        reads: |c| {
            vec![
                say(c.get_active_halt("accord")),
                say(c.get_halt_latch("accord")),
                say(c.removal_acks_among(&[RowId([7; 32]), RowId([8; 32])])),
            ]
        },
    });
}

fn key(n: u8, signer: u8) -> KeyProjection {
    KeyProjection {
        key_id: format!("key-{n}"),
        pubkey_ed25519_base64: "A".repeat(44),
        pubkey_ml_dsa_65_base64: "B".repeat(2604),
        identity_type: "agent".into(),
        valid_from: at(0),
        valid_until: None,
        registration_envelope: serde_json::Value::Null,
        original_content_hash: "cd".repeat(32),
        scrub_signature_classical: String::new(),
        scrub_key_id: format!("key-{signer}"),
        scrub_timestamp: at(1),
        persist_row_hash: hx(n),
        attestation_evidence: serde_json::Value::Null,
        record_row_id: [n; 32],
        kid: [n; 32],
    }
}

fn revocation(n: u8, subject: u8) -> RevocationProjection {
    RevocationProjection {
        revocation_id: hx(n),
        revoked_key_id: format!("key-{subject}"),
        revoking_key_id: "key-1".into(),
        reason: None,
        revoked_at: at(2),
        effective_at: at(2),
        revoked_after: None,
        revocation_envelope: serde_json::json!({ "n": n }),
        original_content_hash: "ab".repeat(32),
        scrub_signature_classical: "signature".into(),
        scrub_key_id: "key-1".into(),
        scrub_timestamp: at(3),
        persist_row_hash: hx(n),
        revoked_key_sha256_ed25519_raw: hx(subject),
    }
}

#[test]
fn keys_and_revocations() {
    let write = |name, keys: &'static [(u8, u8)], revoked: &'static [(u8, u8)]| {
        step(name, move |c| {
            say(c.upsert_edition2_key_projection(&ProjectionSet {
                keys: keys.iter().map(|(n, by)| key(*n, *by)).collect(),
                revocations: revoked.iter().map(|(n, of)| revocation(*n, *of)).collect(),
            }))
        })
    };
    holds(&Sequence {
        name: "keys and revocations",
        steps: vec![
            write("two keys and a revocation", &[(1, 1), (2, 1)], &[(9, 2)])
                .leaves(&["fact KEYS ", "fact REVOCATIONS "]),
            write("a key and two revocations", &[(3, 2)], &[(8, 2), (7, 3)]),
        ],
        reads: |c| {
            let mut said = vec![];
            for n in 1..=3 {
                said.push(say(c.lookup_public_key(&format!("key-{n}"))));
                said.push(say(c.revocations_for_subject(&hx(n))));
            }
            said
        },
    });
}

#[test]
fn peers_and_their_prune() {
    let seen = |name, id: &'static str, day| {
        step(name, move |c| {
            say(c.record_announced_peer(id, "a key", None, None, at(day)))
        })
    };
    holds(&Sequence {
        name: "peers",
        steps: vec![
            seen("a", "a", 3),
            seen("b", "b", 1),
            seen("c", "c", 2),
            seen("b again", "b", 4),
            step("prune two", |c| {
                say(c.prune_announced_peers_not_seen_since(at(4), 9))
            })
            .takes(&[
                "read 00 [AnnouncedPeer { key_id: \"c\"",
                "read 00 [AnnouncedPeer { key_id: \"a\"",
            ]),
            seen("a comes back", "a", 5),
        ],
        reads: |c| vec![say(c.list_announced_peers())],
    });
}

/// The routes as they are kept: no door lists them. Without the two notes beside them, and without the place that a write gives each.
#[cfg(feature = "ceg-under-test")]
async fn routes_kept(c: &CegBackend) -> Result<Vec<serde_json::Value>, crate::store::Error> {
    let mut kept = vec![];
    let keys = c.for_tests().fact_keys("ROUTES").await?;
    for key in keys.into_iter().filter(|k| k.len() > 1) {
        let route = c.for_tests().fact("ROUTES", &key).await?;
        let mut route: serde_json::Value =
            serde_json::from_slice(&route.unwrap_or_default()).expect("a route");
        for of_the_write in ["admitted_at", "number"] {
            let had = route.as_object_mut().expect("a route").remove(of_the_write);
            assert!(had.is_some(), "{of_the_write}");
        }
        kept.push(route);
    }
    Ok(kept)
}

#[cfg(feature = "ceg-under-test")]
#[test]
fn routes_and_their_prune() {
    let route = |name, key: &'static str, day: i64, epoch: i64| {
        step(name, move |c| {
            let destination = TransportDestination {
                occurrence_key_id: key.into(),
                transport_kind: "reticulum".into(),
                destination: format!("{key}-{epoch}"),
                asserted_at: at(day),
                last_seen_at: Some(at(day)),
                transport_ed25519_pubkey_base64: None,
                transport_x25519_pubkey_base64: None,
                binding_provenance: BindingProvenance::Rooted,
                epoch: epoch as u64,
                retired_at: None,
            };
            say(c.store_planned_destination(PlannedDestination {
                destination: &destination,
                epoch_i64: epoch,
            }))
        })
    };
    holds(&Sequence {
        name: "routes",
        steps: vec![
            route("a", "a", 1, 1),
            route("b", "b", 2, 1),
            route("a goes elsewhere", "a", 3, 2),
            route("c", "c", 1, 1),
            step("prune", |c| {
                say(c.prune_transport_destinations_not_seen_since(at(2), 9))
            }),
        ],
        reads: |c| vec![say(routes_kept(c))],
    });
}

// ---- statements

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn row(n: u64, words: &str, names: Option<(&str, RowId)>) -> AdmittedRow {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x54; 32], &[1; 32]);
    let mut p = vec![
        (t("asserted_at"), Value::Uint(1_000 + n)),
        (t("words"), t(words)),
    ];
    if let Some((role, id)) = names {
        p.push((t("refs"), Value::Map(vec![(t(role), row_ref(&id.0))])));
    }
    let family = ciris_verify_core::namespace_match::family_id("chat:general");
    let iss = "urn:ietf:params:oauth:ckt:sha-256:me";
    let bytes = sign_row_statement(&key, iss, "S", "scores", &family, &Value::Map(p), vec![]);
    decode_statement(&bytes.unwrap()).unwrap()
}

fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![n; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// The same statement with receipts of these numbers.
fn received(row: &AdmittedRow, receipts: &[u8]) -> AdmittedRow {
    let receipts: Vec<_> = receipts.iter().map(|n| receipt(*n)).collect();
    AdmittedRow {
        bytes: with_receipts(&row.bytes, &receipts).unwrap(),
        ..row.clone()
    }
}

const BUNDLE: &str = "ceg-genesis-bundle/2";

fn voice(object: u8, n: u8) -> HeldObject {
    let protected = cde::encode(&Value::Map(vec![(Value::int(16), t(BUNDLE))]));
    let parts = vec![
        Value::Bytes(protected),
        Value::Map(vec![]),
        Value::Bytes(cde::encode(&Value::Map(vec![(
            t("n"),
            Value::Uint(n.into()),
        )]))),
        Value::Bytes(vec![0; 64]),
    ];
    HeldObject {
        object_id: RowId([object; 32]),
        statement_id: [n; 32],
        typ: BUNDLE.into(),
        kid: [n; 32],
        iss: "me".into(),
        bytes: cde::encode(&Value::Tag(18, Box::new(Value::Array(parts)))),
    }
}

/// The reads of held statements: the feed, the ids, the kinds, and what names a row.
fn statement_reads(c: &CegBackend) -> Vec<Result<String, String>> {
    let first = row(1, "one", None);
    vec![
        say(c.edition2_statements_since(None, 99)),
        say(c.edition2_statement_ids_since(None, 99)),
        say(c.edition2_rows_of_family("chat:general")),
        say(c.edition2_objects(BUNDLE)),
        say(c.edition2_voices(&first.row_id)),
        say(c.edition2_voices(&RowId([40; 32]))),
        say(c.edition2_rows_naming(&first.row_id, "target")),
        say(c.edition2_first_held_each(&first.row_id)),
        say(c.edition2_statement(&first.statement_id)),
    ]
}

fn put(name: &'static str, row: AdmittedRow) -> Step {
    step(name, move |c| say(c.put_edition2_statement(&row)))
}

#[test]
fn statements_and_receipts() {
    let one = row(1, "one", None);
    holds(&Sequence {
        name: "statements and receipts",
        steps: vec![
            put("a statement", one.clone()),
            put(
                "one that names it",
                row(2, "two", Some(("target", one.row_id))),
            ),
            put("receipts for the first", received(&one, &[1, 2])),
            put("another receipt", received(&one, &[3])).leaves(&["fact RECEIPTS "]),
        ],
        reads: statement_reads,
    });
}

#[test]
fn a_genesis_that_drops_voices() {
    let (one, two) = (row(1, "one", None), row(2, "two", None));
    let write = |rows: Vec<AdmittedRow>, objects: Vec<HeldObject>, out: &[u8]| GenesisWrite {
        rows,
        objects,
        drop_voices: out.iter().map(|n| [*n; 32]).collect(),
        ..GenesisWrite::default()
    };
    let first = write(
        vec![one.clone()],
        vec![voice(40, 1), voice(40, 2), voice(41, 3)],
        &[],
    );
    // a new row, a new voice, and a receipt for a row that is held
    let second = write(
        vec![received(&one, &[5]), two.clone()],
        vec![voice(42, 4)],
        &[1, 3],
    );
    let is = |line: &str, ids: &[String]| {
        ids.iter()
            .any(|id| line.starts_with(&format!("statement {id}")))
    };
    let (gone, new) = (
        [hx(1), hx(3)].to_vec(),
        [hx(4), hex::encode(two.statement_id)].to_vec(),
    );
    let (all_gone, both) = (gone.clone(), [gone.clone(), new].concat());
    holds(&Sequence {
        name: "a genesis that drops voices",
        steps: vec![
            step("a genesis", move |c| say(c.put_edition2_genesis(&first))),
            step("one that drops two voices", move |c| {
                say(c.put_edition2_genesis(&second))
            })
            .between("the first voice dropped", move |l| is(l, &gone[..1]))
            .between("both dropped, nothing put", move |l| is(l, &all_gone))
            .between("dropped and put, without the receipt", move |l| {
                is(l, &both)
            })
            // the receipt comes after the others then
            .may_be_later()
            .leaves(&["fact RECEIPTS ", "statement 0404"]),
        ],
        reads: statement_reads,
    });
}

// ---- dropping, tombstones, purge

fn header(n: u8, records: u64) -> PurgeExecution {
    PurgeExecution {
        notice_id: hx(n),
        selection_digest: hx(0xd0),
        claimant_key_id: "claimant".into(),
        legal_basis: "a basis".into(),
        record_count: records,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: "node".into(),
        origin: "local".into(),
        executed_at: at(1),
        admitted_at: at(1),
        finalized_at: None,
    }
}

fn tomb(n: u8, ordinal: u64, plane: PurgePlane, record: &str) -> PurgeTombstone {
    PurgeTombstone {
        notice_id: hx(n),
        ordinal,
        plane,
        record_ref: record.into(),
        derived_from: None,
    }
}

const SECRET: &str = "the-words-that-have-to-go";

fn drop_reads(c: &CegBackend) -> Vec<Result<String, String>> {
    let secret = row(3, SECRET, None);
    let id = secret.row_id.hex();
    let mut said = statement_reads(c);
    said.extend([
        say(c.edition2_voices(&secret.row_id)),
        say(c.edition2_rows_naming(&secret.row_id, "target")),
        say(c.purge_row_stub(&id)),
        say(c.fold_state(&secret.row_id)),
        say(c.purge_execution(&hx(9))),
        say(c.purge_tombstones_of(&hx(9))),
        say(c.purge_tombstoned("attestation", &id)),
        say(c.purge_tombstone_notices("blob", "b")),
        say(c.list_purge_executions_since(None, 9)),
    ]);
    said
}

/// What the first `change` of a drop does.
fn stub_and_fold(line: &str) -> bool {
    line.starts_with("fact ROW_STUBS ") || line.starts_with("fact FOLD ")
}

#[test]
fn a_withdrawn_row_is_dropped() {
    let secret = row(3, SECRET, None);
    let names = row(4, "it goes", Some(("target", secret.row_id)));
    let (id, by) = (secret.row_id, names.row_id);
    let record = FoldRecord {
        row_id: id,
        ..fold(0, Some("waits"))
    };
    holds(&Sequence {
        name: "a withdrawn row is dropped",
        steps: vec![
            put("the row", secret.clone()),
            put("its receipt", received(&secret, &[0xE7])),
            step("its fold record", move |c| say(c.put_fold_record(&record))),
            put("the withdrawal", names),
            step("drop", move |c| {
                say(c.drop_erased_row(&id, &by, "{\"a\":\"stub\"}"))
            })
            .between("the stub is there, and the row still held", stub_and_fold)
            .leaves(&["fact ROW_STUBS "])
            .takes(&["fact FOLD ", "fact RECEIPTS "])
            .gone(SECRET.as_bytes())
            .gone(&[0xE7; 64]),
            put("another row", row(5, "after it", None)),
            // without the receipt it had
            put("the row again", secret).takes(&["fact RECEIPTS "]),
        ],
        reads: drop_reads,
    });
}

/// A row that waits and is dropped. A cut behind its note is finished by the open, so there is no state between.
#[test]
fn a_row_that_waits_is_dropped() {
    let secret = row(3, SECRET, None);
    let id = secret.row_id;
    let record = |held| FoldRecord {
        row_id: id,
        ..fold(0, held)
    };
    let (waits, waits_again) = (record(Some("waits")), record(Some("waits")));
    holds(&Sequence {
        name: "a row that waits is dropped",
        steps: vec![
            put("the row", secret.clone()),
            put("its receipt", received(&secret, &[0xE7])),
            step("its fold record", move |c| say(c.put_fold_record(&waits))),
            step("drop", move |c| say(c.drop_held_row(&id)))
                .takes(&["fact FOLD ", "fact RECEIPTS ", "fact ROWS_DROPPING "])
                .gone(SECRET.as_bytes())
                .gone(&[0xE7; 64]),
            put("it comes again", secret),
            step("and waits again", move |c| {
                say(c.put_fold_record(&waits_again))
            })
            .leaves(&["fact FOLD "]),
        ],
        reads: drop_reads,
    });
}

/// Notes that stayed though their rows were not dropped: of a row that came again since, and of one that concluded. The open
/// takes the notes away and leaves the rows, also where that open is cut.
#[test]
fn an_old_note_drops_no_row() {
    let (one, two) = (row(1, "one", None), row(2, "two", None));
    let waits = FoldRecord {
        row_id: one.row_id,
        ..fold(0, Some("waits"))
    };
    let concluded = FoldRecord {
        row_id: two.row_id,
        ..fold(0, None)
    };
    let (first, second) = (one.row_id, two.row_id);
    holds(&Sequence {
        name: "an old note drops no row",
        steps: vec![
            put("one", one),
            put("two", two),
            step("one waits", move |c| say(c.put_fold_record(&waits))),
            step("two is concluded", move |c| {
                say(c.put_fold_record(&concluded))
            }),
            // one has other voices than its note says; two has those, and waits no more
            step("their old notes, and a row more", move |c| {
                let notes = c.store("test", move |store| {
                    let numbers = |row: &RowId| -> ceg_store::Result<Vec<u64>> {
                        Ok(store.voices(&row.0)?.iter().map(|v| v.number).collect())
                    };
                    let mut batch = super::super::blobs::facts::Batch::default();
                    let others: Vec<u64> = numbers(&first)?.iter().map(|n| n + 100).collect();
                    for (row, left) in [(first, others), (second, numbers(&second)?)] {
                        let left = serde_json::to_vec(&left).unwrap();
                        batch.put(spaces::ROWS_DROPPING, row.0.to_vec(), left);
                    }
                    Ok::<_, super::super::Failed<crate::store::Error>>(batch.write(store)?)
                });
                say(notes)?;
                say(c.removal_ack_put(&RowId([9; 32]), 1))
            })
            .takes(&["fact ROWS_DROPPING "])
            .leaves(&["fact FOLD ", "statement "]),
        ],
        reads: statement_reads,
    });
}

#[test]
fn a_purged_row_is_dropped() {
    let secret = row(3, SECRET, None);
    let (id, record) = (secret.row_id, secret.row_id.hex());
    let tombs = [
        tomb(9, 0, PurgePlane::Attestation, &record),
        tomb(9, 1, PurgePlane::Blob, "b"),
    ];
    holds(&Sequence {
        name: "a purged row is dropped",
        steps: vec![
            put("the row", secret.clone()),
            put("its receipt", received(&secret, &[0xE7])),
            step("tombstones", move |c| {
                say(c.purge_put_execution(&header(9, 2), &tombs))
            })
            .leaves(&[
                "fact PURGE_NOTICES ",
                "fact PURGE_ORDER ",
                "fact TOMBSTONES ",
                "fact TOMBSTONED ",
            ]),
            step("drop", move |c| {
                let stub = Some("{\"a\":\"stub\"}");
                say(c.purge_drop_tombstoned_row(&id.0, "attestation", &record, &hx(9), stub))
            })
            .between("the stub is there, and the row still held", stub_and_fold)
            .leaves(&["fact ROW_STUBS ", "fact TOMBSTONED "])
            .takes(&["fact RECEIPTS "])
            .gone(SECRET.as_bytes())
            .gone(&[0xE7; 64]),
            step("final", |c| say(c.purge_mark_finalized(&hx(9), at(5)))),
            step("an erasure's header", |c| {
                let one = [tomb(8, 0, PurgePlane::Blob, "b")];
                say(c.put_erasure_execution(&header(8, 1), &one))
            }),
        ],
        reads: drop_reads,
    });
}

// ---- bytes

fn floor() -> TombstoneFloor {
    TombstoneFloor::new(true, ReversedTakedowns::default())
}

/// Longer than a sector, so that a piece can be torn.
fn body(n: u8) -> Vec<u8> {
    format!("BYTES-OF-{n} ").repeat(120).into_bytes()
}

fn blob(n: u8) -> PlannedBlob {
    let bytes = body(n);
    PlannedBlob {
        row: PlannedBlobRow {
            sha256: sha(&bytes),
            storage_kind: "inline".into(),
            external_ref: None,
            size_bytes: bytes.len() as i64,
            bytes_inline: Some(bytes),
            media_type: Some("text/plain".into()),
            cohort_scope: "community".into(),
            tier: "community_dek".into(),
            author_key_id: Some("author".into()),
            group_key_id: Some("group".into()),
        },
        associate: true,
        binding: Some(EpochBinding {
            community_key_id: "a-room".into(),
            minter_key_id: "minter".into(),
            epoch: 1,
        }),
        tombstones: floor(),
        door: "put_blob",
    }
}

fn manifest() -> ChunkManifest {
    let chunks: Vec<_> = [1, 2]
        .map(|n| ChunkRef {
            sha: sha(&body(n)),
            size: body(n).len() as u32,
            seq: None,
            epoch: None,
        })
        .to_vec();
    ChunkManifest {
        v: 1,
        total_size: chunks.iter().map(|c| u64::from(c.size)).sum(),
        chunks,
        chunk_tier: None,
        stream_id: None,
    }
}

fn manifest_sha() -> [u8; 32] {
    sha(&manifest().to_jcs_bytes())
}

fn blob_reads(c: &CegBackend) -> Vec<Result<String, String>> {
    let mut said = vec![];
    for sha in [sha(&body(1)), sha(&body(2)), sha(&body(3)), manifest_sha()] {
        said.extend([
            say(c.has_blob(&sha)),
            say(c.get_blob(&sha)),
            say(c.blob_head(&sha)),
            say(c.blob_provenance(&sha)),
            say(c.blob_received_under(&sha)),
            say(c.dag_manifests_of_chunk(&sha)),
            say(c.chunk_manifest(&sha)),
            say(c.holds_blob(&sha)),
            say(c.streams_of_manifest(&sha)),
            say(c.stream_positions_of_chunk(&sha)),
            say(c.list_at_rest_grant_recipients(&sha)),
        ]);
    }
    said.extend([
        say(c.stream_chunks("stream")),
        say(c.stream_manifests("stream")),
        say(c.stream_producer("stream")),
        say(async {
            let head = c.latest_stream_sth("stream").await;
            head.map(|h| h.map(|h| (h.tree_size, h.root_hash)))
        }),
        say(c.list_disclosure_seals()),
        say(async {
            let all = c.tree_cache_entries().await;
            all.map(|a| {
                a.iter()
                    .map(|e| (e.sha256, e.last_served_min))
                    .collect::<Vec<_>>()
            })
        }),
    ]);
    said
}

fn delete(name: &'static str, sha: [u8; 32]) -> Step {
    step(name, move |c| say(c.delete_blob(&sha)))
}

const BLOB: &[&str] = &[
    "fact BLOB ",
    "fact BLOB_ROOM ",
    "fact BLOB_EPOCH ",
    "fact BLOBS_RECEIVED ",
    "piece ",
];
const BLOB_HERE: &[&str] = &[
    "fact BLOB ",
    "fact BLOB_ROOM ",
    "fact BLOB_EPOCH ",
    "piece ",
];

#[test]
fn a_blob_is_written_and_deleted() {
    let one = sha(&body(1));
    let write = |name, n| step(name, move |c| say(c.store_planned_blob(blob(n))));
    holds(&Sequence {
        name: "a blob is written and deleted",
        steps: vec![
            write("write", 1),
            step("received", move |c| {
                say(c.note_blob_received(&one, &RowId([5; 32])))
            }),
            delete("delete", one).gone(&body(1)).takes(BLOB),
            // it takes the note of the delete away
            write("write another", 2).leaves(BLOB_HERE),
            step("no statement states it", |c| {
                say(c.discard_trace_blob(&sha(&body(2))))
            })
            .gone(&body(2))
            .takes(BLOB),
            write("write a third", 3),
        ],
        reads: blob_reads,
    });
}

fn chunks(of: &[(u64, u8)]) -> PlannedChunkBatch {
    let rows = of
        .iter()
        .enumerate()
        .map(|(slot, (seq, n))| ChunkFloorRow {
            slot,
            seq: *seq,
            seq_i64: *seq as i64,
            plaintext_i64: 5,
            sha256: sha(&body(*n)),
            storage_kind: "inline",
            external_ref: None,
            size_bytes: body(*n).len() as i64,
            bytes_inline: Some(body(*n)),
        })
        .collect();
    PlannedChunkBatch {
        stream_id: "stream".into(),
        epoch_i64: 1,
        cohort_scope: "federation".into(),
        tier: "plaintext".into(),
        binding: None,
        bind_as_declared: true,
        claim: StreamClaim {
            community_key_id: None,
            owner_key_id: Some("owner".into()),
            stream_key: None,
        },
        tombstones: floor(),
        rows,
    }
}

#[test]
fn a_file_in_chunks() {
    let one = sha(&body(1));
    holds(&Sequence {
        name: "a file in chunks",
        steps: vec![
            step("two chunks", |c| {
                say(c.store_planned_chunk_batch(chunks(&[(0, 1), (1, 2)])))
            })
            .leaves(&[
                "fact STREAM ",
                "fact STREAM_CHUNK ",
                "fact STREAM_OF_CHUNK ",
                "fact STREAM_COUNT ",
                "piece ",
            ]),
            step("the manifest", |c| {
                let m = manifest();
                let (links, _) = crate::federation::blobs::manifest_chunk_links(&m);
                say(c.store_planned_dag(PlannedDag {
                    rows: vec![prepare_manifest_row(&m, 1 << 20).unwrap()],
                    held_chunks: vec![],
                    links,
                    link_stream: "stream".into(),
                    tombstones: floor(),
                }))
            })
            .leaves(&[
                "fact DAG_CHUNK ",
                "fact DAG_OF_CHUNK ",
                "fact DAG_OF_STREAM ",
            ]),
            step("the stream's head", |c| {
                let when = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
                let sth = ciris_verify_core::transparency::SignedTreeHead {
                    log_id: crate::federation::stream_sth::log_id_for_stream("stream"),
                    tree_size: 2,
                    root_hash: [3; 32],
                    timestamp: crate::verify::utc::to_verify(when).unwrap(),
                    signature: vec![7; 3373],
                    witness_signatures: vec![],
                };
                say(c.store_stream_sth(PlannedSth {
                    stream_id: "stream",
                    tree_size_i64: 2,
                    sth: &sth,
                    producer_key_id: "owner",
                    signature_blob: sth.signature.clone(),
                    witness_json: "[]".into(),
                }))
            }),
            delete("delete a chunk", one).gone(&body(1)),
            step("the chunk again", |c| {
                say(c.store_planned_chunk_batch(chunks(&[(0, 1)])))
            }),
        ],
        // while a chunk is missing the file cannot be read, so the file itself is not asked for
        reads: |c| {
            blob_reads(c)
                .into_iter()
                .map(|r| r.or_else(|e| Ok(format!("an error: {e}"))))
                .collect()
        },
    });
}

/// A root with children that are blobs of their own. No function writes one yet, but a delete takes them along.
#[test]
fn a_root_goes_with_its_children() {
    let (root, a, b) = (sha(&body(1)), sha(&body(2)), sha(&body(3)));
    let write = |name, n| step(name, move |c| say(c.store_planned_blob(blob(n))));
    holds(&Sequence {
        name: "a root goes with its children",
        steps: vec![
            write("the root", 1),
            write("a child", 2),
            write("another child", 3),
            step("they are its children", move |c| {
                say(c.store("test", move |store| {
                    let mut batch = super::super::blobs::facts::Batch::default();
                    for (n, child) in [a, b].iter().enumerate() {
                        let n = (n as u64).to_be_bytes();
                        let (down, up) =
                            ([&root[..], &n].concat(), [&child[..], &root, &n].concat());
                        batch.put(spaces::ROOT_CHILD, down, child.to_vec());
                        batch.put(spaces::CHILD_ROOT, up, vec![]);
                    }
                    Ok::<_, super::super::Failed<crate::store::Error>>(batch.write(store)?)
                }))
            }),
            delete("delete", root)
                .gone(&body(1))
                .gone(&body(2))
                .gone(&body(3))
                .takes(&["fact BLOB ", "fact BLOB_EPOCH ", "piece "]),
        ],
        reads: blob_reads,
    });
}

/// Bytes that a takedown names and no row has, which a "no" of `has_blob` takes away.
#[test]
fn bytes_that_a_takedown_names() {
    let one = sha(&body(1));
    holds(&Sequence {
        name: "bytes that a takedown names",
        steps: vec![
            step("write", |c| say(c.store_planned_blob(blob(1)))),
            step("the takedown", move |c| {
                let tomb = [tomb(9, 0, PurgePlane::Blob, &hex::encode(one))];
                say(c.put_erasure_execution(&header(9, 1), &tomb))
            }),
            step("the cache's delete", move |c| {
                say(c.tree_cache_delete_blob(&one))
            })
            .gone(&body(1)),
        ],
        reads: |c| {
            let one = sha(&body(1));
            vec![
                say(c.has_blob(&one)),
                say(c.get_blob(&one)),
                say(c.purge_tombstoned("blob", &hex::encode(one))),
            ]
        },
    });
}

#[test]
fn what_is_sealed_and_the_cache() {
    let one = sha(&body(1));
    let version = crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
    holds(&Sequence {
        name: "what is sealed, and the cache",
        steps: vec![
            step("the sealed bytes", |c| say(c.store_planned_blob(blob(1)))),
            step("a seal with its grant", move |c| {
                say(c.put_disclosure_seal(&[1; 32], &one, "row", "wrapped", "self"))
            })
            .leaves(&["fact SEAL ", "fact SEAL_AT ", "fact BLOB_GRANT "]),
            step("a grant", move |c| {
                say(c.put_at_rest_grant(&one, "p", version, "wrapped-first", "self"))
            }),
            step("another in its place", move |c| {
                say(c.replace_at_rest_grant(&one, "p", version, "w2", "family", Some("g")))
            })
            .gone(b"wrapped-first"),
            step("in the cache", move |c| {
                say(c.tree_cache_note(&one, "row", true, 9, 1))
            }),
            step("served", move |c| say(c.tree_cache_touch(&one, 5))),
            delete("delete", one).gone(&body(1)),
            step("out of the cache", move |c| say(c.tree_cache_forget(&one))),
        ],
        reads: |c| {
            let one = sha(&body(1));
            let mut said = blob_reads(c);
            said.push(say(c.get_at_rest_grant_row(&one, "p")));
            said.push(say(c.disclosure_seal_of(&[1; 32])));
            said
        },
    });
}

// ---- an agent's notes and its graph

#[test]
fn an_agents_notes() {
    use crate::ask::agent_record_notes::{
        AgentRecordNotes as _, Heard, Note, Origin, Seen, StoreMark, View, Writer,
    };
    fn mark() -> StoreMark {
        StoreMark::of_value(&Value::Bytes(vec![1; 8])).unwrap()
    }
    fn note(n: u8) -> Note {
        let by = Writer {
            key: "writer".into(),
            store: mark(),
        };
        let mut seen = Seen::default();
        seen.count_in(&by, u64::from(n));
        Note {
            row: RowId([n; 32]),
            name_key: [2; 32],
            name: Some("user/1".into()),
            by,
            seen,
            origin: None,
        }
    }
    let origin = Origin {
        since_ms: 5,
        store: mark(),
    };
    let feed = StatementCursor {
        admitted_us: 7,
        statement_id: [3; 32],
    };
    let version = crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
    let own = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
    holds(&Sequence {
        name: "an agent's notes",
        steps: vec![
            step("note", |c| say(c.agent_record_note("agent", &note(1)))),
            step("another", |c| say(c.agent_record_note("agent", &note(2)))),
            step("granted", |c| {
                say(c.agent_record_granted(&RowId([1; 32]), &[6; 32]))
            }),
            step("a view", |c| {
                let view = View {
                    shown: vec![RowId([1; 32])],
                    graph_version: 1,
                };
                say(c.set_agent_record_view("agent", &[2; 32], Some(&view)))
            }),
            step("forgotten beside", |c| {
                let view = View {
                    shown: vec![],
                    graph_version: View::FORGOTTEN_BESIDE,
                };
                say(c.set_agent_record_view("agent", &[2; 32], Some(&view)))
            }),
            step("where they began", move |c| {
                say(c.set_agent_record_origin("agent", &Heard { origin, at_us: 9 }))
            }),
            step("how far it read", move |c| {
                say(c.set_agent_record_feed("agent", &feed))
            }),
            step("a key", move |c| {
                say(c.put_at_rest_grant(&[8; 32], own, version, "w", "self"))
            }),
            step("gone, with its key", |c| {
                say(c.agent_record_gone(&RowId([1; 32]), Some(&[8; 32])))
            })
            .takes(&["fact BLOB_GRANT "]),
        ],
        reads: |c| {
            vec![
                say(c.agent_records_noted("agent")),
                say(c.agent_record_versions("agent", &[2; 32])),
                say(c.agent_record_writers("agent")),
                say(c.agent_record_view("agent", &[2; 32])),
                say(c.agent_records_forgotten_beside("agent")),
                say(c.agent_record_origin("agent")),
                say(c.agent_record_feed("agent")),
                say(c.list_at_rest_grant_recipients(&[8; 32])),
            ]
        },
    });
}

/// What this device draws for itself, once.
#[test]
fn the_devices_own_keys() {
    holds(&Sequence {
        name: "the device's own keys",
        steps: vec![
            step("the content master", |c| {
                now(c.load_or_init_content_master_row())
                    .map(drop)
                    .map_err(|e| format!("{e:?}"))?;
                Ok("drawn".into())
            })
            .leaves(&["fact CONTENT_MASTER "])
            .draws(),
            step("the pair that others wrap for", |c| {
                now(c.load_or_init_content_kem_identity())
                    .map(drop)
                    .map_err(|e| format!("{e:?}"))?;
                Ok("drawn".into())
            })
            .leaves(&["fact CONTENT_KEM "])
            .draws(),
        ],
        // a read of these would draw them
        reads: |_| vec![],
    });
}

#[cfg(feature = "cirisgraph")]
#[test]
fn an_agents_graph() {
    use crate::graph::{EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService as _};
    fn node(id: &str, words: &str) -> GraphNode {
        GraphNode {
            node_id: id.into(),
            scope: GraphScope::Local,
            node_type: "user".into(),
            attributes: serde_json::json!({ "words": words }),
            version: 1,
            updated_by: "agent".into(),
            updated_at: at(1),
            created_at: at(1),
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        }
    }
    let edge = |id: &str, from: &str, to: &str| GraphEdge {
        edge_id: id.into(),
        source_node_id: from.into(),
        target_node_id: to.into(),
        scope: GraphScope::Local,
        relationship: "KNOWS".into(),
        weight: None,
        attributes: serde_json::json!({ "words": format!("words-of-{id}") }),
        created_at: at(1),
    };
    let (one, two) = (edge("e1", "a", "b"), edge("e2", "b", "a"));
    holds(&Sequence {
        name: "an agent's graph",
        steps: vec![
            step("the content master", |c| {
                let key =
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5; 32]);
                now(c.seed_content_master("software", Some(key), String::new()));
                Ok("seeded".into())
            }),
            step("a node", |c| {
                say(c.upsert_node(node("a", "words-one"), 0, false))
            }),
            step("changed", |c| {
                say(c.upsert_node(node("a", "words-two"), 1, false))
            })
            .gone(b"words-one"),
            step("another node", |c| {
                say(c.upsert_node(node("b", "words-three"), 0, false))
            }),
            step("an edge", move |c| say(c.upsert_edge(one.clone(), false)))
                .leaves(&["fact GRAPH_EDGES ", "fact GRAPH_EDGES_AT "]),
            step("back", move |c| say(c.upsert_edge(two.clone(), false))),
            step("delete the node", |c| {
                say(c.delete_node("a", GraphScope::Local, true))
            })
            .takes(&["fact GRAPH_EDGES ", "fact GRAPH_EDGES_AT "])
            .gone(b"words-two")
            .gone(b"words-of-e1")
            .gone(b"words-of-e2"),
        ],
        reads: |c| {
            let mut said = vec![];
            // a read of the graph draws a content master where there is none
            let master = c.open.store.fact(spaces::CONTENT_MASTER, &[0]);
            if matches!(master, Ok(None)) {
                return said;
            }
            for id in ["a", "b"] {
                said.push(say(c.get_node(id, GraphScope::Local)));
                said.push(say(c.get_edges_for_node(
                    id,
                    GraphScope::Local,
                    EdgeDirection::Both,
                    None,
                )));
            }
            said
        },
    });
}
