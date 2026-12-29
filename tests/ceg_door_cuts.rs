//! The power goes while a door of `Engine` is under way, and while the engine starts (CIRISPersist#1389,
//! `design/ceg-store/step2/CUTS.md`). A door makes several calls of the backend, and each is a commit of its own.
//!
//! A door is run once on the simulated disk. Then, behind each operation on the files, the store is opened as a cut leaves
//! it. **The states between "before" and "after" are found by this and not written down beforehand**: each one is told by what of
//! the door has happened in it. On each the engine is started again, and the door is asked again.
#![cfg(all(feature = "ceg-under-test", feature = "test-anchor"))]

#[path = "common/door_cuts.rs"]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ceg_store::sim::SimFiles;
use ciris_persist::ask::chunks::{plan_file, PlannedFile};
use ciris_persist::ask::produce::{
    file_row, found_room, takedown_notice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use door_cuts::*;
use erase_scene::*;
use sha2::Digest as _;
use std::sync::Arc;

fn node(seed: u8) -> Start {
    Box::new(move |address| {
        Box::pin(async move {
            let engine = person(seed, &address).await.engine;
            // as a host does at each start: no key of a person is this node's
            engine
                .set_local_device_keys(Default::default())
                .await
                .expect("the sweep the keys start");
            engine
        })
    })
}

const RECORDS: [&str; 4] = [
    "holder-record-0.cose",
    "holder-record-1.cose",
    "holder-record-2.cose",
    "seat-record-0.cose",
];

const M: &str = "ceg::memory:";

#[tokio::test]
async fn words_arrive_and_are_withdrawn() {
    let a = person(0xF1, M).await;
    let (room, chat, head, _) = chat_in_room(&a, &a, "THE-WORDS", 13).await;
    let withdrawal = withdraw_chat(&a, &chat, &head).await;
    let (known, arrive, leave) = (
        puts(&[&a.record, &room]),
        puts(&[&chat]),
        puts(&[&withdrawal]),
    );
    cut(
        "a row with words arrives",
        &new_disk(),
        &node(0xF2),
        &[&known],
        &arrive,
        &[],
    )
    .await
    .is(
        &[
            "put_edition2_statement",
            "store_planned_blob",
            "note_blob_received",
        ],
        &[],
    );
    cut(
        "it is withdrawn",
        &new_disk(),
        &node(0xF2),
        &[&known, &arrive],
        &leave,
        &[],
    )
    .await
    .is(
        &[
            "put_edition2_statement",
            "put_erasure_execution",
            "delete_blob",
        ],
        &[],
    );
    cut(
        "the withdrawal is there first",
        &new_disk(),
        &node(0xF2),
        &[&known, &leave],
        &arrive,
        &[],
    )
    .await
    .is(
        &[
            "put_edition2_statement",
            "put_erasure_execution",
            "has_blob",
        ],
        &[],
    );
}

/// A file's row in a room, and the author's withdrawal of it.
async fn file(a: &Person, bytes: &[u8], chunked: bool) -> FileScene {
    let (room, _, head, founded) = chat_in_room(a, a, "the room", 14).await;
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)));
    let stream = format!("file-{}", hex::encode([9; 32]));
    let plan = plan_file(&stream, bytes, 20_000, None).expect("plan");
    let address = if chunked {
        FileAddress::Stream(&stream)
    } else {
        FileAddress::Digest(&digest)
    };
    let drafted =
        file_row(&a.pen, address, bytes.len() as u64, None, &body, &facts).expect("a file's row");
    let row = a.engine.sign_draft(&drafted.draft).await.expect("signed");
    let sth = a
        .engine
        .sign_stream_sth(&stream, &plan.leaves(), plan.chunks.len() as u64)
        .await
        .expect("a head");
    FileScene {
        known: puts(&[&a.record, &room, &row]),
        withdrawal: puts(&[&withdraw_chat(a, &row, &head).await]),
        id: RowId::of_statement(&row).expect("a row"),
        plan: Arc::new(plan),
        sth: Arc::new(sth),
    }
}

struct FileScene {
    known: Door,
    withdrawal: Door,
    id: RowId,
    plan: Arc<PlannedFile>,
    sth: Arc<ciris_verify_core::transparency::SignedTreeHead>,
}

#[tokio::test]
async fn a_file_comes_and_goes() {
    let a = person(0xF1, M).await;
    let bytes: Vec<u8> = b"THE-FILE ".iter().copied().cycle().take(30_000).collect();
    let f = file(&a, &bytes, false).await;
    let id = f.id;
    let put: Door = Box::new(move |e| {
        let bytes = bytes.clone();
        Box::pin(async move {
            format!("{:?}", e.put_file_bytes(&id, &bytes).await)
                .chars()
                .take(60)
                .collect()
        })
    });
    cut(
        "a file's bytes",
        &new_disk(),
        &node(0xF3),
        &[&f.known],
        &put,
        &[],
    )
    .await
    .is(&["store_planned_blob", "note_blob_received"], &[]);
    cut(
        "the file is withdrawn",
        &new_disk(),
        &node(0xF3),
        &[&f.known, &put],
        &f.withdrawal,
        &[],
    )
    .await
    .is(
        &[
            "put_edition2_statement",
            "delete_blob",
            "put_erasure_execution",
            "has_blob",
        ],
        &[],
    );
}

#[tokio::test]
async fn a_file_in_chunks_comes_and_goes() {
    let a = person(0xF1, M).await;
    let bytes: Vec<u8> = (0..15_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let f = file(&a, &bytes, true).await;
    let (id, plan, sth) = (f.id, f.plan.clone(), f.sth.clone());
    let manifest: Door = Box::new(move |e| {
        let (plan, sth) = (plan.clone(), sth.clone());
        Box::pin(async move {
            format!("{:?}", e.put_file_manifest(&id, &plan.manifest, &sth).await)
                .chars()
                .take(60)
                .collect()
        })
    });
    let plan = f.plan.clone();
    let chunks: Door = Box::new(move |e| {
        let plan = plan.clone();
        Box::pin(async move {
            let mut said = String::new();
            for (n, c) in plan.chunks.iter().enumerate() {
                said += &format!(
                    "{:?} ",
                    e.put_file_chunk(&id, n as u64, c).await.map(|_| ())
                );
            }
            said
        })
    });
    cut(
        "a file's manifest",
        &new_disk(),
        &node(0xF3),
        &[&f.known],
        &manifest,
        &[],
    )
    .await
    .is(&["store_stream_sth", "store_planned_dag"], &[]);
    cut(
        "its chunks",
        &new_disk(),
        &node(0xF3),
        &[&f.known, &manifest],
        &chunks,
        &[],
    )
    .await
    .is(
        &[
            "store_planned_chunk_batch",
            "store_planned_chunk_batch",
            "store_planned_chunk_batch",
        ],
        &[],
    );
    cut(
        "the chunked file is withdrawn",
        &new_disk(),
        &node(0xF3),
        &[&f.known, &manifest, &chunks],
        &f.withdrawal,
        &[],
    )
    .await
    .is(
        &[
            "put_edition2_statement",
            "delete_blob",
            "delete_blob",
            "delete_blob",
            "delete_blob",
            "put_erasure_execution",
            "has_blob",
        ],
        &[],
    );
}

#[tokio::test]
async fn a_node_names_its_own_key() {
    let door: Door = Box::new(|e| {
        Box::pin(async move {
            format!(
                "{:?}",
                e.register_self_federation_key("node", None, None).await
            )
            .chars()
            .take(60)
            .collect()
        })
    });
    cut(
        "a node registers its key",
        &new_disk(),
        &node(0xF4),
        &[],
        &door,
        &[],
    )
    .await
    .is(
        &["put_edition2_statement", "upsert_edition2_key_projection"],
        &[],
    );
    let door: Door = Box::new(|e| {
        Box::pin(async move {
            format!(
                "{:?}",
                e.local_identity_aggregate(None, None).await.map(|_| ())
            )
        })
    });
    cut(
        "a node's content keys",
        &new_disk(),
        &node(0xF4),
        &[],
        &door,
        &[],
    )
    .await
    .is(
        &[
            "load_or_init_content_master_row",
            "load_or_init_content_kem_identity",
        ],
        &[],
    );
}

/// The key's record, and its end, as they come from another node.
#[tokio::test]
async fn a_keys_record_and_its_end_arrive() {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let a = person(0xF1, M).await;
    let end = revoke_key(
        &a.pen,
        &KeyRevocation {
            revoked_key: &a.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 5000,
        },
    )
    .expect("a revocation");
    let end = a.engine.sign_draft(&end).await.expect("signed");
    let (record, end) = (puts(&[&a.record]), puts(&[&end]));
    cut(
        "a key's record arrives",
        &new_disk(),
        &node(0xF2),
        &[],
        &record,
        &[],
    )
    .await
    .is(
        &["put_edition2_statement", "upsert_edition2_key_projection"],
        &[],
    );
    cut(
        "the key's end arrives",
        &new_disk(),
        &node(0xF2),
        &[&record],
        &end,
        &[],
    )
    .await
    .is(
        &["put_edition2_statement", "upsert_edition2_key_projection"],
        &[],
    );
}

fn package(name: &str) -> Vec<u8> {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let folder = folder.join("tests/vectors/genesis/humanity-accord-v1/package");
    std::fs::read(folder.join(name)).expect(name)
}

/// The first bundle, two voices short and then whole.
#[tokio::test]
async fn a_genesis_comes_in_two_parts() {
    use ciris_persist::federation::edition2::genesis::Anchor;
    let id = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
    let anchor = Anchor::ObjectId(hex::decode(id).unwrap().try_into().unwrap());
    let rows: Vec<Vec<u8>> = RECORDS
        .iter()
        .chain(&["seat-binding-0.cose"])
        .map(|f| package(f))
        .collect();
    let known = puts(&rows.iter().collect::<Vec<_>>());
    let offer = |n: usize| -> Door {
        let voices: Vec<Vec<u8>> = (0..n)
            .map(|n| package(&format!("voice-{n}.cose")))
            .collect();
        let anchor = anchor.clone();
        Box::new(move |e| {
            let (voices, anchor) = (voices.clone(), anchor.clone());
            Box::pin(async move {
                let said = e.put_genesis_bundle(&voices, Some(&anchor)).await;
                let said = said.map(|a| a.placed.len());
                let valid = e.genesis_in_force().await.expect("read").valid.len();
                format!("{said:?}, in force {valid}")
                    .chars()
                    .take(90)
                    .collect()
            })
        })
    };
    let (short, whole) = (offer(2), offer(3));
    cut(
        "a bundle short of its count",
        &new_disk(),
        &node(0xF5),
        &[&known],
        &short,
        &[],
    )
    .await
    .is(&["put_fold_record", "put_edition2_genesis"], &[]);
    cut(
        "the bundle is made whole",
        &new_disk(),
        &node(0xF5),
        &[&known, &short],
        &whole,
        &[],
    )
    .await
    .is(&["put_edition2_genesis", "put_fold_record"], &[]);
}

/// The duty holder's notice, carried out and closed.
#[tokio::test]
async fn a_takedown() {
    let a = person(0xF1, M).await;
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a room",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[("moderate", &[&a.pen.iss]), ("takedown", &[&a.pen.iss])],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a room");
    let room = a.engine.sign_draft(&founded.draft).await.expect("signed");
    let head = RowId::of_statement(&room).expect("a row").0;
    let bytes: Vec<u8> = b"THE-FILE ".iter().copied().cycle().take(20_000).collect();
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let drafted = file_row(
        &a.pen,
        FileAddress::Digest(&digest),
        bytes.len() as u64,
        None,
        &body,
        &facts,
    );
    let row = a
        .engine
        .sign_draft(&drafted.expect("a file's row").draft)
        .await
        .expect("signed");
    let id = RowId::of_statement(&row).expect("a row");
    let me = a.pen.iss.as_str();
    let notice = takedown_notice(
        &a.pen,
        &TakedownNotice {
            legal_basis: "court_order",
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            content_row: &id.0,
            content_sha256: &sha,
            content_holders: &[me],
            claimant: me,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "it has to go",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 3000,
        },
    )
    .expect("a notice");
    let notice = a.engine.sign_draft(&notice).await.expect("signed");
    let act = RowId::of_statement(&notice).expect("a row");
    // the bytes come before the notice: a held notice refuses them
    let (known, told) = (puts(&[&a.record, &room, &row]), puts(&[&notice]));
    let put: Door = Box::new(move |e| {
        let bytes = bytes.clone();
        Box::pin(async move { format!("{:?}", e.put_file_bytes(&id, &bytes).await.map(|_| ())) })
    });
    let carry_out: Door = Box::new(move |e| {
        Box::pin(async move {
            format!("{:?}", e.takedown_tombstone(&act).await)
                .chars()
                .take(90)
                .collect()
        })
    });
    let sweep: Door = Box::new(move |e| {
        Box::pin(async move {
            format!("{:?}", e.takedown_sweep().await)
                .chars()
                .take(90)
                .collect()
        })
    });
    let close: Door = Box::new(move |e| {
        Box::pin(async move {
            format!("{:?}", e.purge_finalize(&act.hex()).await)
                .chars()
                .take(120)
                .collect()
        })
    });
    cut(
        "a takedown",
        &new_disk(),
        &node(0xF6),
        &[&known, &put, &told],
        &carry_out,
        &[("closing it", &close), ("the sweep", &sweep)],
    )
    .await
    .is(
        &[
            "purge_put_execution",
            "has_blob",
            "delete_blob",
            "has_blob",
            "has_blob",
            "purge_mark_finalized",
        ],
        &[],
    );
    cut(
        "a takedown by the sweep",
        &new_disk(),
        &node(0xF6),
        &[&known, &put, &told],
        &sweep,
        &[("closing it", &close)],
    )
    .await
    .is(
        &[
            "purge_put_execution",
            "has_blob",
            "delete_blob",
            "has_blob",
            "has_blob",
            "purge_mark_finalized",
        ],
        &[],
    );
}

/// The author's own device keeps its copy, and then the person says "delete".
#[tokio::test]
async fn an_own_copy_is_deleted() {
    use ciris_persist::ask::own_copy::Answer;
    let a = person(0xF1, M).await;
    let (room, chat, head, _) = chat_in_room(&a, &a, "THE-WORDS", 13).await;
    let row = RowId::of_statement(&chat).expect("a row");
    let withdrawal = withdraw_chat(&a, &chat, &head).await;
    let me = a.pen.iss.clone();
    let phone: Start = Box::new(move |address| {
        let me = me.clone();
        Box::pin(async move {
            let engine = person(0xF7, &address).await.engine;
            engine
                .set_local_device_keys([me].into())
                .await
                .expect("the sweep the keys start");
            engine
        })
    });
    let known = puts(&[&a.record, &room, &chat]);
    let withdraw = puts(&[&withdrawal]);
    let delete: Door = Box::new(move |e| {
        Box::pin(async move {
            format!("{:?}", e.own_copy_answer(&[row], Answer::Delete).await)
                .chars()
                .take(90)
                .collect()
        })
    });
    cut(
        "one's own row is withdrawn",
        &new_disk(),
        &phone,
        &[&known],
        &withdraw,
        &[],
    )
    .await
    .is(&["put_edition2_statement", "put_erasure_execution"], &[]);
    cut(
        "one's own copy is deleted",
        &new_disk(),
        &phone,
        &[&known, &withdraw],
        &delete,
        &[],
    )
    .await
    .is(
        &[
            "put_erasure_execution",
            "put_erasure_execution",
            "delete_blob",
        ],
        &[],
    );
}

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x63; 32]),
        "ceg-door-cuts".into(),
        None,
        None,
    ))
}

async fn start(files: &SimFiles) -> Engine {
    let name = Named::new(files);
    Engine::with_signer(signer(), &name.address())
        .await
        .expect("the engine starts")
}

/// The first start of a node imports the genesis that is built in.
#[tokio::test]
async fn the_first_start() {
    let files = SimFiles::new().deletes_are_safe();
    let engine = start(&files).await;
    let after = everything(&engine);
    let operations = files.operations() as usize;
    println!("after: {:?}", counted(&after));
    let in_force = |e: &Engine| {
        let d = e.federation_directory();
        async move {
            let g =
                ciris_persist::federation::edition2::genesis::genesis_in_force(d.as_ref()).await;
            format!("{:?}", g.map(|g| g.valid.len()))
        }
    };
    let whole = in_force(&engine).await;
    println!("in force: {whole}");
    for s in states(&files, 0..=operations).await {
        let again = SimFiles::from_disk(s.disk.clone(), true);
        let e = start(&again).await;
        let now = everything(&e);
        println!(
            "from {} ({} disks): {} | started again: {} | in force {}",
            s.first,
            s.disks,
            done(&vec![], &s.look),
            if counted(&now) == counted(&after) {
                "whole".into()
            } else {
                done(&after, &now)
            },
            in_force(&e).await,
        );
    }
}
