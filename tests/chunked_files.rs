//! v62.0.3 (CIRISPersist#1283) — a large file's chunks, on BOTH backends.
//!
//! (1) A file over 16,384 bytes, cut into chunks ([`plan_file`]), is kept
//!     manifest first, then chunk by chunk, each checked against the
//!     manifest the file row's stream names; it reads back byte-identical,
//!     whole and by chunk. A chunk that is not the manifest's at its position
//!     is refused; a chunk before its manifest is a wait.
//! (2) The Kernel's blob gates over a chunk of the stream: no receipt is
//!     `own_receipt_pending`; the holder's own `here` makes it `go` to a room
//!     member; a stranger's node gets no `go`; a blob that is not the
//!     stream's has no file row.
//! (3) An admitted withdrawal of the file row cuts the manifest and every
//!     chunk; a chunk offered again is refused.
//! (4) A private room's file: its chunks are sealed at rest (STREAM nonce,
//!     stream-epoch DEK), their digests are the manifest's, and they open to
//!     the file; under another key, or moved, they do not.
//! (5) The inline verbs Edge pins keep their answers (an inline file put,
//!     held, got, served to a member), and a chunked file stays
//!     `ChunkedNotServed` / `Undecided` through them.
//!
//! SQLite runs in memory; Postgres on `CIRIS_PERSIST_TEST_PG_URL`, skipped
//! (printed) without it.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{self, MayServe, PutOutcome};
use ciris_persist::ask::chunks::{open_chunk, plan_file, ChunkOutcome, ManifestOutcome, StreamKey};
use ciris_persist::ask::produce::{
    content_withdraw, file_row, found_room, further_voice, ContentFacts, FileAddress, FileBody,
    Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "chunked-files").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("chunked-files-{seed}"),
        Some(Arc::new(mldsa)),
        Some("chunked-files".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

fn link(to: &str, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

/// A `file-` stream id as CC 5.3.3.8 mints it: SHA-256 of
/// `ciris:file-stream:v1`, the producer's length (u16 BE), the producer and a
/// 32-byte nonce.
fn stream_id(producer: &str, nonce: &[u8; 32]) -> String {
    let mut h = sha2::Sha256::new();
    h.update(b"ciris:file-stream:v1");
    h.update((producer.len() as u16).to_be_bytes());
    h.update(producer.as_bytes());
    h.update(nonce);
    format!("file-{}", hex::encode(h.finalize()))
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

async fn run(dsn: &str, base: u64) {
    let a = person(0xC1, dsn).await;
    let b = person(0xC2, dsn).await;
    let x = person(0xC3, dsn).await;
    let e = &a.engine;
    for p in [&a, &b, &x] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha(&base.to_be_bytes());
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chunks",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &founded.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = RowId::of_statement(&fa).unwrap().0;
    e.put_edition2_statement(&fa, None).await.expect("fa");
    e.put_edition2_statement(&fb, None).await.expect("fb");
    let facts = |at: u64| ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "big.bin",
        codec: None,
    };
    let dir = e.federation_directory();
    let dir = dir.as_ref();

    // ── (1) put chunk by chunk, read back ──
    let big: Vec<u8> = format!("chunked file {base} ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(45_000)
        .collect();
    let sid = stream_id(&a.pen.iss, &sha(&(base ^ 1).to_be_bytes()));
    let plan = plan_file(&sid, &big, 10_000, None).expect("plan");
    assert_eq!(plan.chunks.len(), 5);
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Stream(&sid),
            big.len() as u64,
            None,
            &body,
            &facts(base + 1000),
            &[],
        )
        .unwrap(),
    )
    .await;
    let file = RowId::of_statement(&fr).unwrap();
    e.put_edition2_statement(&fr, None).await.expect("file row");

    assert_eq!(
        e.put_file_chunk(&file, 0, &plan.chunks[0]).await.unwrap(),
        ChunkOutcome::NoManifest,
        "a chunk before its manifest waits"
    );
    // A manifest that is not the row's (another size) is refused.
    let other = plan_file(&sid, &big[..30_000], 10_000, None).unwrap();
    assert!(matches!(
        e.put_file_manifest(&file, &other.manifest).await.unwrap(),
        ManifestOutcome::NotTheManifest(_)
    ));
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest).await.unwrap(),
        ManifestOutcome::Stored(plan.manifest_sha256)
    );
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest).await.unwrap(),
        ManifestOutcome::AlreadyHeld(plan.manifest_sha256)
    );
    assert_eq!(
        e.put_file_chunk(&file, 1, &plan.chunks[2]).await.unwrap(),
        ChunkOutcome::NotTheChunk,
        "a chunk that is not the manifest's at its position is refused"
    );
    let mut forged = plan.chunks[1].clone();
    forged[0] ^= 0xFF;
    assert_eq!(
        e.put_file_chunk(&file, 1, &forged).await.unwrap(),
        ChunkOutcome::NotTheChunk
    );
    assert_eq!(
        e.put_file_chunk(&file, 99, &plan.chunks[0]).await.unwrap(),
        ChunkOutcome::NotInManifest
    );
    assert_eq!(
        e.read_file(&file, &[]).await.unwrap(),
        None,
        "not whole yet"
    );
    // Any order.
    for i in [3usize, 0, 4, 1, 2] {
        assert_eq!(
            e.put_file_chunk(&file, i as u64, &plan.chunks[i])
                .await
                .unwrap(),
            ChunkOutcome::Stored(sha(&plan.chunks[i]))
        );
    }
    assert_eq!(
        e.put_file_chunk(&file, 2, &plan.chunks[2]).await.unwrap(),
        ChunkOutcome::AlreadyHeld(sha(&plan.chunks[2]))
    );
    let held = e.file_holdings(&file).await.unwrap().unwrap();
    assert!(held.whole() && held.missing().is_empty());
    assert_eq!(held.stream_id, sid);
    assert_eq!(
        e.read_file(&file, &[]).await.unwrap().as_deref(),
        Some(&big[..]),
        "the file reads back byte-identical"
    );
    assert_eq!(
        e.file_chunk(&file, 2).await.unwrap().as_deref(),
        Some(&plan.chunks[2][..])
    );
    assert_eq!(
        e.file_manifest(&file).await.unwrap().unwrap().bytes,
        plan.manifest
    );

    // ── (5) the inline verbs keep their answers; a chunked file is not
    //    served through them ──
    assert_eq!(
        e.put_file_bytes(&file, &big).await.unwrap(),
        PutOutcome::ChunkedNotServed
    );
    assert!(matches!(
        blobs::may_serve(dir, &b.pen.iss, &file, &sha(&plan.chunks[0]))
            .await
            .unwrap(),
        MayServe::Undecided(_)
    ));
    let inline: Vec<u8> = format!("inline {base} ").into_bytes().repeat(2000);
    let isha = sha(&inline);
    let ir = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&format!("sha256:{}", hex::encode(isha))),
            inline.len() as u64,
            None,
            &body,
            &facts(base + 1100),
            &[],
        )
        .unwrap(),
    )
    .await;
    let irow = RowId::of_statement(&ir).unwrap();
    e.put_edition2_statement(&ir, None)
        .await
        .expect("inline row");
    assert_eq!(
        e.put_file_bytes(&irow, &inline).await.unwrap(),
        PutOutcome::Stored(isha)
    );
    assert_eq!(
        e.put_file_bytes(&irow, &inline).await.unwrap(),
        PutOutcome::AlreadyHeld(isha)
    );
    assert_eq!(
        e.put_file_bytes(&irow, &big).await.unwrap(),
        PutOutcome::NotTheAddress
    );
    assert!(matches!(
        blobs::file_row_of(dir, &irow).await.unwrap().unwrap().address,
        blobs::FileAddress::Digest(d) if d == isha
    ));
    assert_eq!(
        e.file_bytes(&isha).await.unwrap().as_deref(),
        Some(&inline[..])
    );
    assert_eq!(
        blobs::may_serve(dir, &b.pen.iss, &irow, &isha)
            .await
            .unwrap(),
        MayServe::Yes
    );
    assert_eq!(
        e.put_file_manifest(&irow, &plan.manifest).await.unwrap(),
        ManifestOutcome::NotChunked
    );

    // ── (2) the Kernel's blob gates over a chunk of the stream ──
    let size = big.len() as u64;
    let c0 = sha(&plan.chunks[0]);
    let offer = |to: &Person| {
        let l = link(&to.pen.iss, size);
        let to = to.pen.iss.clone();
        let me = a.pen.iss.clone();
        let sid = sid.clone();
        async move {
            e.may_offer_file_blob(&me, &to, &sid, &c0, &l, true)
                .await
                .unwrap()
                .word()
        }
    };
    assert_eq!(offer(&b).await, "own_receipt_pending");
    let here = sign(
        &a,
        &e.own_file_blob_receipt(
            &a.pen,
            &file,
            &c0,
            CustodyState::Here,
            RoomVoice::Public,
            base + 2000,
        )
        .await
        .expect("here draft"),
    )
    .await;
    e.put_edition2_statement(&here, None).await.expect("here");
    assert_eq!(offer(&b).await, "go", "a room member's node may take it");
    let stranger = offer(&x).await;
    assert_ne!(stranger, "go", "a stranger's node may not");
    println!("offer to a stranger: {stranger}");
    assert_eq!(
        e.may_receive_file_blob(&b.pen.iss, &a.pen.iss, &sid, &c0, &link(&a.pen.iss, size))
            .await
            .unwrap()
            .word(),
        "go",
        "a member receives from a holder with a receipt"
    );
    let x_takes = e
        .may_receive_file_blob(&x.pen.iss, &a.pen.iss, &sid, &c0, &link(&a.pen.iss, size))
        .await
        .unwrap()
        .word();
    assert_ne!(x_takes, "go", "a stranger's node does not take it");
    assert_eq!(
        e.may_offer_file_blob(
            &a.pen.iss,
            &b.pen.iss,
            &sid,
            &[7; 32],
            &link(&b.pen.iss, size),
            true
        )
        .await
        .unwrap()
        .word(),
        "no_file_row",
        "a blob the stream's manifest does not name has no file row"
    );

    // ── (3) a withdrawal cuts every chunk ──
    let wd = sign(
        &a,
        &content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: &fr,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 3000,
            },
        )
        .unwrap(),
    )
    .await;
    e.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal");
    for (i, c) in plan.chunks.iter().enumerate() {
        assert_eq!(e.file_bytes(&sha(c)).await.unwrap(), None, "chunk {i} cut");
        assert_eq!(e.file_chunk(&file, i as u64).await.unwrap(), None);
    }
    assert!(
        e.file_manifest(&file).await.unwrap().is_none(),
        "manifest cut"
    );
    assert!(!e.file_holdings(&file).await.unwrap().unwrap().whole());
    assert_eq!(
        e.put_file_chunk(&file, 0, &plan.chunks[0]).await.unwrap(),
        ChunkOutcome::Withdrawn
    );
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest).await.unwrap(),
        ManifestOutcome::Withdrawn
    );
    assert!(
        !e.cut_withdrawn_file_chunks(&file).await.unwrap(),
        "nothing left"
    );

    // ── (4) a private room's file: sealed at rest, open to their digests ──
    let psid = stream_id(&a.pen.iss, &sha(&(base ^ 2).to_be_bytes()));
    let key = StreamKey {
        dek: sha(&(base ^ 3).to_be_bytes()),
        epoch: 4,
    };
    let pplan = plan_file(&psid, &big, 10_000, Some(&key)).expect("sealed plan");
    let voice_head = sha(b"a voice head");
    let pr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Stream(&psid),
            big.len() as u64,
            None,
            &FileBody::Private {
                epoch: 0,
                minter: &a.pen.iss,
                sealed: b"sealed descriptor",
            },
            &ContentFacts {
                voice: RoomVoice::Private(&voice_head),
                ..facts(base + 4000)
            },
            &[],
        )
        .unwrap(),
    )
    .await;
    let prow = RowId::of_statement(&pr).unwrap();
    println!(
        "private file row: {:?}",
        e.put_edition2_statement(&pr, None).await
    );
    let pf = blobs::file_row_of(dir, &prow)
        .await
        .unwrap()
        .expect("the private file row is held");
    assert!(pf.sealed);
    // A clear manifest is not a private room's.
    assert!(matches!(
        e.put_file_manifest(&prow, &plan.manifest).await.unwrap(),
        ManifestOutcome::NotTheManifest(_)
    ));
    assert_eq!(
        e.put_file_manifest(&prow, &pplan.manifest).await.unwrap(),
        ManifestOutcome::Stored(pplan.manifest_sha256)
    );
    for (i, c) in pplan.chunks.iter().enumerate() {
        assert_eq!(
            e.put_file_chunk(&prow, i as u64, c).await.unwrap(),
            ChunkOutcome::Stored(sha(c))
        );
    }
    let m = e.file_manifest(&prow).await.unwrap().unwrap();
    for (i, (seq, entry)) in m.positions().into_iter().enumerate() {
        let stored = e.file_chunk(&prow, seq).await.unwrap().expect("held");
        let plain = &big[i * 10_000..(i * 10_000 + 10_000).min(big.len())];
        assert_eq!(sha(&stored), entry.sha, "the stored chunk is at its digest");
        assert!(
            !stored
                .windows(plain.len().min(64))
                .any(|w| w == &plain[..plain.len().min(64)]),
            "chunk {i} is sealed at rest"
        );
        let last = i + 1 == pplan.chunks.len();
        assert_eq!(
            open_chunk(&psid, &key, seq, Some((i as u32, last)), &stored).unwrap(),
            plain,
            "chunk {i} opens to its plaintext"
        );
        let wrong = StreamKey {
            dek: [9; 32],
            epoch: 4,
        };
        assert!(open_chunk(&psid, &wrong, seq, None, &stored).is_err());
        assert!(
            open_chunk(&psid, &key, seq + 1, None, &stored).is_err(),
            "a chunk moved to another position does not open"
        );
    }
    assert_eq!(
        e.read_file(&prow, std::slice::from_ref(&key))
            .await
            .unwrap()
            .as_deref(),
        Some(&big[..]),
        "the private file opens whole"
    );
    assert!(
        e.read_file(&prow, &[]).await.is_err(),
        "no key, no plaintext"
    );
}

fn fresh_base() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

#[tokio::test(flavor = "multi_thread")]
async fn chunked_files_sqlite() {
    run("sqlite::memory:", fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn chunked_files_postgres() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("chunked_files_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, fresh_base()).await;
}
