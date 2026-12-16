//! v62.0.3 (CIRISPersist#1283) — a large file's chunks, on BOTH backends.
//!
//! (1) A file over 16,384 bytes, cut into chunks ([`plan_file`]), is kept
//!     manifest first (with the head that seals its stream, signed by the
//!     file row's signer: the manifest's chunk digests must recompute to the
//!     head's RFC 6962 root, CC C47), then chunk by chunk, each checked
//!     against the manifest; it reads back byte-identical, whole and by
//!     chunk. A manifest that does not bind to the head, a head of another
//!     signer, and a chunk that is not the manifest's at its position are
//!     refused; a chunk before its manifest is a wait. The row's `size` is
//!     the STORED size (CC C45).
//! (2) The Kernel's blob gates over a chunk of the stream: no receipt is
//!     `own_receipt_pending`; the holder's own `here` FOR THAT CHUNK makes it
//!     `go` to a room member (a receipt for another chunk, or for the
//!     manifest, does not: per chunk, K42 / CC C46); a stranger's node gets no
//!     `go`; a blob the verified manifest does not name has no file row; the
//!     manifest digest is named too (K41).
//! (3) An admitted withdrawal of the file row cuts the manifest and every
//!     chunk; a chunk offered again is refused.
//! (4) A private room's file: its chunks are sealed at rest (STREAM nonce,
//!     stream-epoch DEK), their digests are the manifest's, and they open to
//!     the file at the slot their position and the head give them (`last` on
//!     the head's final chunk only, CC C48); under another key, moved, or
//!     claimed `last` elsewhere, they do not.
//! (5) The inline verbs Edge pins keep their answers (an inline file put,
//!     held, got, served to a member), and a chunked file stays
//!     `ChunkedNotServed` / `Undecided` through them.
//!
//! SQLite runs in memory; Postgres on `CIRIS_PERSIST_TEST_PG_URL`, skipped
//! (printed) without it.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{self, MayServe, PutOutcome};
use ciris_persist::ask::chunks::{
    open_chunk, plan_file, ChunkOutcome, FileBlobAt, FileBlobKind, Holders, ManifestOutcome,
    StreamKey, HEAD_NOT_THE_PRODUCERS, INSTANT_FINER_THAN_SUBSTRATE, MANIFEST_NOT_BOUND,
    WITNESS_COSIGNATURE_REFUSED,
};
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
    assert_eq!(plan.size, big.len() as u64, "a clear file stores its bytes");
    let n = plan.chunks.len() as u64;
    let sth = e
        .sign_stream_sth(&sid, &plan.leaves(), n)
        .await
        .expect("a's head");
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Stream(&sid),
            plan.size,
            None,
            &body,
            &facts(base + 1000),
        )
        .unwrap()
        .draft,
    )
    .await;
    let file = RowId::of_statement(&fr).unwrap();
    e.put_edition2_statement(&fr, None).await.expect("file row");

    assert_eq!(
        e.put_file_chunk(&file, 0, &plan.chunks[0]).await.unwrap(),
        ChunkOutcome::NoManifest,
        "a chunk before its manifest waits"
    );
    // v62.2.0 — the row is held and no byte of it: the file is owed, as a
    // chunked file of its stated size; a size cap under it leaves it out,
    // and so does paging past it.
    let owed = e.owed_files(&a.pen.iss, None, 100, None).await.unwrap();
    let mine: Vec<_> = owed.iter().filter(|o| o.row == file).collect();
    assert_eq!(mine.len(), 1, "owed before any byte is held");
    assert!(mine[0].chunked);
    assert_eq!(mine[0].size, big.len() as u64);
    let capped = e
        .owed_files(&a.pen.iss, None, 100, Some(big.len() as u64 - 1))
        .await
        .unwrap();
    assert!(capped.iter().all(|o| o.row != file), "over the size cap");
    let exact = e
        .owed_files(&a.pen.iss, None, 100, Some(big.len() as u64))
        .await
        .unwrap();
    assert!(exact.iter().any(|o| o.row == file), "at the size cap");
    let past = e
        .owed_files(&a.pen.iss, Some(file), 100, None)
        .await
        .unwrap();
    assert!(past.iter().all(|o| o.row > file), "after is exclusive");
    assert!(e
        .owed_files(&a.pen.iss, None, 0, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        e.file_holders(&b.pen.iss, &file).await.unwrap(),
        Holders::NoManifest,
        "v62.2.0: before the manifest is held, no receipt can be read as this file's"
    );
    // A manifest that is not the row's (another size) is refused.
    let other = plan_file(&sid, &big[..30_000], 10_000, None).unwrap();
    assert!(matches!(
        e.put_file_manifest(&file, &other.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::NotTheManifest(_)
    ));
    // A manifest of the row's size whose chunks are not the head's leaves
    // does not bind to the head (CC C47), by the local token.
    let mut swapped = big.clone();
    swapped[0] ^= 0xFF;
    let swapped = plan_file(&sid, &swapped, 10_000, None).unwrap();
    match e
        .put_file_manifest(&file, &swapped.manifest, &sth)
        .await
        .unwrap()
    {
        ManifestOutcome::NotTheManifest(why) => {
            assert!(why.starts_with(MANIFEST_NOT_BOUND), "{why}")
        }
        o => panic!("an unbound manifest: {o:?}"),
    }
    // A head over fewer leaves (tree_size is not the chunk count) does not bind.
    let short = e
        .sign_stream_sth(&sid, &plan.leaves(), n - 1)
        .await
        .unwrap();
    match e
        .put_file_manifest(&file, &plan.manifest, &short)
        .await
        .unwrap()
    {
        ManifestOutcome::NotTheManifest(why) => {
            assert!(why.starts_with(MANIFEST_NOT_BOUND), "{why}")
        }
        o => panic!("a head of another tree_size: {o:?}"),
    }
    // A head signed by another key (b's) is not the producer's.
    let b_head = b
        .engine
        .sign_stream_sth(&sid, &plan.leaves(), n)
        .await
        .unwrap();
    match e
        .put_file_manifest(&file, &plan.manifest, &b_head)
        .await
        .unwrap()
    {
        ManifestOutcome::NotTheHead(why) => {
            assert!(why.starts_with(HEAD_NOT_THE_PRODUCERS), "{why}")
        }
        o => panic!("another signer's head: {o:?}"),
    }
    // v62.0.5 — a head's witness cosignatures are checked at store. x is a
    // witness whose key this node holds; a cosignature is the composite over
    // the head's signing bytes, with a consistency proof from genesis.
    use ciris_verify_core::transparency::{WitnessConsistencyProof, WitnessSignature};
    let cosign = |who: &str, sig: Vec<u8>| WitnessSignature {
        witness_id: who.to_owned(),
        signature: sig,
        consistency_proof: WitnessConsistencyProof::genesis(),
    };
    let good_sig = x
        .engine
        .sign_composite(&sth.signing_bytes_of())
        .await
        .expect("x cosigns the head");
    // (1) a cosignature whose composite does not verify.
    let mut forged = good_sig.clone();
    forged[100] ^= 0xFF;
    let mut bad = sth.clone();
    bad.witness_signatures = vec![cosign(&x.pen.iss, forged)];
    match e
        .put_file_manifest(&file, &plan.manifest, &bad)
        .await
        .unwrap()
    {
        ManifestOutcome::NotTheHead(why) => assert!(
            why.starts_with(WITNESS_COSIGNATURE_REFUSED),
            "a forged cosignature: {why}"
        ),
        o => panic!("a forged cosignature must be refused at store: {o:?}"),
    }
    // (2) a cosignature over ANOTHER head (a valid composite, wrong bytes).
    let other_sig = x
        .engine
        .sign_composite(&short.signing_bytes_of())
        .await
        .expect("x cosigns another head");
    let mut wrong = sth.clone();
    wrong.witness_signatures = vec![cosign(&x.pen.iss, other_sig)];
    assert!(matches!(
        e.put_file_manifest(&file, &plan.manifest, &wrong)
            .await
            .unwrap(),
        ManifestOutcome::NotTheHead(why) if why.starts_with(WITNESS_COSIGNATURE_REFUSED)
    ));
    // (3) a witness whose key this node does not hold.
    let mut stranger = sth.clone();
    stranger.witness_signatures = vec![cosign("ciris:key:never-held", good_sig.clone())];
    assert!(matches!(
        e.put_file_manifest(&file, &plan.manifest, &stranger)
            .await
            .unwrap(),
        ManifestOutcome::NotTheHead(why) if why.starts_with(WITNESS_COSIGNATURE_REFUSED)
    ));
    assert_eq!(
        e.file_manifest(&file).await.unwrap(),
        None,
        "nothing is held from a refused manifest"
    );
    // (4) a good cosignature is kept, and served back.
    let mut cosigned = sth.clone();
    cosigned.witness_signatures = vec![cosign(&x.pen.iss, good_sig)];
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest, &cosigned)
            .await
            .unwrap(),
        ManifestOutcome::Stored(plan.manifest_sha256)
    );
    let served = e.file_head(&file).await.unwrap().expect("the head is held");
    assert_eq!(
        served.witness_signatures.len(),
        1,
        "the verified cosignature is kept with the head"
    );
    // The READ path accepts what the store kept: the same pinned-key count.
    let rec = dir
        .lookup_public_key(&x.pen.iss)
        .await
        .unwrap()
        .expect("x's key is held");
    let trusted = [ciris_persist::federation::sth_form::PinnedWitness {
        witness_id: x.pen.iss.clone(),
        keys: ciris_persist::federation::sth_form::PinnedKeys::of(&rec),
    }];
    assert_eq!(
        ciris_persist::federation::sth_form::count_valid_witnesses(&cosigned, &trusted),
        1,
        "a cosignature the read path accepts is the one stored"
    );
    // The served head too, on EVERY backend: the producer truncates the
    // signed instant to the substrate's resolution, so the served copy has the
    // same signing bytes and both signatures verify.
    assert_eq!(
        served.timestamp, cosigned.timestamp,
        "the served head's instant is the signed one"
    );
    let producer_rec = dir
        .lookup_public_key(&a.pen.iss)
        .await
        .unwrap()
        .expect("the producer's key is held");
    ciris_persist::federation::sth_form::verify_sth_signature(
        &served,
        &served.signature,
        &ciris_persist::federation::sth_form::PinnedKeys::of(&producer_rec),
    )
    .expect("the served head's producer signature verifies");
    assert_eq!(
        ciris_persist::federation::sth_form::count_valid_witnesses(&served, &trusted),
        1,
        "the served head's cosignature counts on the read path"
    );
    // A head signed at NANOSECOND resolution is refused at store (Postgres
    // would serve it back at another instant and nothing would verify).
    {
        use chrono::Timelike as _;
        let mut fine = sth.clone();
        let t = ciris_persist::verify::utc::from_verify(fine.timestamp).unwrap();
        fine.timestamp =
            ciris_persist::verify::utc::to_verify(t.with_nanosecond(123_456_789).unwrap()).unwrap();
        fine.signature = e
            .sign_composite(&fine.signing_bytes_of())
            .await
            .expect("a signs the fine head");
        match e
            .put_file_manifest(&file, &plan.manifest, &fine)
            .await
            .unwrap()
        {
            ManifestOutcome::NotTheHead(why) => assert!(
                why.starts_with(INSTANT_FINER_THAN_SUBSTRATE),
                "a nanosecond instant: {why}"
            ),
            o => panic!("a nanosecond-instant head must be refused at store: {o:?}"),
        }
    }
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::AlreadyHeld(plan.manifest_sha256)
    );
    let fwd = e.file_head(&file).await.unwrap().expect("the head is held");
    assert_eq!(
        (fwd.tree_size, fwd.root_hash),
        (sth.tree_size, sth.root_hash)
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
    // v62.2.0 — from a blob digest to the file rows that name it, read from
    // the store on every call. The manifest is held and no chunk is: a chunk
    // this node is about to pull already has its place.
    let placed = |k: FileBlobKind| {
        vec![FileBlobAt {
            row: file,
            stream_id: sid.clone(),
            at: k,
        }]
    };
    assert_eq!(
        e.file_blobs_of(&plan.manifest_sha256).await.unwrap(),
        placed(FileBlobKind::Manifest)
    );
    assert_eq!(
        e.file_blobs_of(&sha(&plan.chunks[3])).await.unwrap(),
        placed(FileBlobKind::Chunk(3)),
        "a chunk the manifest names, not held yet"
    );
    assert!(
        e.file_blobs_of(&sha(b"no file's blob"))
            .await
            .unwrap()
            .is_empty(),
        "a digest no manifest names"
    );
    assert!(
        e.file_blobs_of(&sha(&swapped.chunks[0]))
            .await
            .unwrap()
            .is_empty(),
        "a refused manifest names nothing"
    );
    // v62.2.0 (V306) — a row held before the address column has none: the
    // reads still find it among the family's rows of unknown address.
    forget_addresses(e, dsn).await;
    assert_eq!(
        e.file_blobs_of(&plan.manifest_sha256).await.unwrap(),
        placed(FileBlobKind::Manifest),
        "a file row of unknown address (held before V306)"
    );
    assert_eq!(
        e.file_blobs_of(&sha(&plan.chunks[3])).await.unwrap(),
        placed(FileBlobKind::Chunk(3)),
        "a chunk of a file row of unknown address"
    );
    // v62.2.0 (Edge's wiring) — from a stream to its file row.
    assert_eq!(e.file_rows_of_stream(&sid).await.unwrap(), vec![file]);
    assert!(
        e.file_rows_of_stream("file-no-such-stream")
            .await
            .unwrap()
            .is_empty(),
        "a stream no held row names"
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
    assert_eq!(held.manifest, Some(plan.manifest_sha256));
    assert_eq!(
        e.file_blobs_of(&sha(&plan.chunks[2])).await.unwrap(),
        placed(FileBlobKind::Chunk(2)),
        "a held chunk"
    );
    assert!(
        e.owed_files(&a.pen.iss, None, 100, None)
            .await
            .unwrap()
            .iter()
            .all(|o| o.row != file),
        "held whole: no longer owed"
    );
    // v62.2.0 (#1292) — a stored object's length without its body: a chunk's
    // stored length, the manifest's own length (not the file's), and nothing
    // for a digest it does not hold.
    assert_eq!(
        e.blob_len(&sha(&plan.chunks[2])).await.unwrap(),
        Some(plan.chunks[2].len() as u64)
    );
    assert_eq!(
        e.blob_len(&plan.manifest_sha256).await.unwrap(),
        Some(plan.manifest.len() as u64)
    );
    assert_ne!(
        plan.manifest.len(),
        big.len(),
        "the manifest is not the file"
    );
    assert_eq!(e.blob_len(&[0xEE; 32]).await.unwrap(), None);
    // v62.2.0 — the plan and the chunk list, with both lengths. A clear
    // file: stored is plain.
    let cp = e.file_plan(&file).await.unwrap().expect("plan");
    assert_eq!(
        (cp.manifest, cp.manifest_len, cp.chunks),
        (plan.manifest_sha256, plan.manifest.len() as u64, 5)
    );
    assert_eq!(
        (cp.stored_size, cp.plain_size),
        (big.len() as u64, big.len() as u64)
    );
    let page = e.file_chunks(&file, 3, 1).await.unwrap().expect("chunks");
    assert_eq!(page.len(), 1, "one page entry");
    assert_eq!(
        (
            page[0].seq,
            page[0].sha256,
            page[0].stored_len,
            page[0].plain_len
        ),
        (3, sha(&plan.chunks[3]), 10_000, 10_000)
    );
    assert_eq!(
        e.file_chunks(&file, 0, 100).await.unwrap().unwrap().len(),
        5
    );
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
        )
        .unwrap()
        .draft,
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
        e.put_file_manifest(&irow, &plan.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::NotChunked
    );

    // ── (2) the Kernel's blob gates over a chunk of the stream ──
    let size = plan.size;
    let c0 = sha(&plan.chunks[0]);
    let c1 = sha(&plan.chunks[1]);
    let offer_of = |to: &Person, blob: [u8; 32]| {
        let l = link(&to.pen.iss, size);
        let to = to.pen.iss.clone();
        let me = a.pen.iss.clone();
        let sid = sid.clone();
        async move {
            e.may_offer_file_blob(&me, &to, &sid, &blob, &l, true)
                .await
                .unwrap()
                .word()
        }
    };
    let offer = |to: &Person| offer_of(to, c0);
    assert_eq!(offer(&b).await, "own_receipt_pending");
    let pa = &a;
    let receipt = |blob: [u8; 32], at: u64| async move {
        let d = e
            .own_file_blob_receipt(
                &pa.pen,
                &file,
                &blob,
                CustodyState::Here,
                RoomVoice::Public,
                at,
            )
            .await
            .expect("here draft");
        let s = sign(pa, &d).await;
        e.put_edition2_statement(&s, None).await.expect("here");
    };
    // A receipt for the manifest, and one for chunk 1, are not a receipt for
    // chunk 0 (K42 / CC C46: per stored object).
    receipt(c1, base + 1995).await;
    assert_eq!(
        e.file_holders(&b.pen.iss, &file).await.unwrap(),
        Holders::Nodes(Vec::new()),
        "v62.2.0: a receipt for a chunk does not make a holder of the file"
    );
    receipt(plan.manifest_sha256, base + 1990).await;
    assert_eq!(
        e.file_holders(&b.pen.iss, &file).await.unwrap(),
        Holders::Nodes(vec![a.pen.iss.clone()]),
        "v62.2.0: the manifest's receipt does"
    );
    assert_eq!(
        offer(&b).await,
        "own_receipt_pending",
        "a receipt for another blob does not cover chunk 0"
    );
    assert_eq!(offer_of(&b, c1).await, "go", "chunk 1's own receipt");
    assert_eq!(
        offer_of(&b, plan.manifest_sha256).await,
        "go",
        "the manifest digest is named and has its own receipt"
    );
    receipt(c0, base + 2000).await;
    assert_eq!(offer(&b).await, "go", "a room member's node may take it");
    assert_eq!(
        offer_of(&b, sha(&plan.chunks[2])).await,
        "own_receipt_pending",
        "chunk 2 has no receipt yet"
    );
    // A chunk's receipt and the manifest's FOLLOW the chunked file row (it
    // names a stream and carries no digest): each is placed with the file's
    // audience, so it reaches a member's node and no stranger's. Without
    // this a receiver never holds the sender's receipt.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let d = e.federation_directory();
        let mut seen = 0;
        for id in ciris_persist::ask::rows::rows_by_family(d.as_ref(), "custody:.kind")
            .await
            .expect("receipts")
        {
            assert_eq!(
                may_receive(d.as_ref(), &id, &b.pen.iss)
                    .await
                    .expect("read"),
                MayReceive::Yes,
                "a chunked file's receipt reaches a room member's node"
            );
            assert_ne!(
                may_receive(d.as_ref(), &id, &x.pen.iss)
                    .await
                    .expect("read"),
                MayReceive::Yes,
                "and no stranger's"
            );
            seen += 1;
        }
        assert_eq!(seen, 3, "the manifest's receipt and two chunks'");
    }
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

    // v62.2.0 — received: a `here` in force for EVERY stored object. The
    // manifest's receipt and two chunks' are not the file; with chunks 2, 3
    // and 4 they are, and the node that signed them is named (this node
    // is not left out of this read).
    assert_eq!(
        e.file_received_by(&file).await.unwrap(),
        Holders::Nodes(Vec::new()),
        "receipts for the manifest and two of five chunks: not received"
    );
    for (i, c) in plan.chunks.iter().enumerate().skip(2) {
        receipt(sha(c), base + 2001 + i as u64).await;
    }
    assert_eq!(
        e.file_received_by(&file).await.unwrap(),
        Holders::Nodes(vec![a.pen.iss.clone()]),
        "a receipt for every stored object: received"
    );

    // ── (3) a withdrawal cuts every chunk ──
    // A second member's node holds the same file (its rows, manifest and
    // chunks; on postgres the one store already does).
    {
        let eb = &b.engine;
        for p in [&a, &b, &x] {
            eb.put_edition2_statement(&p.record, None)
                .await
                .expect("record at b");
        }
        for st in [&fa, &fb, &fr] {
            eb.put_edition2_statement(st, None).await.expect("row at b");
        }
        assert!(matches!(
            eb.put_file_manifest(&file, &plan.manifest, &sth)
                .await
                .unwrap(),
            ManifestOutcome::Stored(_) | ManifestOutcome::AlreadyHeld(_)
        ));
        for (i, c) in plan.chunks.iter().enumerate() {
            assert!(matches!(
                eb.put_file_chunk(&file, i as u64, c).await.unwrap(),
                ChunkOutcome::Stored(_) | ChunkOutcome::AlreadyHeld(_)
            ));
        }
    }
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
    // The file row is the room's: a member's node is offered it until an
    // admitted withdrawal retracts it; then the Kernel's copy route refuses
    // it to the member, at the signer's node and at any other.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let d = e.federation_directory();
        assert_eq!(
            may_receive(d.as_ref(), &file, &b.pen.iss).await.unwrap(),
            MayReceive::Yes,
            "a room member's node is offered the file row"
        );
    }
    // CC 2.4: the signer keeps their own file bytes (kept at self, served to
    // nobody): the signer's own node cuts nothing.
    e.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal");
    for (i, c) in plan.chunks.iter().enumerate() {
        assert_eq!(
            e.file_bytes(&sha(c)).await.unwrap().as_deref(),
            Some(&c[..]),
            "chunk {i} kept at the signer's node"
        );
    }
    assert!(e.file_manifest(&file).await.unwrap().is_some());
    assert!(!e.cut_withdrawn_file_chunks(&file).await.unwrap());
    assert_eq!(
        e.put_file_chunk(&file, 0, &plan.chunks[0]).await.unwrap(),
        ChunkOutcome::Withdrawn
    );
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::Withdrawn
    );
    // A second member's node (its own store on sqlite; the one store on
    // postgres, where the node's door cuts on its own key) is not the
    // signer: it cuts every chunk and the manifest.
    {
        let eb = &b.engine;
        eb.put_edition2_statement(&wd, None)
            .await
            .expect("withdrawal at b");
        {
            use ciris_persist::ask::audience::{may_receive, MayReceive};
            for node in [e, eb] {
                assert_eq!(
                    may_receive(node.federation_directory().as_ref(), &file, &b.pen.iss)
                        .await
                        .unwrap(),
                    MayReceive::No,
                    "a withdrawn row is refused to a member's node"
                );
            }
        }
        let _ = eb.cut_withdrawn_file_chunks(&file).await.unwrap();
        for (i, c) in plan.chunks.iter().enumerate() {
            assert_eq!(
                eb.file_bytes(&sha(c)).await.unwrap(),
                None,
                "chunk {i} cut at a non-signer node"
            );
        }
        assert!(eb.file_manifest(&file).await.unwrap().is_none());
        assert!(!eb.cut_withdrawn_file_chunks(&file).await.unwrap());
        // v62.2.0 — the row is still held and its bytes are cut: a withdrawn
        // file is not owed (the puller is not sent after it again).
        assert!(
            !eb.federation_directory()
                .edition2_voices(&file)
                .await
                .unwrap()
                .is_empty(),
            "the withdrawn file row is still held at the non-signer node"
        );
        assert!(
            eb.owed_files(&b.pen.iss, None, 100, None)
                .await
                .unwrap()
                .iter()
                .all(|o| o.row != file),
            "a withdrawn file is not owed"
        );
    }

    // ── (4) a private room's file: sealed at rest, open to their digests ──
    let psid = stream_id(&a.pen.iss, &sha(&(base ^ 2).to_be_bytes()));
    let key = StreamKey {
        dek: sha(&(base ^ 3).to_be_bytes()),
        epoch: 4,
    };
    let pplan = plan_file(&psid, &big, 10_000, Some(&key)).expect("sealed plan");
    assert!(
        pplan.size > big.len() as u64,
        "a sealed file's size is its stored bytes (CC C45)"
    );
    let pn = pplan.chunks.len() as u64;
    let phead = e
        .sign_stream_sth(&psid, &pplan.leaves(), pn)
        .await
        .expect("a's head");
    let voice_head = sha(b"a voice head");
    let pr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Stream(&psid),
            pplan.size,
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
        )
        .unwrap()
        .draft,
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
        e.put_file_manifest(&prow, &plan.manifest, &phead)
            .await
            .unwrap(),
        ManifestOutcome::NotTheManifest(_)
    ));
    // The clear file's head is of another stream.
    assert!(matches!(
        e.put_file_manifest(&prow, &pplan.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::NotTheHead(_)
    ));
    assert_eq!(
        e.put_file_manifest(&prow, &pplan.manifest, &phead)
            .await
            .unwrap(),
        ManifestOutcome::Stored(pplan.manifest_sha256)
    );
    for (i, c) in pplan.chunks.iter().enumerate() {
        assert_eq!(
            e.put_file_chunk(&prow, i as u64, c).await.unwrap(),
            ChunkOutcome::Stored(sha(c))
        );
    }
    let m = e.file_manifest(&prow).await.unwrap().unwrap();
    // v62.2.0 — a sealed file: the plaintext size is the file's, the stored
    // size is the row's, and each chunk says both.
    let pp = e.file_plan(&prow).await.unwrap().expect("sealed plan");
    assert_eq!(pp.stored_size, pplan.size);
    assert_eq!(pp.plain_size, big.len() as u64);
    assert!(pp.plain_size < pp.stored_size);
    let pcs = e
        .file_chunks(&prow, 0, 100)
        .await
        .unwrap()
        .expect("sealed chunks");
    assert_eq!(pcs.len(), pplan.chunks.len());
    assert_eq!(
        e.blob_len(&sha(&pplan.chunks[0])).await.unwrap(),
        Some(pplan.chunks[0].len() as u64),
        "a sealed chunk's length is its stored length"
    );
    for (i, c) in pcs.iter().enumerate() {
        let plain = (i * 10_000 + 10_000).min(big.len()) - i * 10_000;
        assert_eq!(c.plain_len as usize, plain, "chunk {i}: plaintext length");
        assert_eq!(c.stored_len as usize, pplan.chunks[i].len(), "chunk {i}");
    }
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
        assert_eq!(stored.len() as u64, u64::from(entry.size), "a stored size");
        // `last` is the holder's, from the head: the chunk at tree_size - 1.
        let last = (i as u64) + 1 == m.head_tree_size;
        assert_eq!(
            open_chunk(&psid, &key, seq, (i as u32, last), &stored).unwrap(),
            plain,
            "chunk {i} opens to its plaintext"
        );
        assert!(
            open_chunk(&psid, &key, seq, (i as u32, !last), &stored).is_err(),
            "chunk {i} does not open at a slot the head does not give it"
        );
        let wrong = StreamKey {
            dek: [9; 32],
            epoch: 4,
        };
        assert!(open_chunk(&psid, &wrong, seq, (i as u32, last), &stored).is_err());
        assert!(
            open_chunk(&psid, &key, seq + 1, (i as u32 + 1, last), &stored).is_err(),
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

/// Set every held statement's V306 `address` to NULL, as a row held before
/// the migration has it.
async fn forget_addresses(e: &Engine, dsn: &str) {
    use ciris_persist::engine::BackendDispatch;
    match e.backend() {
        BackendDispatch::Sqlite(b) => b
            .write(|c| c.execute("UPDATE ceg_statements SET address = NULL", []))
            .await
            .map(|_| ())
            .expect("forget addresses (sqlite)"),
        BackendDispatch::Postgres(_) => {
            let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
                .await
                .expect("connect");
            tokio::spawn(conn);
            client
                .batch_execute("UPDATE cirislens.ceg_statements SET address = NULL")
                .await
                .expect("forget addresses (postgres)");
        }
    }
}

fn fresh_base() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

/// A database of the test's own on `CIRIS_PERSIST_TEST_PG_URL`'s server
/// (never the shared one: a seat question over every other test's rooms is
/// not this test's), dropped by [`drop_pg`].
async fn fresh_pg() -> Option<(String, String, String)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some((format!("{head}/{name}"), base, name))
}

async fn drop_pg(base: &str, name: &str) {
    let (client, conn) = tokio_postgres::connect(base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}

/// Run a test body on a big stack: the scenario's one future overflows the
/// 2 MiB stack a test thread gets.
fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
fn chunked_files_sqlite() {
    big(|| async {
        Box::pin(run("sqlite::memory:", fresh_base())).await;
    });
}

#[test]
fn chunked_files_postgres() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg().await else {
            eprintln!("chunked_files_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        Box::pin(run(&dsn, fresh_base())).await;
        drop_pg(&base, &name).await;
    });
}
