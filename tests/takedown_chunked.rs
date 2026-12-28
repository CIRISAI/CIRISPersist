//! CIRISPersist#1389 (step 2) — **what takes away the bytes of a chunked file**, on today's SQLite store.
//!
//! | who asks | for what | answer |
//! |---|---|---|
//! | the room's duty holder, public or private room | the file's manifest, or a chunk | refused, nothing is touched |
//! | the same | the hidden member of the file's row (its name; in a private room its sealed description) | carried out, and reaches that alone |
//! | the holders of the root (a steward's purge) | blobs by their digests | carried out: exactly these go, after the 72 hours |
//! | the author, by a withdrawal of the row | the row | the manifest and every chunk go |
//!
//! A takedown notice cites one digest, and the row has to name it. A chunked file's row names a stream, and neither the
//! manifest nor a chunk. This test holds the answers; it does not say that they are the right ones.
//! `design/ceg-store/step2/BLOBS.md`, section 4a.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::chunks::{plan_file, ManifestOutcome, PlannedFile, StreamKey};
use ciris_persist::ask::produce::{
    file_row, found_room, key_record, takedown_notice, ContentFacts, FileAddress, FileBody,
    Founder, Founding, GroupKind, KeyRecord, RoomKeyFacts, RoomVoice, TakedownNotice,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;
use erase_scene::*;

/// One test moves the clock of the process.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A node that holds a whole file of three chunks, in a room whose duty holder is the file's author.
struct Scene {
    folder: tempfile::TempDir,
    node: Engine,
    author: Person,
    group: String,
    head: [u8; 32],
    /// In a private room, the record of the author's key there.
    voice: Option<[u8; 32]>,
    file: Vec<u8>,
    row: RowId,
    /// The one digest the row commits to.
    hidden: [u8; 32],
    plan: PlannedFile,
    /// The manifest and the three chunks.
    blobs: Vec<[u8; 32]>,
}

fn dsn(folder: &tempfile::TempDir) -> String {
    format!("sqlite:///{}", folder.path().join("node.db").display())
}

/// `node` holds nothing yet, and its store is in `folder`.
async fn scene(folder: tempfile::TempDir, node: Engine, private: bool) -> Scene {
    let author = person(0x62, "sqlite::memory:").await;
    // no key of the author is this node's
    node.set_local_device_keys(Default::default())
        .await
        .unwrap();
    let mut statements = vec![author.record.clone()];
    let nonce = [7; 32];
    let me = author.pen.iss.as_str();
    let mut voice = None;
    if private {
        let group = ciris_persist::federation::edition2::group_id::derive_group_id(
            "community",
            &[me],
            1000,
            &nonce,
        );
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            &group,
            &author.pen.kid,
            me,
            &[5; 32],
        )
        .unwrap();
        let record = key_record(&KeyRecord {
            key: &author.key,
            identity_types: &["user"],
            asserted_at_ms: 900,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &group,
                kind: GroupKind::Community,
                kem_xwing_pubkey: &[0x42; 1216],
                seat_commitment: &commitment,
                voice: None,
            }),
            issuer: None,
        })
        .unwrap();
        let record = author.engine.sign_draft(&record).await.unwrap();
        voice = Some(RowId::of_statement(&record).unwrap().0);
        statements.push(record);
    }
    let founded = found_room(
        &author.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chunks",
            founders: &[Founder {
                key: me.to_owned(),
                role: None,
            }],
            duty_holders: &[("moderate", &[me]), ("takedown", &[me])],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: private.then_some("private"),
            cites: voice.as_slice(),
            voice: voice.as_ref(),
        },
    )
    .unwrap();
    let founding = author.engine.sign_draft(&founded.draft).await.unwrap();
    let head = RowId::of_statement(&founding).unwrap().0;
    statements.push(founding);

    let bytes: Vec<u8> = (0..60_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .take(60_000)
        .collect();
    let stream = format!("file-{}", hex::encode([9; 32]));
    let key = StreamKey {
        dek: [3; 32],
        epoch: 0,
    };
    let plan = plan_file(&stream, &bytes, 20_000, private.then_some(&key)).unwrap();
    assert_eq!(plan.chunks.len(), 3);
    let sth = author
        .engine
        .sign_stream_sth(&stream, &plan.leaves(), 3)
        .await
        .unwrap();
    let body = if private {
        FileBody::Private {
            epoch: 0,
            minter: me,
            sealed: b"sealed description",
        }
    } else {
        FileBody::Public {
            format: "application/octet-stream",
            name: "f.bin",
            codec: None,
        }
    };
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: voice.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
        asserted_at_ms: 2000,
    };
    let address = FileAddress::Stream(&stream);
    let file = file_row(&author.pen, address, plan.size, None, &body, &facts).unwrap();
    let hidden = file.disclosures.digests()[0];
    let file = author.engine.sign_draft(&file.draft).await.unwrap();
    let row = RowId::of_statement(&file).unwrap();
    statements.push(file.clone());
    for st in &statements {
        node.put_edition2_statement(st, None).await.unwrap();
    }
    let kept = node.put_file_manifest(&row, &plan.manifest, &sth).await;
    assert_eq!(kept.unwrap(), ManifestOutcome::Stored(plan.manifest_sha256));
    for (seq, bytes) in plan.chunks.iter().enumerate() {
        node.put_file_chunk(&row, seq as u64, bytes).await.unwrap();
    }
    let blobs = [&[plan.manifest_sha256], &plan.leaves()[..]].concat();
    let sc = Scene {
        folder,
        node,
        author,
        group: founded.group,
        head,
        voice,
        file,
        row,
        hidden,
        plan,
        blobs,
    };
    assert_eq!(sc.held().await, [true; 4]);
    sc
}

impl Scene {
    /// Which of the manifest and the three chunks are held. What the files say has to agree.
    async fn held(&self) -> Vec<bool> {
        let held = self.node.has_blobs(&self.blobs).await.unwrap();
        for (n, chunk) in self.plan.chunks.iter().enumerate() {
            let there =
                !found_on_disk(self.folder.path(), &[chunk[9_000..9_040].to_vec()]).is_empty();
            assert_eq!(there, held[n + 1], "chunk {n} in the files");
        }
        held
    }

    fn room_voice(&self) -> RoomVoice<'_> {
        self.voice
            .as_ref()
            .map_or(RoomVoice::Public, RoomVoice::Private)
    }

    /// The duty holder's notice that cites `cites`, held on the node.
    async fn notice(&self, cites: &[u8; 32], at: u64) -> RowId {
        let me = self.author.pen.iss.as_str();
        let notice = takedown_notice(
            &self.author.pen,
            &TakedownNotice {
                // on this basis the bytes go at once
                legal_basis: "court_order",
                kind: GroupKind::Community,
                group: &self.group,
                head: &self.head,
                content_row: &self.row.0,
                content_sha256: cites,
                content_holders: &[me],
                claimant: me,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "it has to go",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: self.room_voice(),
                asserted_at_ms: at,
            },
        )
        .unwrap();
        let notice = self.author.engine.sign_draft(&notice).await.unwrap();
        self.node
            .put_edition2_statement(&notice, None)
            .await
            .unwrap();
        RowId::of_statement(&notice).unwrap()
    }

    async fn takedowns_leave_the_bytes(&self) {
        for (n, cites) in self.blobs.iter().enumerate() {
            let notice = self.notice(cites, 3000 + n as u64).await;
            let refused = self.node.takedown_tombstone(&notice).await;
            let said = format!("{:?}", refused.unwrap_err());
            assert!(said.contains("takedown_unauthorised"), "{said}");
        }
        let notice = self.notice(&self.hidden, 3100).await;
        let done = self.node.takedown_tombstone(&notice).await.unwrap();
        assert!(done.tombstoned, "{done:?}");
        assert_eq!(self.held().await, [true; 4]);
        for (id, bytes) in self.blobs[1..].iter().zip(&self.plan.chunks) {
            assert_eq!(self.node.blob(id).await.unwrap().as_ref(), Some(bytes));
            assert_eq!(self.node.purge_withheld(id).await.unwrap(), None);
        }
    }
}

#[tokio::test]
async fn takedowns_in_a_public_room_and_a_withdrawal() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    let node = person(0x61, &dsn(&folder)).await.engine;
    let sc = scene(folder, node, false).await;
    sc.takedowns_leave_the_bytes().await;
    // the withdrawal takes them all, at the door that admits it
    let withdrawal = withdraw_chat(&sc.author, &sc.file, &sc.head).await;
    let put = sc.node.put_edition2_statement(&withdrawal, None).await;
    put.unwrap();
    assert_eq!(sc.held().await, [false; 4]);
}

#[tokio::test]
async fn takedowns_in_a_private_room() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    let node = person(0x61, &dsn(&folder)).await.engine;
    let sc = scene(folder, node, true).await;
    sc.takedowns_leave_the_bytes().await;
}

/// Two purges by the holders of the root: one names the manifest, one the chunks. Each takes away what it names, and not
/// before its 72 hours.
#[cfg(feature = "test-anchor")]
#[tokio::test]
async fn a_stewards_purge() {
    use ciris_persist::ask::produce::{
        further_voice, steward_purge_notice, Pen, PurgePlacement, StewardPurgeNotice,
    };
    use ciris_persist::ask::steward::blob_record;
    use ciris_persist::federation::edition2::fixture_genesis as fixture;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct Moved(AtomicI64);
    impl ciris_persist::host::clock::Clock for Moved {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now() + chrono::Duration::hours(self.0.load(Ordering::SeqCst))
        }
        fn monotonic(&self) -> std::time::Duration {
            ciris_persist::host::clock::SystemClock.monotonic()
        }
    }

    let _alone = SERIAL.lock().await;
    let clock = std::sync::Arc::new(Moved(AtomicI64::new(0)));
    ciris_persist::host::clock::install(clock.clone());
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        fixture::mock_attestation_root_der(),
    );
    let folder = tempfile::tempdir().unwrap();
    let signer = std::sync::Arc::new(ciris_persist::signing::LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x63; 32]),
        "a node".into(),
        None,
        None,
    ));
    let node = Engine::with_signer_test_genesis(signer, &dsn(&folder)).await;
    let sc = scene(folder, node.unwrap(), false).await;
    let dir = sc.node.federation_directory();
    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None).await;
    let root = root.unwrap();
    let (bundle, lineage) = (root.bundle.unwrap().0, root.family_key_id.unwrap());
    let pen = |seed| Pen {
        kid: fixture::kid_of(seed),
        iss: fixture::identity_ref_of(seed),
    };
    let sign = |seed, d: &ciris_persist::federation::edition2::emit::Draft| {
        d.assemble(fixture::test_key(seed).sign(&d.sig_structure).unwrap())
    };

    let mut purges = vec![];
    for (n, of) in [&sc.blobs[..1], &sc.blobs[1..]].into_iter().enumerate() {
        let selection: Vec<String> = of.iter().map(blob_record).collect();
        let notice = steward_purge_notice(
            &pen(1),
            &StewardPurgeNotice {
                lineage: &lineage,
                bundle: &bundle,
                selection: &selection,
                selection_counts: None,
                content_holders: &[],
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "it has to go",
                expires_at_ms: None,
                placement: PurgePlacement::Commons,
                asserted_at_ms: fixture::bundle_v2().asserted_at_ms + 4000 + n as u64,
            },
        )
        .unwrap();
        let first = sign(1, &notice);
        let second = sign(2, &further_voice(&first, &pen(2)).unwrap());
        for st in [&first, &second] {
            sc.node.put_edition2_statement(st, None).await.unwrap();
        }
        let notice = RowId::of_statement(&first).unwrap();
        let origin = ciris_persist::ask::takedown::origin::LOCAL;
        let done = sc.node.steward_purge_execute(&notice, &selection, origin);
        let done = done.await.unwrap();
        assert!(done.tombstoned && done.records == of.len(), "{done:?}");
        purges.push(done.notice_id);
    }
    for id in &sc.blobs {
        assert!(sc.node.purge_withheld(id).await.unwrap().is_some());
    }
    clock.0.store(71, Ordering::SeqCst);
    assert!(sc.node.purge_finalize(&purges[0]).await.is_err());
    assert_eq!(sc.held().await, [true; 4]);
    clock.0.store(73, Ordering::SeqCst);
    let done = sc.node.purge_finalize(&purges[0]).await.unwrap();
    assert_eq!(done.blobs_evicted, 1);
    assert_eq!(sc.held().await, [false, true, true, true]);
    let done = sc.node.purge_finalize(&purges[1]).await.unwrap();
    assert_eq!(done.blobs_evicted, 3);
    assert_eq!(sc.held().await, [false; 4]);
    clock.0.store(0, Ordering::SeqCst);
}
