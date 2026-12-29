//! CIRISPersist#1389 (step 2) — **what takes away the bytes of a chunked file**, on today's SQLite store.
//!
//! | who asks | for what | answer |
//! |---|---|---|
//! | the room's duty holder, public or private room | the file's manifest, or a chunk | refused, nothing is touched |
//! | the same | the hidden member of the file's row (its name; in a private room its sealed description) | carried out: the whole file goes (since v63.9.0; before, that member alone) |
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

    async fn takedowns_of_a_blob_are_refused(&self) {
        for (n, cites) in self.blobs.iter().enumerate() {
            let notice = self.notice(cites, 3000 + n as u64).await;
            let refused = self.node.takedown_tombstone(&notice).await;
            let said = format!("{:?}", refused.unwrap_err());
            assert!(said.contains("takedown_unauthorised"), "{said}");
        }
        assert_eq!(self.held().await, [true; 4]);
        for (id, bytes) in self.blobs[1..].iter().zip(&self.plan.chunks) {
            assert_eq!(self.node.blob(id).await.unwrap().as_ref(), Some(bytes));
            assert_eq!(self.node.purge_withheld(id).await.unwrap(), None);
        }
    }

    async fn a_takedown_of_the_name_takes_the_file(&self) {
        let notice = self.notice(&self.hidden, 3100).await;
        let done = self.node.takedown_tombstone(&notice).await.unwrap();
        assert!(done.tombstoned, "{done:?}");
        assert_eq!(self.held().await, [false; 4]);
    }
}

#[tokio::test]
async fn takedowns_in_a_public_room_and_a_withdrawal() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    let node = person(0x61, &dsn(&folder)).await.engine;
    let sc = scene(folder, node, false).await;
    sc.takedowns_of_a_blob_are_refused().await;
    sc.a_takedown_of_the_name_takes_the_file().await;

    let folder = tempfile::tempdir().unwrap();
    let node = person(0x61, &dsn(&folder)).await.engine;
    let sc = scene(folder, node, false).await;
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
    sc.takedowns_of_a_blob_are_refused().await;
    sc.a_takedown_of_the_name_takes_the_file().await;
}

/// The clock of the process, so many hours ahead.
#[cfg(feature = "test-anchor")]
fn hours(ahead: i64) {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, OnceLock};
    struct Moved(AtomicI64);
    impl ciris_persist::host::clock::Clock for Moved {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now() + chrono::Duration::hours(self.0.load(Ordering::SeqCst))
        }
        fn monotonic(&self) -> std::time::Duration {
            ciris_persist::host::clock::SystemClock.monotonic()
        }
    }
    static CLOCK: OnceLock<Arc<Moved>> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| {
        let clock = Arc::new(Moved(AtomicI64::new(0)));
        ciris_persist::host::clock::install(clock.clone());
        clock
    });
    clock.0.store(ahead, Ordering::SeqCst);
}

/// A node whose root is the test's own.
#[cfg(feature = "test-anchor")]
async fn rooted_node(dsn: &str) -> Engine {
    use ciris_persist::federation::edition2::{fixture_genesis, genesis};
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(fixture_genesis::mock_attestation_root_der());
    let signer = std::sync::Arc::new(ciris_persist::signing::LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x63; 32]),
        "a node".into(),
        None,
        None,
    ));
    Engine::with_signer_test_genesis(signer, dsn).await.unwrap()
}

/// The holders of the root purge these blobs, and the node carries it out: the tombstones are written. The notice's id.
#[cfg(feature = "test-anchor")]
async fn purge(node: &Engine, of: &[[u8; 32]], n: u64) -> String {
    use ciris_persist::ask::produce::{
        further_voice, steward_purge_notice, Pen, PurgePlacement, StewardPurgeNotice,
    };
    use ciris_persist::federation::edition2::fixture_genesis as fixture;
    let dir = node.federation_directory();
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
    let selection: Vec<String> = of
        .iter()
        .map(ciris_persist::ask::steward::blob_record)
        .collect();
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
            asserted_at_ms: fixture::bundle_v2().asserted_at_ms + 4000 + n,
        },
    )
    .unwrap();
    let first = sign(1, &notice);
    let second = sign(2, &further_voice(&first, &pen(2)).unwrap());
    for st in [&first, &second] {
        node.put_edition2_statement(st, None).await.unwrap();
    }
    let notice = RowId::of_statement(&first).unwrap();
    let origin = ciris_persist::ask::takedown::origin::LOCAL;
    let done = node.steward_purge_execute(&notice, &selection, origin);
    let done = done.await.unwrap();
    assert!(done.tombstoned && done.records == of.len(), "{done:?}");
    done.notice_id
}

/// Two purges by the holders of the root: one names the manifest, one the chunks. Each takes away what it names, and not
/// before its 72 hours.
#[cfg(feature = "test-anchor")]
#[tokio::test]
async fn a_stewards_purge() {
    let _alone = SERIAL.lock().await;
    hours(0);
    let folder = tempfile::tempdir().unwrap();
    let node = rooted_node(&dsn(&folder)).await;
    let sc = scene(folder, node, false).await;
    let purges = [
        purge(&sc.node, &sc.blobs[..1], 0).await,
        purge(&sc.node, &sc.blobs[1..], 1).await,
    ];
    for id in &sc.blobs {
        assert!(sc.node.purge_withheld(id).await.unwrap().is_some());
    }
    hours(71);
    assert!(sc.node.purge_finalize(&purges[0]).await.is_err());
    assert_eq!(sc.held().await, [true; 4]);
    hours(73);
    let done = sc.node.purge_finalize(&purges[0]).await.unwrap();
    assert_eq!(done.blobs_evicted, 1);
    assert_eq!(sc.held().await, [false, true, true, true]);
    let done = sc.node.purge_finalize(&purges[1]).await.unwrap();
    assert_eq!(done.blobs_evicted, 3);
    assert_eq!(sc.held().await, [false; 4]);
    hours(0);
}

/// The new store alone: it lost the row of a chunk and its record of the bytes, and a purge names the chunk. The purge is
/// carried to its end by its own function: it is marked done, and the bytes are in no file.
#[cfg(all(feature = "test-anchor", feature = "ceg-under-test"))]
#[tokio::test]
async fn a_stewards_purge_of_lost_bytes() {
    use ciris_persist::store::ceg::{for_tests, CegBackend};
    let _alone = SERIAL.lock().await;
    hours(0);
    let folder = tempfile::tempdir().unwrap();
    let node = rooted_node(&dsn(&folder)).await;
    let sc = scene(folder, node, false).await;
    let chunk = sc.blobs[2];
    let notice = purge(&sc.node, &[chunk], 0).await;
    let Scene {
        folder, node, plan, ..
    } = sc;
    drop(node);

    let store = folder.path().join("node.db.ceg");
    assert!(for_tests::lose_fact(&store, &chunk).unwrap() > 1);
    // it is kept, so that the node opens this same open store
    let below = CegBackend::open(&store).await.unwrap();
    assert!(!below.for_tests().absence_is_sure());
    assert_eq!(below.for_tests().counts().await.unwrap().pieces, 3);
    let in_files =
        || !found_on_disk(folder.path(), &[plan.chunks[1][9_000..9_040].to_vec()]).is_empty();
    assert!(in_files(), "an open takes nothing in this state");
    let node = rooted_node(&dsn(&folder)).await;

    hours(73);
    let done = node.purge_finalize(&notice).await.unwrap();
    assert!(!done.voided && !done.already_finalized, "{done:?}");
    assert_eq!(done.blobs_evicted, 1);
    assert!(!in_files(), "the bytes are gone");
    let again = node.purge_finalize(&notice).await.unwrap();
    assert!(again.already_finalized, "{again:?}");
    hours(0);
}

/// `sc`'s node holds a second file of the same author, whole: `plan`, under `stream`. Its row.
async fn hold_beside(sc: &Scene, stream: &str, plan: &PlannedFile) -> RowId {
    let leaves = plan.leaves();
    let author = &sc.author.engine;
    let sth = author.sign_stream_sth(stream, &leaves, leaves.len() as u64);
    let sth = sth.await.unwrap();
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &sc.group,
        head: &sc.head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "g.bin",
        codec: None,
    };
    let address = FileAddress::Stream(stream);
    let second = file_row(&sc.author.pen, address, plan.size, None, &body, &facts).unwrap();
    let second = sc.author.engine.sign_draft(&second.draft).await.unwrap();
    let row = RowId::of_statement(&second).unwrap();
    sc.node.put_edition2_statement(&second, None).await.unwrap();
    let kept = sc.node.put_file_manifest(&row, &plan.manifest, &sth).await;
    assert_eq!(kept.unwrap(), ManifestOutcome::Stored(plan.manifest_sha256));
    for (seq, bytes) in plan.chunks.iter().enumerate() {
        let put = sc.node.put_file_chunk(&row, seq as u64, bytes).await;
        put.unwrap();
    }
    row
}

/// The same bytes posted twice are two streams under one manifest (v63.9.0). One is withdrawn, and the other stays whole. Then
/// it is withdrawn too, and all goes.
#[tokio::test]
async fn a_withdrawal_beside_the_same_file() {
    let _alone = SERIAL.lock().await;
    let folder = tempfile::tempdir().unwrap();
    let node = person(0x61, &dsn(&folder)).await.engine;
    let sc = scene(folder, node, false).await;
    let stream = format!("file-{}", hex::encode([8; 32]));
    let bytes = sc.plan.chunks.concat();
    let plan = plan_file(&stream, &bytes, 20_000, None).unwrap();
    assert_eq!(plan.manifest_sha256, sc.plan.manifest_sha256);
    let row = hold_beside(&sc, &stream, &plan).await;
    let withdrawal = withdraw_chat(&sc.author, &sc.file, &sc.head).await;
    let put = sc.node.put_edition2_statement(&withdrawal, None).await;
    put.unwrap();
    assert_eq!(sc.held().await, [true; 4]);
    let read = sc.node.read_file(&row, &[]).await.unwrap();
    assert!(read.is_some_and(|b| b == bytes));
    let second = sc.node.federation_directory().edition2_voices(&row).await;
    let withdrawal = withdraw_chat(&sc.author, &second.unwrap()[0], &sc.head).await;
    let put = sc.node.put_edition2_statement(&withdrawal, None).await;
    put.unwrap();
    assert_eq!(sc.held().await, [false; 4]);
}

/// The new store alone: the same, and facts of the second file are lost before the first is withdrawn. As long as the places of its
/// chunks, its links or the stream's own list name the second stream, all stays. Where none of them does, the row of the second file
/// still states the same size, so the bytes wait for whoever may decide (`bytes_left`). The answers it went by are counted in `news()`.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_withdrawal_beside_the_same_file_whose_facts_are_lost() {
    use ciris_persist::store::ceg::{for_tests, BytesLeft, CegBackend, WhyLeft};
    use sha2::{Digest as _, Sha256};
    let _alone = SERIAL.lock().await;
    // all but the first spoil records in the files
    const LINKS: u8 = 1;
    const PLACES: u8 = 2;
    const SPOILT: u8 = 3;
    const ALL: u8 = 4;
    for lost in [LINKS, PLACES, SPOILT, ALL] {
        let folder = tempfile::tempdir().unwrap();
        let node = person(0x61, &dsn(&folder)).await.engine;
        let sc = scene(folder, node, false).await;
        let stream = format!("file-{}", hex::encode([8; 32]));
        let bytes = sc.plan.chunks.concat();
        let plan = plan_file(&stream, &bytes, 20_000, None).unwrap();
        let row = hold_beside(&sc, &stream, &plan).await;
        let withdrawal = withdraw_chat(&sc.author, &sc.file, &sc.head).await;
        let Scene {
            folder,
            node,
            blobs,
            ..
        } = sc;
        drop(node);

        let store = folder.path().join("node.db.ceg");
        let second = Sha256::digest(&stream);
        if lost == LINKS {
            // these and no others
            let open = CegBackend::open(&store).await.unwrap();
            let below = open.for_tests();
            for space in ["STREAM_OF_CHUNK", "DAG_CHUNK", "DAG_OF_CHUNK"] {
                let keys = below.fact_keys(space).await.unwrap();
                let of_second = |k: &Vec<u8>| k.windows(32).any(|w| w == &second[..]);
                let keys: Vec<_> = keys.into_iter().filter(of_second).collect();
                assert_eq!(keys.len(), 3, "{space}");
                for key in keys {
                    below.delete_fact(space, &key).await.unwrap();
                }
            }
            drop(open);
            for_tests::say_facts_were_lost(&store).unwrap();
        }
        let mut keys: Vec<Vec<u8>> = vec![];
        if lost != LINKS {
            keys.extend(blobs[1..].iter().map(|c| [&c[..], &second].concat()));
        }
        if lost >= SPOILT {
            keys.push([&blobs[0][..], &second].concat());
        }
        if lost == ALL {
            keys.push([&second[..], &blobs[0]].concat());
        }
        for key in keys {
            assert!(for_tests::lose_fact(&store, &key).unwrap() > 0);
            // that took the index, and an open makes it again
            drop(CegBackend::open(&store).await.unwrap());
        }
        let below = CegBackend::open(&store).await.unwrap();
        assert!(!below.for_tests().absence_is_sure());
        let node = person(0x61, &dsn(&folder)).await.engine;
        node.set_local_device_keys(Default::default())
            .await
            .unwrap();
        node.put_edition2_statement(&withdrawal, None)
            .await
            .unwrap();
        let held = node.has_blobs(&blobs).await.unwrap();
        assert_eq!(held, [true; 4], "{lost}");
        let left = node.bytes_left().await.unwrap();
        let another = |l: &BytesLeft| matches!(&l.why, WhyLeft::AnotherFileMayHaveThem { row: r } if *r == row.0);
        assert_eq!(
            left.len(),
            if lost == ALL { 4 } else { 0 },
            "{lost}: {left:?}"
        );
        assert!(left.iter().all(another), "{lost}: {left:?}");
        for read in ["stream_positions_of_chunk", "streams_of_manifest"] {
            assert!(below.for_tests().may_have_lacked(read) > 0, "{read}");
        }
        if lost != ALL {
            let read = node.read_file(&row, &[]).await.unwrap();
            assert!(read.is_some_and(|b| b == bytes), "{lost}");
        }
    }
}

/// The new store alone: two files have a chunk in common, and the facts that say so for the second one are lost. The first
/// is withdrawn. As long as the second one's manifest is held, the chunk stays, also where nothing says any more of which
/// stream that manifest is; where it is lost too, the chunk goes.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_withdrawal_beside_a_file_whose_links_are_lost() {
    use ciris_persist::store::ceg::{for_tests, CegBackend};
    use sha2::{Digest as _, Sha256};
    let _alone = SERIAL.lock().await;
    for lost in ["the place", "every link", "its manifest too"] {
        let its_manifest_too = lost == "its manifest too";
        let folder = tempfile::tempdir().unwrap();
        let node = person(0x61, &dsn(&folder)).await.engine;
        let sc = scene(folder, node, false).await;
        // the second file begins with the first chunk of the first one
        let bytes = [&sc.plan.chunks[0][..], &[7; 20_000]].concat();
        let stream = format!("file-{}", hex::encode([8; 32]));
        let plan = plan_file(&stream, &bytes, 20_000, None).unwrap();
        let shared = sc.blobs[1];
        let leaves = plan.leaves();
        assert_eq!(leaves[0], shared);
        hold_beside(&sc, &stream, &plan).await;
        let withdrawal = withdraw_chat(&sc.author, &sc.file, &sc.head).await;
        let Scene {
            folder,
            node,
            blobs,
            ..
        } = sc;
        drop(node);

        let store = folder.path().join("node.db.ceg");
        if lost == "every link" {
            let below = CegBackend::open(&store).await.unwrap();
            let of = Sha256::digest(&stream);
            let mut links = vec![("DAG_OF_STREAM", [&of[..], &plan.manifest_sha256].concat())];
            links.extend((0..2u64).map(|seq| {
                let link = [&plan.manifest_sha256[..], &of, &seq.to_be_bytes()].concat();
                ("DAG_CHUNK", link)
            }));
            for (space, key) in links {
                let there = below.for_tests().fact(space, &key).await.unwrap();
                assert!(there.is_some(), "{space}");
                below.for_tests().delete_fact(space, &key).await.unwrap();
            }
        }
        let place = [&shared[..], &Sha256::digest(&stream)].concat();
        assert!(for_tests::lose_fact(&store, &place).unwrap() > 0);
        if its_manifest_too {
            // that took the index, and an open makes it again
            drop(CegBackend::open(&store).await.unwrap());
            assert!(for_tests::lose_fact(&store, &plan.manifest_sha256).unwrap() > 0);
        }
        let below = CegBackend::open(&store).await.unwrap();
        assert!(!below.for_tests().absence_is_sure());
        let node = person(0x61, &dsn(&folder)).await.engine;
        node.set_local_device_keys(Default::default())
            .await
            .unwrap();
        let unsure = || {
            let news = node.store_news().unwrap();
            let given: u64 = news.answers.iter().map(|a| a.given).sum();
            let waits: Vec<_> = news.waiting.iter().map(|w| (w.read, w.times)).collect();
            (given, waits)
        };
        let before = unsure();
        node.put_edition2_statement(&withdrawal, None)
            .await
            .unwrap();
        let after = unsure();
        assert!(after.0 > before.0, "the withdrawal was told as unsure");
        // only here the delete itself has to wait: the other links say the file to whoever asks before it
        let waits = match lost {
            "every link" => vec![("a chunk left that a held file may still need", 1)],
            _ => vec![],
        };
        assert_eq!((before.1, after.1), (vec![], waits), "{lost}");
        // the rest of the first file is gone either way
        let held = node.has_blobs(&blobs[1..]).await.unwrap();
        assert_eq!(held, [!its_manifest_too, false, false], "{lost}");
        let mark = plan.chunks[0][9_000..9_040].to_vec();
        let there = !found_on_disk(folder.path(), &[mark]).is_empty();
        assert_eq!(there, !its_manifest_too);
    }
}
