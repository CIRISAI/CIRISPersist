//! A gate for a chunk of a file LOOKS at the file's manifest, and that is no write
//! (CIRISPersist#1389), on both backends.
//!
//! The manifest was read with `get_blob`, which counts each read in the row: on sqlite in a
//! transaction on the one writing connection, on postgres with an UPDATE. So a gate waited for
//! every chunk being stored, and one gate for another.
//!
//! (1) While somebody else writes, the gates answer all the same: on sqlite the file's write lock is
//!     held by another connection, on postgres the manifest's row.
//! (2) A hundred gate calls leave the count of the manifest as it was. A host that asks for the
//!     blob, or for the file's manifest, is counted as before.
//!
//! Postgres on `CIRIS_PERSIST_TEST_PG_URL`, skipped (printed) without it.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::chunks::{plan_file, ChunkOutcome, ManifestOutcome};
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, Pen, RoomVoice,
};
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
use std::time::Duration;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "chunk-gate").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("chunk-gate-{seed}"),
        Some(Arc::new(mldsa)),
        Some("chunk-gate".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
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

/// A room of two, a file of five chunks, all of it held.
struct Scene {
    a: Person,
    b: Person,
    file: RowId,
    sid: String,
    size: u64,
    chunk: [u8; 32],
    manifest: [u8; 32],
}

async fn scene(dsn: &str, base: u64) -> Scene {
    let a = person(0xC1, dsn).await;
    let b = person(0xC2, dsn).await;
    let e = &a.engine;
    for p in [&a, &b] {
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
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chunks",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &sha(&base.to_be_bytes()),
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

    let bytes: Vec<u8> = b"a file of chunks "
        .iter()
        .copied()
        .cycle()
        .take(45_000)
        .collect();
    let sid = stream_id(&a.pen.iss, &sha(&(base ^ 1).to_be_bytes()));
    let plan = plan_file(&sid, &bytes, 10_000, None).expect("plan");
    let n = plan.chunks.len() as u64;
    let sth = e
        .sign_stream_sth(&sid, &plan.leaves(), n)
        .await
        .expect("head");
    let row = file_row(
        &a.pen,
        FileAddress::Stream(&sid),
        plan.size,
        None,
        &FileBody::Public {
            format: "application/octet-stream",
            name: "big.bin",
            codec: None,
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 1000,
        },
    )
    .expect("file row");
    let st = sign(&a, &row.draft).await;
    let file = RowId::of_statement(&st).unwrap();
    e.put_edition2_statement(&st, None).await.expect("file row");
    assert_eq!(
        e.put_file_manifest(&file, &plan.manifest, &sth)
            .await
            .unwrap(),
        ManifestOutcome::Stored(plan.manifest_sha256)
    );
    for (i, c) in plan.chunks.iter().enumerate() {
        assert_eq!(
            e.put_file_chunk(&file, i as u64, c).await.unwrap(),
            ChunkOutcome::Stored(sha(c))
        );
    }
    let chunk = sha(&plan.chunks[2]);
    Scene {
        a,
        b,
        file,
        sid,
        size: plan.size,
        chunk,
        manifest: plan.manifest_sha256,
    }
}

impl Scene {
    /// What both gates say of the chunk, as tokens.
    async fn gates(&self) -> (String, String) {
        let (a, b) = (&self.a.pen.iss, &self.b.pen.iss);
        let e = &self.a.engine;
        let take = e
            .may_receive_file_blob(a, b, &self.sid, &self.chunk, &link(b, self.size))
            .await
            .expect("may receive");
        let give = e
            .may_offer_file_blob(a, b, &self.sid, &self.chunk, &link(b, self.size), true)
            .await
            .expect("may offer");
        (take.word().to_string(), give.word().to_string())
    }

    /// Both gates, in a time that a wait for the writer would not keep.
    async fn gates_now(&self, said: &(String, String)) {
        let got = tokio::time::timeout(Duration::from_secs(3), self.gates())
            .await
            .expect("a gate waited for a write that is not its own");
        assert_eq!(&got, said, "the gates say what they said");
    }

    /// (2), with `count` the store's own count of the manifest.
    async fn looks_do_not_count<F, Fut>(&self, count: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = i64>,
    {
        let e = &self.a.engine;
        let before = count().await;
        for _ in 0..50 {
            self.gates().await;
        }
        assert_eq!(count().await, before, "a hundred gate calls are no use");
        e.file_manifest(&self.file).await.unwrap().expect("held");
        let given = count().await;
        assert!(given > before, "the host was given the manifest");
        e.file_bytes(&self.manifest).await.unwrap();
        assert!(count().await > given, "the host asked for the blob");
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
/// (never the shared one), dropped by [`drop_pg`].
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
fn a_chunks_gate_writes_nothing_sqlite() {
    big(|| async {
        let home = tempfile::tempdir().expect("a folder");
        let path = home.path().join("gate.db");
        let s = Box::pin(scene(
            &format!("sqlite:///{}", path.display()),
            fresh_base(),
        ))
        .await;
        // Asked once before: what a first question writes down (the proofs of the voices it
        // read) is not what is tested here.
        let said = s.gates().await;
        let other = rusqlite::Connection::open(&path).expect("another connection");
        other.busy_timeout(Duration::from_secs(10)).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").expect("the writer");
        s.gates_now(&said).await;
        other.execute_batch("ROLLBACK").unwrap();
        let count = || async {
            other
                .query_row(
                    "SELECT access_count FROM federation_blobs WHERE sha256 = ?1",
                    [&s.manifest[..]],
                    |r| r.get::<_, i64>(0),
                )
                .expect("the manifest's row")
        };
        s.looks_do_not_count(count).await;
    });
}

#[test]
fn a_chunks_gate_writes_nothing_postgres() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let s = Box::pin(scene(&dsn, fresh_base())).await;
        let said = s.gates().await;
        let (other, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
            .await
            .expect("another connection");
        tokio::spawn(conn);
        other.batch_execute("BEGIN").await.unwrap();
        other
            .execute(
                "SELECT 1 FROM cirislens.federation_blobs WHERE sha256 = $1 FOR UPDATE",
                &[&s.manifest.to_vec()],
            )
            .await
            .expect("the manifest's row");
        s.gates_now(&said).await;
        other.batch_execute("ROLLBACK").await.unwrap();
        let count = || async {
            other
                .query_one(
                    "SELECT access_count::int8 FROM cirislens.federation_blobs WHERE sha256 = $1",
                    &[&s.manifest.to_vec()],
                )
                .await
                .expect("the manifest's row")
                .get::<_, i64>(0)
        };
        s.looks_do_not_count(count).await;
        drop_pg(&base, &name).await;
    });
}
