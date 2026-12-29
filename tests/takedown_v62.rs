//! v62.0.3 (lane-takedown) — the duty holder's takedown on the v62 statement
//! layer, witnessed on BOTH backends (CC 4.5.3, CC 4.5.5):
//!
//! - a moderator's `takedown_notice:community_standards:v1` passes Verify;
//!   a non-holder's passes Verify too and does not count (the rule crate);
//! - executing it withholds the blob, and a small file's row whole;
//! - another node applying the replicated notice (the sweep) does the same;
//! - a re-offer is refused `purge_tombstoned`; `purge_withheld` reads it;
//! - finalize before the window is `purge_not_settled`, after it deletes;
//! - a `review` holder's reversal lifts it (a non-holder's does not).
//!
//! The scenario moves the module clock (`host::clock`), so the two backends'
//! scenarios run one at a time (`SERIAL`).

#![cfg(feature = "sqlite")]

#[path = "common/on_disk.rs"]
mod on_disk;

#[path = "common/lose_a_purge.rs"]
mod lose_a_purge;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, reconsideration, takedown_notice, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GroupKind, Pen, Reconsideration, RoomVoice,
    TakedownNotice,
};
use ciris_persist::ask::seats::{group_id32, room_member, takedown_reading, Member};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

// ------------------------------------------------------------------ clock

/// The system clock moved by an offset the scenario sets.
struct OffsetClock(AtomicI64);

impl ciris_persist::host::clock::Clock for OffsetClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::seconds(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn clock() -> &'static Arc<OffsetClock> {
    static C: OnceLock<Arc<OffsetClock>> = OnceLock::new();
    C.get_or_init(|| {
        let c = Arc::new(OffsetClock(AtomicI64::new(0)));
        ciris_persist::host::clock::install(c.clone());
        c
    })
}

fn set_days(d: i64) {
    clock().0.store(d * 86_400, Ordering::SeqCst);
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ------------------------------------------------------------------ persons

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "takedown").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("takedown-{seed}"),
        Some(Arc::new(mldsa)),
        Some("takedown".into()),
    ))
}

async fn person(seed: u8) -> Person {
    let s = signer(seed);
    let engine = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&s)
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

fn parts(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor")
}

/// Verify's verdict (as `tests/produce_drafts.rs`): the row id when Valid.
fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory) -> Digest32 {
    let payload = parts(statement);
    let mut ctx = SelectContext {
        act: Some(if payload.get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        ..SelectContext::default()
    };
    // A takedown notice's authorship cell reads `group` and `seats`: for an
    // authored notice, the authored arm (`typed::fill_context_from_bytes`,
    // what a re-admission reads).
    ciris_persist::federation::edition2::typed::fill_context_from_bytes(statement, &mut ctx);
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        FamilyVerdict::Waiting(m) => panic!("{what}: Verify says Waiting on {m:?}"),
        FamilyVerdict::Invalid(i) => panic!("{what}: Verify says Invalid: {i:?}"),
        FamilyVerdict::FamilyInvalid(f) => panic!("{what}: Verify says FamilyInvalid: {f:?}"),
    }
}

fn token_of(e: &Error) -> &str {
    match e {
        Error::PurgeRefused { token, .. } => token,
        other => panic!("not a PurgeRefused: {other:?}"),
    }
}

async fn put(e: &Engine, st: &[u8]) {
    e.put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|err| panic!("the door keeps it: {err:?}"));
}

/// Whether node `e` holds the blob `sha` in its byte store.
async fn holds(e: &Engine, sha: &[u8; 32]) -> bool {
    use ciris_persist::ask::blobs::has;
    if let Some(b) = e.sqlite_backend() {
        return has(b.as_ref(), &[*sha]).await.unwrap()[0];
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return has(b.as_ref(), &[*sha]).await.unwrap()[0];
    }
    #[cfg(feature = "postgres")]
    if let Some(b) = e.postgres_backend() {
        return has(b.as_ref(), &[*sha]).await.unwrap()[0];
    }
    panic!("no backend")
}

// ------------------------------------------------------------------ nodes

/// A node on the backend under test: its own store, its own key.
type NodeMaker = Box<dyn Fn(u8) -> std::pin::Pin<Box<dyn std::future::Future<Output = Engine>>>>;

/// v62.0.5 — the SQLite nodes' directory: each node is a file here, so the
/// finalize steps can scan the disk for what they erased (the erasure floor).
static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn sqlite_nodes() -> NodeMaker {
    let home = HOME
        .get_or_init(|| tempfile::tempdir().expect("home").keep())
        .clone();
    Box::new(move |seed| {
        let dsn = format!(
            "sqlite:///{}",
            home.join(format!("node-{seed:02x}.db")).display()
        );
        Box::pin(async move {
            Engine::with_signer_pre_genesis(signer(seed), &dsn)
                .await
                .expect("sqlite node")
        })
    })
}

/// Whether the running scenario's nodes are the files under [`HOME`]. The
/// two backends' tests share one process under `cargo test`, and `HOME`
/// outlives the SQLite one: without this the Postgres scenario scanned the
/// files the SQLite scenario left behind (its last step holds the small file
/// again), and read its own erasure as failed.
static ON_FILES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn on_files() -> bool {
    ON_FILES.load(Ordering::SeqCst)
}

/// The files of node `seed` (its store, -wal, -shm) that hold `mark`; empty
/// off SQLite.
fn on_disk(seed: u8, mark: &[u8]) -> Vec<String> {
    if !on_files() {
        return Vec::new();
    }
    let Some(home) = HOME.get() else {
        return Vec::new();
    };
    // the store, its -wal and -shm; on the CEG store the folder `node-..db.ceg`
    let prefix = format!("node-{seed:02x}.db");
    let of_node: Vec<_> = std::fs::read_dir(home)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    let hits = on_disk::search(&of_node, &[mark.to_vec()]).hits;
    hits.into_iter().map(|(file, _)| file).collect()
}

// ------------------------------------------------------------------ the scenario

fn big_bytes(tag: &[u8]) -> Vec<u8> {
    tag.iter().copied().cycle().take(20_000).collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

#[allow(clippy::too_many_lines)]
async fn scenario(nodes: NodeMaker) {
    set_days(0);
    let a = person(0xA1).await; // the moderator: holds `takedown`
    let b = person(0xB2).await; // the reviewer: holds `review`
    let c = person(0xC3).await; // the author
    let mut kd = KeyRecordDirectory::new();
    for p in [&a, &b, &c] {
        kd.insert(p.record.clone()).expect("record");
    }
    let node = nodes(0xD1).await;
    let node2 = nodes(0xD2).await;
    let mut replicated: Vec<Vec<u8>> = Vec::new();
    for p in [&a, &b, &c] {
        put(&node, &p.record).await;
        replicated.push(p.record.clone());
    }
    // The room: three founders; `takedown` held by a, `review` by b.
    let founders: Vec<Founder> = [&a, &b, &c]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let td: &[&str] = &[a.pen.iss.as_str()];
    let rv: &[&str] = &[b.pen.iss.as_str()];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "takedowns",
            founders: &founders,
            duty_holders: &[("moderate", td), ("takedown", td), ("review", rv)],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[7; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &founded.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).unwrap()).await;
    let fc = sign(&c, &further_voice(&fa, &c.pen).unwrap()).await;
    let head = verdict("founding", &fa, &kd);
    for s in [&fa, &fb, &fc] {
        put(&node, s).await;
        replicated.push(s.clone());
    }
    let gid = group_id32(&founded.group).unwrap();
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
    let public = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let file = |bytes: &[u8], in_row: bool, at: u64| {
        let digest = format!("sha256:{}", hex::encode(sha(bytes)));
        file_row(
            &c.pen,
            FileAddress::Digest(&digest),
            bytes.len() as u64,
            in_row.then_some(bytes),
            &public,
            &facts(at),
        )
        .expect("file row")
    };
    // A large file (its bytes a blob) and a small one (its bytes in its row).
    let big = big_bytes(b"large file ");
    let big_draft = file(&big, false, 2000);
    // The digest of the file's blind name (CC 2.6.1.10: `name` is minted as a
    // disclosure): what CIRISVerify's `disclosure::open` yields, and what a
    // takedown may cite as its `content_sha256` (CC C18).
    let name_digests = big_draft.disclosures.digests();
    assert_eq!(
        name_digests.len(),
        1,
        "the file's name is its one blind member"
    );
    let name_digest = name_digests[0];
    let big_row_st = sign(&c, &big_draft.draft).await;
    let big_row = RowId(verdict("big file row", &big_row_st, &kd));
    put(&node, &big_row_st).await;
    replicated.push(big_row_st.clone());
    node.put_file_bytes(&big_row, &big)
        .await
        .expect("bytes kept");
    let small = b"a small file TAKEDOWN-FLOOR-SMALL".to_vec();
    let small_row_st = sign(&c, &file(&small, true, 2100).draft).await;
    let small_row = RowId(verdict("small file row", &small_row_st, &kd));
    put(&node, &small_row_st).await;
    replicated.push(small_row_st.clone());

    let notice_of = |by: &Person, row: &RowId, s: &[u8; 32], at: u64| {
        let s = *s;
        let holders: Vec<&str> = vec![c.pen.iss.as_str()];
        takedown_notice(
            &by.pen,
            &TakedownNotice {
                legal_basis: "community_standards",
                kind: GroupKind::Community,
                group: &founded.group,
                head: &head,
                content_row: &row.0,
                content_sha256: &s,
                content_holders: &holders,
                claimant: &by.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "breaks the room's standards",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("notice draft")
    };
    let notice =
        |by: &Person, row: &RowId, bytes: &[u8], at: u64| notice_of(by, row, &sha(bytes), at);

    let big_sha = sha(&big);
    let dir = node.federation_directory();
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir.as_ref(), &b.pen.iss, &big_row, &big_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::Yes,
        "served before the takedown"
    );
    // (1) A NON-HOLDER's notice passes Verify and does not count.
    let bad_st = sign(&b, &notice(&b, &big_row, &big, 3000)).await;
    let bad = RowId(verdict("a non-holder's notice", &bad_st, &kd));
    put(&node, &bad_st).await;
    replicated.push(bad_st.clone());
    let r = takedown_reading(node.federation_directory().as_ref(), &bad)
        .await
        .expect("reading");
    assert!(
        !r.concluded && !r.in_force,
        "a non-holder's notice does not count: {r:?}"
    );
    let e = node.takedown_tombstone(&bad).await.expect_err("refused");
    assert_eq!(token_of(&e), "takedown_unauthorised");
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir.as_ref(), &b.pen.iss, &big_row, &big_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::Yes,
        "a notice that does not count withholds nothing"
    );

    // (2) The moderator's notice passes Verify and counts.
    let n1_st = sign(&a, &notice(&a, &big_row, &big, 3100)).await;
    let n1 = RowId(verdict("the moderator's notice", &n1_st, &kd));
    put(&node, &n1_st).await;
    replicated.push(n1_st.clone());
    let r = takedown_reading(node.federation_directory().as_ref(), &n1)
        .await
        .expect("reading");
    assert!(
        r.concluded && r.in_force,
        "the moderator's notice is in force: {r:?}"
    );
    assert_eq!(r.of, Some(big_row));
    // A takedown citing the file's BLIND name digest names the same file row
    // (Kernel `FileRow::names_digest`); one citing a digest the row neither
    // addresses nor commits to names none, and concludes nothing.
    let by_name = sign(&a, &notice_of(&a, &big_row, &name_digest, 3120)).await;
    let by_name_id = RowId(verdict("a notice citing the blind name", &by_name, &kd));
    put(&node, &by_name).await;
    let r = takedown_reading(node.federation_directory().as_ref(), &by_name_id)
        .await
        .expect("reading");
    assert_eq!(
        r.of,
        Some(big_row),
        "the blind name digest names the file row"
    );
    assert!(r.concluded && r.in_force, "{r:?}");
    let strange = sign(&a, &notice_of(&a, &big_row, &[0x5A; 32], 3130)).await;
    let strange_id = RowId(verdict(
        "a notice citing no digest of the row",
        &strange,
        &kd,
    ));
    put(&node, &strange).await;
    let r = takedown_reading(node.federation_directory().as_ref(), &strange_id)
        .await
        .expect("reading");
    assert_eq!(r.of, None, "a digest the row does not name names no row");
    assert!(!r.concluded, "{r:?}");
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir.as_ref(), &b.pen.iss, &big_row, &big_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::No,
        "withheld once a notice that counts is held (CC 4.5.3), executed or not"
    );
    // Executing it marks the blob (kept until the window closes).
    let rep = node.takedown_tombstone(&n1).await.expect("executed");
    assert!(rep.tombstoned);
    assert_eq!(rep.notice_id, hex::encode(n1.0));
    let again = node.takedown_tombstone(&n1).await.expect("resumed");
    assert!(!again.tombstoned, "idempotent on the notice");
    assert!(holds(&node, &big_sha).await, "withheld, not yet deleted");
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir.as_ref(), &b.pen.iss, &big_row, &big_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::No,
        "never served while the tombstone stands"
    );
    assert_eq!(
        node.purge_withheld(&big_sha).await.unwrap(),
        Some(hex::encode(n1.0))
    );
    // A re-offer of the bytes is refused.
    let e = node
        .put_file_bytes(&big_row, &big)
        .await
        .expect_err("re-offer refused");
    match e {
        ciris_persist::ask::blobs::BlobPlaneError::Directory(d) => {
            assert_eq!(token_of(&d), "purge_tombstoned");
        }
        other => panic!("not a refusal: {other:?}"),
    }

    // (3) The small file: its row is withheld whole and its re-offer refused.
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    assert_eq!(
        may_receive(dir.as_ref(), &small_row, &b.pen.iss)
            .await
            .unwrap(),
        MayReceive::Yes
    );
    let n2_st = sign(&a, &notice(&a, &small_row, &small, 3200)).await;
    let n2 = RowId(verdict("the small file's notice", &n2_st, &kd));
    put(&node, &n2_st).await;
    replicated.push(n2_st.clone());
    node.takedown_tombstone(&n2).await.expect("executed");
    assert_eq!(
        may_receive(dir.as_ref(), &small_row, &b.pen.iss)
            .await
            .unwrap(),
        MayReceive::No,
        "a small file's row is withheld whole"
    );
    let e = node
        .put_edition2_statement(&small_row_st, None)
        .await
        .expect_err("a re-offered small file is refused");
    assert_eq!(token_of(&e), "purge_tombstoned");

    // (4) Another member's node applies the replicated notices (the sweep).
    // The bytes come before the notice: after it they are refused.
    for s in &replicated {
        put(&node2, s).await;
        if *s == big_row_st {
            let kept = node2.put_file_bytes(&big_row, &big).await;
            kept.expect("node2 holds the bytes");
        }
    }
    let sw = node2.takedown_sweep().await.expect("sweep");
    let mut executed: Vec<String> = sw.executed.iter().map(|r| r.notice_id.clone()).collect();
    executed.sort();
    let mut want = vec![hex::encode(n1.0), hex::encode(n2.0)];
    want.sort();
    assert_eq!(executed, want, "the sweep executes the notices in force");
    assert_eq!(
        sw.skipped,
        vec![(hex::encode(bad.0), "takedown_unauthorised".to_owned())]
    );
    let dir2 = node2.federation_directory();
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir2.as_ref(), &b.pen.iss, &big_row, &big_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::No
    );
    assert_eq!(
        may_receive(dir2.as_ref(), &small_row, &b.pen.iss)
            .await
            .unwrap(),
        MayReceive::No
    );
    assert!(node2.takedown_sweep().await.unwrap().executed.is_empty());

    // (5) Finalize: held before the window, deletes after it.
    let e = node
        .purge_finalize(&hex::encode(n1.0))
        .await
        .expect_err("not settled");
    assert_eq!(token_of(&e), "purge_not_settled");
    set_days(31);
    let f = node
        .purge_finalize(&hex::encode(n1.0))
        .await
        .expect("finalized");
    assert_eq!(f.blobs_evicted, 1);
    assert!(!holds(&node, &big_sha).await, "the bytes are gone");
    // v62.0.5 — gone from the disk too (the erasure floor), when the store
    // is a file: nothing of them in the database, its -wal or its -shm.
    let big_mark = &big[..33];
    assert!(
        !on_files() || !on_disk(0xD2, big_mark).is_empty(),
        "the scan is live: node2 still holds the bytes it was not asked to finalize"
    );
    assert_eq!(on_disk(0xD1, big_mark), Vec::<String>::new());
    assert!(
        matches!(
            ciris_persist::ask::rows::load_row(dir.as_ref(), &big_row)
                .await
                .unwrap(),
            ciris_persist::ask::rows::Loaded::Row(_)
        ),
        "a blob's file row is kept: a takedown reaches the bytes plane only"
    );
    let r = takedown_reading(dir.as_ref(), &n1)
        .await
        .expect("still read");
    assert!(r.in_force, "the notice stays readable after finalize");
    assert!(
        !on_files() || !on_disk(0xD1, &small).is_empty(),
        "the scan is live: the small file's bytes are on disk before its finalize"
    );
    let f = node
        .purge_finalize(&hex::encode(n2.0))
        .await
        .expect("finalized");
    assert_eq!(f.rows_dropped, 1, "the small file's row is dropped whole");
    assert_eq!(
        on_disk(0xD1, &small),
        Vec::<String>::new(),
        "the dropped row's bytes are gone from the disk"
    );
    assert!(matches!(
        ciris_persist::ask::rows::load_row(dir.as_ref(), &small_row)
            .await
            .unwrap(),
        ciris_persist::ask::rows::Loaded::Absent
    ));
    // v62.0.4: the dropped row is named by its kind, nothing of its content;
    // a row that stands is not an erased row.
    let gone = node
        .erased_row(&small_row)
        .await
        .unwrap()
        .expect("the dropped row's kept set");
    assert_eq!(gone.family, "file:.version");
    assert_eq!(gone.row_type, "scores");
    assert_eq!(node.erased_row(&big_row).await.unwrap(), None);
    assert!(
        node.purge_finalize(&hex::encode(n1.0))
            .await
            .unwrap()
            .already_finalized
    );
    // The tombstone outlives the row: its kept set (CC 2.7.10, the stub
    // ruling) keeps the notice readable, a re-offer is still refused, and
    // the room still reads.
    let r = takedown_reading(dir.as_ref(), &n2)
        .await
        .expect("read over the stub");
    assert!(r.in_force && r.of == Some(small_row), "{r:?}");
    let e = node
        .put_edition2_statement(&small_row_st, None)
        .await
        .expect_err("still refused");
    assert_eq!(token_of(&e), "purge_tombstoned");
    assert!(matches!(
        room_member(
            dir.as_ref(),
            &gid,
            c.pen.kid,
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .unwrap(),
        Member::Member { .. }
    ));
    let ruling = |by: &Person, notice: &RowId, outcome: Option<&'static str>, at: u64| {
        reconsideration(
            &by.pen,
            &Reconsideration {
                grounds: "procedural_error",
                outcome,
                kind: GroupKind::Community,
                group: &founded.group,
                head: outcome.map(|_| &head),
                notice: &notice.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("reconsideration draft")
    };
    // After a reversal the dropped row reads not held and may be fetched
    // (re-offered) again.
    let lift_small = sign(&b, &ruling(&b, &n2, Some("reversed"), 3900)).await;
    verdict(
        "the reviewer's reversal of the small file",
        &lift_small,
        &kd,
    );
    put(&node, &lift_small).await;
    assert_eq!(node.purge_withheld(&sha(&small)).await.unwrap(), None);
    put(&node, &small_row_st).await;
    assert!(matches!(
        ciris_persist::ask::rows::load_row(dir.as_ref(), &small_row)
            .await
            .unwrap(),
        ciris_persist::ask::rows::Loaded::Row(_)
    ));

    // (6) A reversal lifts it: a `review` holder's counts, a non-holder's not.
    let third = big_bytes(b"third file ");
    let third_st = sign(&c, &file(&third, false, 4000).draft).await;
    let third_row = RowId(verdict("third file row", &third_st, &kd));
    put(&node, &third_st).await;
    node.put_file_bytes(&third_row, &third)
        .await
        .expect("bytes");
    let n3_st = sign(&a, &notice(&a, &third_row, &third, 4100)).await;
    let n3 = RowId(verdict("third notice", &n3_st, &kd));
    put(&node, &n3_st).await;
    node.takedown_tombstone(&n3).await.expect("executed");
    let third_sha = sha(&third);
    assert!(node.purge_withheld(&third_sha).await.unwrap().is_some());
    // The subject's FILING (no outcome) passes Verify and lifts nothing.
    let filing = sign(&c, &ruling(&c, &n3, None, 4150)).await;
    verdict("the subject's filing", &filing, &kd);
    put(&node, &filing).await;
    assert!(node.purge_withheld(&third_sha).await.unwrap().is_some());
    let wrong = sign(&a, &ruling(&a, &n3, Some("reversed"), 4200)).await;
    verdict("a non-reviewer's ruling", &wrong, &kd);
    put(&node, &wrong).await;
    assert!(
        node.purge_withheld(&third_sha).await.unwrap().is_some(),
        "a non-reviewer's reversal does not lift it"
    );
    let right = sign(&b, &ruling(&b, &n3, Some("reversed"), 4300)).await;
    verdict("the reviewer's ruling", &right, &kd);
    put(&node, &right).await;
    let r = takedown_reading(dir.as_ref(), &n3).await.expect("reading");
    assert!(r.concluded && !r.in_force, "reversed: {r:?}");
    assert_eq!(node.purge_withheld(&third_sha).await.unwrap(), None);
    assert_eq!(
        ciris_persist::ask::blobs::may_serve(dir.as_ref(), &b.pen.iss, &third_row, &third_sha)
            .await
            .unwrap(),
        ciris_persist::ask::blobs::MayServe::Yes,
        "served again"
    );
    set_days(62);
    let f = node
        .purge_finalize(&hex::encode(n3.0))
        .await
        .expect("finalized");
    assert!(
        f.voided && f.blobs_evicted == 0,
        "a reversed takedown deletes nothing"
    );
    assert!(holds(&node, &third_sha).await);

    // (7) The delete waits for a complete reading. A node that holds the
    // execution and the bytes, and not yet the notice row, refuses; once the
    // notice arrives the same call deletes.
    set_days(0);
    let node3 = nodes(0xD3).await;
    for s in &replicated {
        if *s != n1_st {
            put(&node3, s).await;
        }
    }
    node3
        .put_file_bytes(&big_row, &big)
        .await
        .expect("node3 holds the bytes");
    {
        use ciris_persist::federation::steward_purge::{
            origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
        };
        let notice_id = hex::encode(n1.0);
        let rec = format!("blob:{}", hex::encode(big_sha));
        let at = ciris_persist::host::clock::now();
        node3
            .federation_directory()
            .purge_put_execution(
                &PurgeExecution {
                    notice_id: notice_id.clone(),
                    selection_digest: selection_digest(&[rec.as_str()]),
                    claimant_key_id: a.pen.iss.clone(),
                    legal_basis: "community_standards".to_owned(),
                    record_count: 1,
                    notice_jcs: String::new(),
                    cosignatures_json: "[]".to_owned(),
                    executed_by: a.pen.iss.clone(),
                    origin: origin::REPLICATED.to_owned(),
                    executed_at: at,
                    admitted_at: at,
                    finalized_at: None,
                },
                &[PurgeTombstone {
                    notice_id,
                    ordinal: 0,
                    plane: PurgePlane::Blob,
                    record_ref: hex::encode(big_sha),
                    derived_from: None,
                }],
            )
            .await
            .expect("node3 records the execution");
    }
    set_days(31);
    let e = node3
        .purge_finalize(&hex::encode(n1.0))
        .await
        .expect_err("finalize waits for the notice row");
    assert_eq!(
        token_of(&e),
        "takedown_content_unbound",
        "finalize: an unread notice refuses"
    );
    assert!(
        holds(&node3, &big_sha).await,
        "finalize: a refused delete leaves the bytes"
    );
    put(&node3, &n1_st).await;
    let f = node3
        .purge_finalize(&hex::encode(n1.0))
        .await
        .expect("finalize: the notice arrived");
    assert_eq!(
        f.blobs_evicted, 1,
        "finalize: the delete follows the reading"
    );
    assert!(
        !holds(&node3, &big_sha).await,
        "finalize: the bytes are gone"
    );

    // (8) The records of a takedown are lost after it was carried out to its end (CIRISPersist#1389). The notice is
    // still held. Until the next sweep a peer's copy is taken in and served; then the sweep carries it out again,
    // and the end is the same. If the header is still there, no sweep does.
    if on_files() {
        let (big_id, small_id) = (hex::encode(n1.0), hex::encode(n2.0));
        for id in [&big_id, &small_id] {
            node2.purge_finalize(id).await.expect("finalized");
        }
        let room = b.pen.iss.clone();
        let (row, digest) = (big_row, big_sha);
        let served = || ciris_persist::ask::blobs::may_serve(dir2.as_ref(), &room, &row, &digest);
        use ciris_persist::ask::blobs::MayServe;
        let sweep = || async {
            let done = node2.takedown_sweep().await.expect("sweep").executed;
            done.into_iter().map(|r| r.notice_id).collect::<Vec<_>>()
        };
        assert!(node2.put_file_bytes(&big_row, &big).await.is_err());
        assert!(node2
            .put_edition2_statement(&small_row_st, None)
            .await
            .is_err());

        lose_a_purge::lose_a_purge(&node2, &big_id, true).await;
        lose_a_purge::lose_a_purge(&node2, &small_id, false).await;
        node2
            .put_file_bytes(&big_row, &big)
            .await
            .expect("taken in");
        put(&node2, &small_row_st).await;
        assert_eq!(served().await.unwrap(), MayServe::Yes);
        assert_eq!(
            may_receive(dir2.as_ref(), &small_row, &room).await.unwrap(),
            MayReceive::Yes
        );
        let no_header = "NoHeader, RunTheTakedownSweep, community_standards";
        lose_a_purge::trouble_is(&node2, &big_id, no_header).await;
        let missing = "TombstonesMissing { said: 1, held: 0 }, NoDoorToday, community_standards";
        lose_a_purge::trouble_is(&node2, &small_id, missing).await;
        assert_eq!(
            sweep().await,
            std::slice::from_ref(&big_id),
            "the one without a header"
        );
        lose_a_purge::trouble_is(&node2, &big_id, "none").await;
        assert_eq!(served().await.unwrap(), MayServe::No);
        assert_eq!(
            may_receive(dir2.as_ref(), &small_row, &room).await.unwrap(),
            MayReceive::Yes,
            "the header alone keeps the sweep from it"
        );
        set_days(62);
        let f = node2.purge_finalize(&big_id).await.expect("again");
        assert_eq!((f.blobs_evicted, f.voided), (1, false));
        assert!(!holds(&node2, &big_sha).await);
        assert!(node2.put_file_bytes(&big_row, &big).await.is_err());
        assert!(sweep().await.is_empty());
    }
    set_days(0);
}

/// The scenario on a thread it sizes itself, as the other scenario files do.
/// Its own poll frame is over a megabyte in a debug build, and the purge's
/// deepest read (the door's signature check) stands on top of it: together
/// they pass the 2 MiB a test thread has (measured at 63.4.0: 2.1 MB needed).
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
fn takedown_on_sqlite() {
    big(|| async {
        let _g = SERIAL.lock().await;
        ON_FILES.store(true, Ordering::SeqCst);
        scenario(sqlite_nodes()).await;
    });
}

#[cfg(feature = "postgres")]
#[test]
fn takedown_on_postgres() {
    big(|| async {
        let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
            eprintln!("takedown_on_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let _g = SERIAL.lock().await;
        ON_FILES.store(false, Ordering::SeqCst);
        let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
            .await
            .expect("connect to the base test database");
        tokio::spawn(conn);
        let cut = base.rfind('/').expect("dsn has a database");
        let mut names = Vec::new();
        let mut dsns = Vec::new();
        for _ in 0..3 {
            let name = format!("ciris_takedown_{}", uuid::Uuid::new_v4().simple());
            admin
                .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
                .await
                .expect("create");
            dsns.push(format!("{}/{name}", &base[..cut]));
            names.push(name);
        }
        let dsns = Arc::new(dsns);
        let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let nodes: NodeMaker = Box::new(move |seed| {
            let dsns = dsns.clone();
            let made = made.clone();
            Box::pin(async move {
                let i = made.fetch_add(1, Ordering::SeqCst);
                Engine::with_signer_pre_genesis(signer(seed), &dsns[i])
                    .await
                    .expect("postgres node")
            })
        });
        let outcome = tokio::task::LocalSet::new()
            .run_until(async move { tokio::task::spawn_local(scenario(nodes)).await })
            .await;
        for name in names {
            let _ = admin
                .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
                .await;
        }
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
    });
}
