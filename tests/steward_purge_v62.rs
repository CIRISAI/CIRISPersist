//! v62.0.3 (lane-takedown) — the STEWARD PURGE on the v62 statement layer,
//! witnessed on BOTH backends (CC 2.4.1.1, CC 3.3.2, CC 4.5.3; CC's ruling
//! that #914's tier-3 "descend" across a mesh is a `steward_purge` notice):
//!
//! - the notice is a counted row: no author, no claimant, `sub` the
//!   lineage's name, `content_sha256` the selection digest, `refs.head` the
//!   bundle in force; the door keeps it;
//! - a selection whose digest is not the notice's is refused; a key is never
//!   a record;
//! - the count is the rule crate's (Kernel K44, `erasure::purge_counted`,
//!   ciris-kernel 0.6.11): a notice whose voices are not a strict majority
//!   of the holders is `purge_unauthorised` and nothing is tombstoned.
//!
//! The count-dependent witnesses (a minority does not count; a majority
//! executes and hard-deletes after the 72 h dwell, not before; a
//! non-holder's voice does not count; a reversal restores standing and never
//! the bytes) need the `test-anchor` ceremony (holders whose keys a test
//! holds).
//!
//! The scenarios move the module clock (`host::clock`), so they run one at a
//! time (`SERIAL`).

#![cfg(feature = "sqlite")]

#[path = "common/lose_a_purge.rs"]
mod lose_a_purge;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, steward_purge_notice, ContentFacts, FileAddress, FileBody,
    Founder, Founding, GroupKind, Pen, PurgePlacement, RoomVoice, StewardPurgeNotice,
};
use ciris_persist::ask::steward::{blob_record, row_record, StewardCount};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::steward_purge::selection_digest_bytes;
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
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

fn set_hours(h: i64) {
    clock().0.store(h * 3600, Ordering::SeqCst);
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ------------------------------------------------------------------ persons

struct Person {
    pen: Pen,
    engine: Engine,
    record: Vec<u8>,
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "steward").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("steward-{seed}"),
        Some(Arc::new(mldsa)),
        Some("steward".into()),
    ))
}

/// A person: a key and its record, signed through its own scratch engine.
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
        pen: Pen { kid, iss },
        engine,
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

fn payload(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor")
}

fn row_of(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row statement")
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

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn big_bytes(tag: &[u8]) -> Vec<u8> {
    tag.iter().copied().cycle().take(20_000).collect()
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

/// A node on the backend under test, holding a genesis bundle.
type NodeMaker = Box<dyn Fn(u8) -> std::pin::Pin<Box<dyn std::future::Future<Output = Engine>>>>;

/// What the content rows are: a room of three people, a large file (its
/// bytes a blob) and a small one (its bytes in its row).
struct Content {
    big_row: RowId,
    big_row_st: Vec<u8>,
    big: Vec<u8>,
    small_row: RowId,
    small_row_st: Vec<u8>,
}

async fn content(node: &Engine, people: [&Person; 3]) -> Content {
    let [a, b, c] = people;
    for p in [a, b, c] {
        put(node, &p.record).await;
    }
    let founders: Vec<Founder> = [a, b, c]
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
            name: "purges",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).unwrap()).await;
    let fc = sign(c, &further_voice(&fa, &c.pen).unwrap()).await;
    let head: Digest32 = row_of(&fa).0;
    for s in [&fa, &fb, &fc] {
        put(node, s).await;
    }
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
    let big = big_bytes(b"mock trace ");
    let big_row_st = sign(c, &file(&big, false, 2000).draft).await;
    let big_row = row_of(&big_row_st);
    put(node, &big_row_st).await;
    node.put_file_bytes(&big_row, &big)
        .await
        .expect("bytes kept");
    let small = b"a small harness row".to_vec();
    let small_row_st = sign(c, &file(&small, true, 2100).draft).await;
    let small_row = row_of(&small_row_st);
    put(node, &small_row_st).await;
    Content {
        big_row,
        big_row_st,
        big,
        small_row,
        small_row_st,
    }
}

/// The bundle in force on `node` and the lineage's name.
async fn root(node: &Engine) -> (Digest32, String) {
    let dir = node.federation_directory();
    let r = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force");
    (
        r.bundle.expect("one bundle in force").0,
        r.family_key_id.expect("the lineage's name"),
    )
}

fn selection_of(c: &Content) -> Vec<String> {
    vec![
        row_record(&c.big_row),
        blob_record(&sha(&c.big)),
        row_record(&c.small_row),
    ]
}

/// The instant the fixture ceremony's bundle is asserted (after its seat
/// records begin): a holder speaks from its record's instant, and the roster
/// the notice's `iss` must be in is the bundle in force at the notice.
#[cfg(feature = "test-anchor")]
fn holder_epoch_ms() -> u64 {
    ciris_persist::federation::edition2::fixture_genesis::bundle_v2().asserted_at_ms
}

/// Without the ceremony no holder signs: the instants are the plain ones.
#[cfg(not(feature = "test-anchor"))]
fn holder_epoch_ms() -> u64 {
    0
}

fn notice_draft(pen: &Pen, bundle: &Digest32, lineage: &str, selection: &[String]) -> Draft {
    steward_purge_notice(
        pen,
        &StewardPurgeNotice {
            lineage,
            bundle,
            selection,
            selection_counts: Some(&[("attestation", 2), ("blob", 1)]),
            content_holders: &[],
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "mock-LLM traces that never ran",
            expires_at_ms: None,
            placement: PurgePlacement::Commons,
            asserted_at_ms: holder_epoch_ms() + 4000,
        },
    )
    .expect("notice draft")
}

// ------------------------------------------------------------------ the scenario (no count)

/// The notice's shape, the door, the digest check, and the count WAITING on
/// the crate's reading (Kernel K44) short: nothing is tombstoned.
async fn scenario_waiting(nodes: NodeMaker) {
    set_hours(0);
    let a = person(0xA1).await;
    let b = person(0xB2).await;
    let c = person(0xC3).await;
    let node = nodes(0xD1).await;
    let ct = content(&node, [&a, &b, &c]).await;
    let (bundle, lineage) = root(&node).await;
    let selection = selection_of(&ct);

    // A key is never a record of a selection.
    let mut keyed = selection.clone();
    keyed.push(format!("key:{}", hex::encode([1u8; 32])));
    let e = steward_purge_notice(
        &a.pen,
        &StewardPurgeNotice {
            lineage: &lineage,
            bundle: &bundle,
            selection: &keyed,
            selection_counts: None,
            content_holders: &[],
            jurisdiction: "US",
            good_faith_statement: "g",
            claim_text: "c",
            expires_at_ms: None,
            placement: PurgePlacement::Commons,
            asserted_at_ms: 4000,
        },
    )
    .expect_err("a key is refused");
    assert_eq!(token_of(&e), "purge_selection_malformed");

    // The notice: a counted row, no author, no claimant, sub the lineage,
    // content_sha256 the selection digest, refs.head the bundle.
    let n_st = sign(&a, &notice_draft(&a.pen, &bundle, &lineage, &selection)).await;
    let p = payload(&n_st);
    assert!(
        p.get_text("author").is_none(),
        "a counted row has no author"
    );
    assert!(
        p.get_text("claimant").is_none(),
        "a steward purge has no claimant"
    );
    assert_eq!(
        p.get_text("legal_basis").and_then(Value::as_text),
        Some("steward_purge")
    );
    let digest = selection_digest_bytes(&selection);
    assert_eq!(
        p.get_text("content_sha256"),
        Some(&ciris_verify_core::edition2::hash_digest_value(&digest))
    );
    let refs = p.get_text("refs").expect("refs");
    assert_eq!(
        refs.get_text("head"),
        Some(&ciris_verify_core::edition2::row_ref(&bundle))
    );
    assert!(
        refs.get_text("target").is_none(),
        "the CDDL names the bundle alone"
    );
    let decoded = ciris_persist::ask::rows::decode_statement(&n_st).expect("decodes");
    assert_eq!(decoded.sub, lineage, "sub is the lineage's name");
    // The door keeps it.
    put(&node, &n_st).await;
    let n = row_of(&n_st);

    // The count is the crate's (Kernel K44): one voice that holds no seat of
    // the bundle in force is short of a strict majority.
    match node.steward_purge_counted(&n).await.expect("asked") {
        StewardCount::Short { reason } => assert_eq!(reason, "rebind_count_short"),
        other => panic!("a non-holder's voice does not count: {other:?}"),
    }
    // A drifted selection is refused before the count is asked.
    let drifted = &selection[..2];
    let e = node
        .steward_purge_execute(&n, drifted, ciris_persist::ask::takedown::origin::LOCAL)
        .await
        .expect_err("a drifted selection");
    assert_eq!(token_of(&e), "purge_selection_digest_mismatch");
    // The right selection is refused unauthorised and tombstones nothing.
    let e = node
        .steward_purge_execute(&n, &selection, ciris_persist::ask::takedown::origin::LOCAL)
        .await
        .expect_err("the count is short");
    assert_eq!(token_of(&e), "purge_unauthorised");
    assert_eq!(node.purge_withheld(&sha(&ct.big)).await.unwrap(), None);
    let dir = node.federation_directory();
    assert_eq!(
        ciris_persist::ask::takedown::withheld_row(dir.as_ref(), &ct.small_row)
            .await
            .unwrap(),
        None
    );
    assert!(holds(&node, &sha(&ct.big)).await);
    let e = node
        .purge_finalize(&hex::encode(n.0))
        .await
        .expect_err("never executed");
    assert_eq!(token_of(&e), "purge_notice_unknown");
    let _ = (&ct.big_row_st, &ct.small_row_st);
}

/// The waiting scenario runs on the real genesis: Verify's test-anchor mode
/// is OFF. The counted scenario's `mock_root` turns it on for the process,
/// and under `cargo test` both scenarios share one process (each holds
/// `SERIAL`), so each scenario's node maker sets the mode it needs.
fn real_root() {
    std::env::remove_var("CIRIS_TESTING_MODE");
}

fn sqlite_nodes() -> NodeMaker {
    Box::new(|seed| {
        Box::pin(async move {
            real_root();
            Engine::with_signer(signer(seed), "sqlite::memory:")
                .await
                .expect("sqlite node")
        })
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_waits_on_sqlite() {
    let _g = SERIAL.lock().await;
    scenario_waiting(sqlite_nodes()).await;
}

/// Fresh Postgres databases for one scenario; dropped after it.
#[cfg(feature = "postgres")]
async fn on_postgres<F, Fut>(
    what: &str,
    count: usize,
    make: fn(Arc<LocalSigner>, String) -> F,
    run: fn(NodeMaker) -> Fut,
) where
    F: std::future::Future<Output = Engine> + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("{what} skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let _g = SERIAL.lock().await;
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect to the base test database");
    tokio::spawn(conn);
    let cut = base.rfind('/').expect("dsn has a database");
    let mut names = Vec::new();
    let mut dsns = Vec::new();
    for _ in 0..count {
        let name = format!("ciris_steward_{}", uuid::Uuid::new_v4().simple());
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
            make(signer(seed), dsns[i].clone()).await
        })
    });
    let outcome = tokio::task::LocalSet::new()
        .run_until(async move { tokio::task::spawn_local(run(nodes)).await })
        .await;
    for name in names {
        let _ = admin
            .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
            .await;
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

#[cfg(feature = "postgres")]
async fn pg_node(s: Arc<LocalSigner>, dsn: String) -> Engine {
    real_root();
    Engine::with_signer(s, &dsn).await.expect("postgres node")
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_waits_on_postgres() {
    on_postgres(
        "steward_purge_waits_on_postgres",
        1,
        pg_node,
        scenario_waiting,
    )
    .await;
}

// ------------------------------------------------------------------ the count (Kernel K44)

/// The fixture ceremony's holders (seeds 1, 2, 3): pens and signatures by
/// keys the test holds.
#[cfg(feature = "test-anchor")]
mod holders {
    use super::*;
    use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};

    pub fn pen(seed: u8) -> Pen {
        Pen {
            kid: kid_of(seed),
            iss: identity_ref_of(seed),
        }
    }

    pub fn sign(seed: u8, d: &Draft) -> Vec<u8> {
        d.assemble(
            test_key(seed)
                .sign(&d.sig_structure)
                .expect("a fixture key signs"),
        )
    }
}

/// The steward purge with the count read (Kernel K44, `erasure::purge_counted`).
#[cfg(feature = "test-anchor")]
#[allow(clippy::too_many_lines)]
async fn scenario_counted(nodes: NodeMaker) {
    use ciris_persist::ask::produce::{steward_purge_ruling, StewardPurgeRuling};
    use ciris_persist::ask::takedown::{origin, withheld_row};
    set_hours(0);
    let a = person(0xA1).await; // a non-holder
    let b = person(0xB2).await;
    let c = person(0xC3).await;
    let node = nodes(0xD1).await;
    let ct = content(&node, [&a, &b, &c]).await;
    let (bundle, lineage) = root(&node).await;
    let selection = selection_of(&ct);
    let big_sha = sha(&ct.big);
    let dir = node.federation_directory();

    // (1) A MINORITY (one holder of three) does not count.
    let d = notice_draft(&holders::pen(1), &bundle, &lineage, &selection);
    let n1 = holders::sign(1, &d);
    put(&node, &n1).await;
    let n = row_of(&n1);
    assert!(matches!(
        node.steward_purge_counted(&n).await.unwrap(),
        StewardCount::Short { .. }
    ));
    let e = node
        .steward_purge_execute(&n, &selection, origin::LOCAL)
        .await
        .expect_err("a minority");
    assert_eq!(token_of(&e), "purge_unauthorised");

    // (2) A NON-HOLDER's further voice does not count.
    let na = sign(&a, &further_voice(&n1, &a.pen).unwrap()).await;
    put(&node, &na).await;
    let e = node
        .steward_purge_execute(&n, &selection, origin::LOCAL)
        .await
        .expect_err("a holder and a non-holder are a minority of the holders");
    assert_eq!(token_of(&e), "purge_unauthorised");

    // (3) A MAJORITY (two holders of three) counts: tombstoned at once.
    let n2 = holders::sign(2, &further_voice(&n1, &holders::pen(2)).unwrap());
    put(&node, &n2).await;
    assert_eq!(
        node.steward_purge_counted(&n).await.unwrap(),
        StewardCount::Counted
    );
    let rep = node
        .steward_purge_execute(&n, &selection, origin::LOCAL)
        .await
        .expect("executed");
    assert!(rep.tombstoned && rep.records == 3);
    assert_eq!(
        node.purge_withheld(&big_sha).await.unwrap(),
        Some(rep.notice_id.clone())
    );
    assert_eq!(
        withheld_row(dir.as_ref(), &ct.small_row).await.unwrap(),
        Some(rep.notice_id.clone())
    );
    // A re-offer of a purged row is refused.
    let e = node
        .put_edition2_statement(&ct.small_row_st, None)
        .await
        .expect_err("re-offer refused");
    assert_eq!(token_of(&e), "purge_tombstoned");
    // Before the dwell nothing is deleted.
    set_hours(71);
    let e = node
        .purge_finalize(&rep.notice_id)
        .await
        .expect_err("not settled");
    assert_eq!(token_of(&e), "purge_not_settled");
    assert!(holds(&node, &big_sha).await);
    // After it the records go; the stubs and tombstones stay.
    set_hours(73);
    let done = node
        .purge_finalize(&rep.notice_id)
        .await
        .expect("finalized");
    assert!(!done.voided);
    assert_eq!(done.blobs_evicted, 1);
    assert_eq!(done.rows_dropped, 2);
    assert!(!holds(&node, &big_sha).await);

    // The header cannot be read any more (CIRISPersist#1389): it is made again from the held notice as it was, but for
    // whether the purge was done. The records are withheld all the while, and the sweep carries the purge out once more.
    let header = async || dir.purge_execution(&rep.notice_id).await;
    let listed = async || {
        let all = dir.list_purge_executions_since(None, 9).await;
        let all = all.expect("the list is read").into_iter();
        all.map(|h| (h.notice_id, h.admitted_at))
            .collect::<Vec<_>>()
    };
    let (done, served) = (header().await.unwrap().unwrap(), listed().await);
    if lose_a_purge::damage_the_header(&node, &rep.notice_id).await {
        assert_eq!(listed().await, served);
        assert_eq!(
            node.purge_withheld(&big_sha).await.unwrap(),
            Some(rep.notice_id.clone())
        );
        let again = header().await.unwrap().unwrap();
        let as_it_was = ciris_persist::federation::steward_purge::PurgeExecution {
            executed_at: done.admitted_at,
            origin: again.origin.clone(),
            finalized_at: None,
            ..done
        };
        assert_eq!(again, as_it_was);
        node.takedown_sweep().await.expect("sweep");
        assert!(header().await.unwrap().unwrap().finalized_at.is_some());
        assert_eq!(listed().await, served);
        let said = "CarriedOutAgain { finished: true }, AskAPeerForTheRows, steward_purge";
        lose_a_purge::trouble_is(&node, &rep.notice_id, said).await;
    }

    // (4) PINS TODAY'S DOOR ANSWER. The counted `reversed` ruling cannot be
    // admitted today: a second holder's voice on an AUTHORED reconsideration
    // is not in a role (`iss_not_in_role`). The step pins the door's answer
    // so that the fix flips it deliberately. One holder's ruling alone
    // restores nothing, and the bytes stay gone.
    let rd = steward_purge_ruling(
        &holders::pen(1),
        &StewardPurgeRuling {
            grounds: "procedural_error",
            outcome: "reversed",
            bundle: &bundle,
            notice: &n.0,
            placement: PurgePlacement::Commons,
            asserted_at_ms: holder_epoch_ms() + 5000,
        },
    )
    .unwrap();
    let r1 = holders::sign(1, &rd);
    let r2 = holders::sign(3, &further_voice(&r1, &holders::pen(3)).unwrap());
    // (i) the first holder's ruling is admitted.
    put(&node, &r1).await;
    // (ii) the second holder's voice is refused by the door.
    let refused = node
        .put_edition2_statement(&r2, None)
        .await
        .expect_err("a second holder's voice on an authored ruling is refused");
    let shown = format!("{refused:?}");
    assert!(
        shown.contains("edition2_family_invalid") && shown.contains("iss_not_in_role"),
        "the door's answer: {shown}"
    );
    // (iii) one holder's ruling restores no standing; the bytes stay gone.
    assert!(
        node.purge_withheld(&big_sha).await.unwrap().is_some(),
        "the blob is still withheld"
    );
    assert!(
        withheld_row(dir.as_ref(), &ct.small_row)
            .await
            .unwrap()
            .is_some(),
        "the row is still withheld"
    );
    assert!(!holds(&node, &big_sha).await, "the bytes do not come back");
}

/// A held reversal that cannot be counted yet (it names a bundle this node
/// does not hold) leaves a settled steward purge undeleted and open.
#[cfg(feature = "test-anchor")]
async fn scenario_unreadable_reversal(nodes: NodeMaker, damaged: bool) {
    use ciris_persist::ask::produce::{steward_purge_ruling, StewardPurgeRuling};
    use ciris_persist::ask::takedown::origin;
    set_hours(0);
    let a = person(0xA1).await;
    let b = person(0xB2).await;
    let c = person(0xC3).await;
    let node = nodes(0xD1).await;
    let ct = content(&node, [&a, &b, &c]).await;
    let (bundle, lineage) = root(&node).await;
    let selection = selection_of(&ct);
    let big_sha = sha(&ct.big);
    let d = notice_draft(&holders::pen(1), &bundle, &lineage, &selection);
    let n1 = holders::sign(1, &d);
    put(&node, &n1).await;
    let n = row_of(&n1);
    let n2 = holders::sign(2, &further_voice(&n1, &holders::pen(2)).unwrap());
    put(&node, &n2).await;
    let rep = node
        .steward_purge_execute(&n, &selection, origin::LOCAL)
        .await
        .expect("executed");
    let rd = steward_purge_ruling(
        &holders::pen(1),
        &StewardPurgeRuling {
            grounds: "procedural_error",
            outcome: "reversed",
            bundle: &[0x77; 32],
            notice: &n.0,
            placement: PurgePlacement::Commons,
            asserted_at_ms: holder_epoch_ms() + 5000,
        },
    )
    .unwrap();
    let ruling = holders::sign(1, &rd);
    put(&node, &ruling).await;
    set_hours(73);
    if damaged {
        #[cfg(feature = "ceg-under-test")]
        damage(&node, &row_of(&ruling)).await;
        let end = node.purge_finalize(&rep.notice_id).await;
        assert!(end.is_err(), "it went on: {end:?}");
        assert!(holds(&node, &big_sha).await, "nothing is deleted");
        // a peer offers it again, and it is as before
        put(&node, &ruling).await;
    }
    let e = node
        .purge_finalize(&rep.notice_id)
        .await
        .expect_err("a reversal that cannot be counted yet leaves the delete open");
    assert_eq!(token_of(&e), "takedown_content_unbound");
    assert!(
        holds(&node, &big_sha).await,
        "nothing is deleted while the reversal cannot be counted"
    );
    set_hours(0);
}

#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_unreadable_reversal_on_sqlite() {
    let _g = SERIAL.lock().await;
    scenario_unreadable_reversal(test_genesis_sqlite(), false).await;
}

#[cfg(feature = "ceg-under-test")]
async fn damage(e: &Engine, row: &RowId) {
    let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
        panic!("the switch is on");
    };
    assert_eq!(b.for_tests().damage_row(&row.0).await.expect("damaged"), 1);
}

/// The statement of the ruling that may reverse the purge is damaged: the delete rests on "nobody has reversed it", so it does not go on.
#[cfg(all(feature = "test-anchor", feature = "ceg-under-test"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_steward_purge_whose_reversal_is_damaged_deletes_nothing() {
    let _g = SERIAL.lock().await;
    scenario_unreadable_reversal(test_genesis_sqlite(), true).await;
}

#[cfg(all(feature = "test-anchor", feature = "postgres"))]
#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_unreadable_reversal_on_postgres() {
    on_postgres(
        "steward_purge_unreadable_reversal_on_postgres",
        1,
        pg_test_genesis,
        |nodes| scenario_unreadable_reversal(nodes, false),
    )
    .await;
}

/// The fixture genesis's custody evidence chains to the MOCK attestation root.
#[cfg(feature = "test-anchor")]
fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

#[cfg(feature = "test-anchor")]
fn test_genesis_sqlite() -> NodeMaker {
    Box::new(|seed| {
        Box::pin(async move {
            mock_root();
            Engine::with_signer_test_genesis(signer(seed), "sqlite::memory:")
                .await
                .expect("sqlite node")
        })
    })
}

#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_counted_on_sqlite() {
    let _g = SERIAL.lock().await;
    scenario_counted(test_genesis_sqlite()).await;
}

#[cfg(all(feature = "test-anchor", feature = "postgres"))]
async fn pg_test_genesis(s: Arc<LocalSigner>, dsn: String) -> Engine {
    mock_root();
    Engine::with_signer_test_genesis(s, &dsn)
        .await
        .expect("postgres node")
}

#[cfg(all(feature = "test-anchor", feature = "postgres"))]
#[tokio::test(flavor = "multi_thread")]
async fn steward_purge_counted_on_postgres() {
    on_postgres(
        "steward_purge_counted_on_postgres",
        1,
        pg_test_genesis,
        scenario_counted,
    )
    .await;
}
