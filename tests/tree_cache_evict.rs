//! v63.0.0 -- `Engine::evict_file_tree_cache`: the cached file-tree manifest
//! blobs (kept by `put_file_tree_bytes`) are evicted least recently served
//! first until the held bytes are within a budget; a blob whose tree row this
//! node's own key authored, a blob being served now, and (by scope) every other
//! blob kind are kept. On sqlite (a file shared by two nodes) and on postgres
//! when `CIRIS_PERSIST_TEST_PG_URL` is set. One test per backend; a test clock
//! moves the last-served minute.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]
#![allow(dead_code)]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::TreePutOutcome;
use ciris_persist::ask::produce::{further_voice, grant_acceptance, pipeline_grant, Pen};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::host::clock::{install, uninstall, Clock};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "grant-standing").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("grant-standing-{seed}"),
        Some(Arc::new(mldsa)),
        Some("grant-standing".into()),
    ))
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn owner() -> Person {
    let s = signer(0xB2);
    let engine = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn holder_pen(seed: u8) -> Pen {
    Pen {
        kid: kid_of(seed),
        iss: identity_ref_of(seed),
    }
}

fn holder_sign(seed: u8, d: &Draft) -> Vec<u8> {
    d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
}

fn parts(statement: &[u8]) -> (Value, Value) {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a tag-18 statement");
    };
    let a = inner.as_array().expect("array");
    (
        cde::decode(a[0].as_bytes().expect("protected")).expect("protected cbor"),
        cde::decode(a[2].as_bytes().expect("payload")).expect("payload cbor"),
    )
}

/// `statement` re-drafted by `pen` about `sub`, its `author` the given one.
fn redraft(statement: &[u8], pen: &Pen, sub: &str, author: &str) -> Draft {
    let (protected, payload) = parts(statement);
    let Value::Map(m) = payload else {
        panic!("payload is a map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("author") {
                (k, Value::Text(author.to_owned()))
            } else {
                (k, v)
            }
        })
        .collect();
    let text = |k: i64| {
        protected
            .get_int(k)
            .and_then(Value::as_text)
            .unwrap()
            .to_owned()
    };
    draft_row(
        &pen.kid,
        &pen.iss,
        sub,
        &text(-70001),
        &text(-70002),
        &sorted_map(m),
    )
    .expect("redraft")
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    OwnerAccepts,
    SignedByGrantee,
    AboutAnotherGrantee,
    GranteeHasNoOwner,
}

struct World {
    node: Engine,
    grant_hex: String,
    stored_answer: bool,
    node_key: String,
    bundle: [u8; 32],
    answer: RowId,
}

/// One world: the grantee node, the grant, and the acceptance of `case`.
async fn world(dsn: &str, case: Case) -> World {
    // The fixture genesis's custody evidence chains to the MOCK attestation root.
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("node");
    let owner = owner().await;
    let node_key = node.local_derived_key_id().await.expect("node key");
    node.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    node.put_edition2_statement(&owner.record, None)
        .await
        .expect("the owner's key record");
    let mut binding: [u8; 32] = [9u8; 32];
    if case != Case::GranteeHasNoOwner {
        let draft = node
            .owner_binding_draft(
                &node_key,
                &["infra:attest".to_owned()],
                &owner.pen.iss,
                &hex::encode(owner.pen.kid),
                &ciris_persist::ask::produce::BindingScope::Federation,
                None,
                now_ms() + 1_000,
            )
            .await
            .expect("binding draft");
        let signed = owner.engine.sign_draft(&draft).await.expect("owner signs");
        let out = node
            .submit_owner_binding(&signed)
            .await
            .expect("binding submitted");
        assert!(out.is_seated(), "the owner binding seats: {out:?}");
        binding = RowId::of_statement(&signed).expect("binding row").0;
    }
    // The grant: two of the three holders.
    let dir = node.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    let g = pipeline_grant(
        &holder_pen(1),
        &node_key,
        &["infra:attest"],
        &["agent"],
        &bundle,
        now_ms(),
    )
    .expect("grant");
    let g1 = holder_sign(1, &g);
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
    for st in [&g1, &g2] {
        node.put_edition2_statement(st, None).await.expect("grant");
    }
    let grant = RowId::of_statement(&g1).expect("grant row");
    // The answer.
    let ok = grant_acceptance(&owner.pen, &node_key, &grant.0, &binding, now_ms() + 2_000)
        .expect("acceptance");
    let ok = owner.engine.sign_draft(&ok).await.expect("owner signs");
    let answer = match case {
        Case::OwnerAccepts | Case::GranteeHasNoOwner => ok,
        Case::SignedByGrantee => {
            let d = redraft(&ok, &node_pen().await, &node_key, &node_key);
            node.sign_draft(&d).await.expect("grantee signs")
        }
        Case::AboutAnotherGrantee => {
            let d = redraft(&ok, &owner.pen, &owner.pen.iss, &owner.pen.iss);
            owner.engine.sign_draft(&d).await.expect("owner signs")
        }
    };
    node.submit_voice(&answer)
        .await
        .unwrap_or_else(|e| panic!("{case:?}: the door admits the answer: {e}"));
    let stored_answer = ciris_persist::ask::rows::rows_naming(dir.as_ref(), &grant)
        .await
        .expect("rows naming")
        .contains(&RowId::of_statement(&answer).expect("answer row"));
    World {
        node,
        grant_hex: hex::encode(grant.0),
        stored_answer,
        node_key,
        bundle,
        answer: RowId::of_statement(&answer).expect("answer row"),
    }
}

async fn node_pen() -> Pen {
    let (kid, iss) = signer_identity(&signer(0xD1)).await.expect("identity");
    Pen { kid, iss }
}

/// v62.6.0 (CIRISPersist#1325; CIRISServer 0.7.0) — the pipeline's
fn tree_blob(project: &str, version: &str, target: &str, paths: &[&str]) -> Vec<u8> {
    let text = |s: &str| Value::Text(s.to_owned());
    let files: Vec<Value> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            sorted_map(vec![
                (text("path"), text(p)),
                (text("size"), Value::Uint(100 + i as u64)),
                (text("sha256"), Value::Bytes(vec![(i % 250) as u8 + 1; 32])),
            ])
        })
        .collect();
    cde::encode(&sorted_map(vec![
        (text("format"), text("ciris-file-manifest/1")),
        (text("project"), text(project)),
        (text("version"), text(version)),
        (text("target"), text(target)),
        (text("tool"), text("ciris-manifest-tool/23.6.0")),
        (text("files"), Value::Array(files)),
    ]))
}

/// The tree row's draft, as the pipeline signs it over `blob`.
fn tree_draft(
    pen: &Pen,
    w: &World,
    target: &str,
    blob: &[u8],
    acceptance: &RowId,
    cites: &[[u8; 32]],
) -> (Draft, [u8; 32]) {
    use ciris_persist::ask::produce::{file_manifest, FileManifest};
    use sha2::{Digest, Sha256};
    let hash: [u8; 32] = Sha256::digest(blob).into();
    let d = file_manifest(
        pen,
        &FileManifest {
            target,
            project: "agent",
            version: "3.0.2",
            manifest_hash: &hash,
            manifest_size: u64::try_from(blob.len()).unwrap(),
            head: &w.bundle,
            stands_on: Some(&acceptance.0),
            cites,
            supersedes: None,
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("tree row draft");
    (d, hash)
}

/// A clock the test moves by whole minutes.
struct Moving(AtomicI64);
static MINUTES: AtomicI64 = AtomicI64::new(0);
impl Clock for Moving {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::minutes(MINUTES.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ORIGIN.get_or_init(std::time::Instant::now).elapsed()
    }
}

/// Submit a tree row for `target` and return its row, blob and digest.
async fn tree(w: &World, target: &str, paths: &[&str]) -> (RowId, Vec<u8>, [u8; 32]) {
    let (row, blob, hash, _) = tree_st(w, target, paths).await;
    (row, blob, hash)
}

/// As [`tree`], with the held statement.
async fn tree_st(w: &World, target: &str, paths: &[&str]) -> (RowId, Vec<u8>, [u8; 32], Vec<u8>) {
    let blob = tree_blob("agent", "3.0.2", target, paths);
    let (d, hash) = tree_draft(&node_pen().await, w, target, &blob, &w.answer, &[]);
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    w.node
        .submit_voice(&st)
        .await
        .unwrap_or_else(|e| panic!("the door admits the tree row: {e}"));
    (RowId::of_statement(&st).expect("tree row"), blob, hash, st)
}

async fn put(e: &Engine, row: &RowId, blob: &[u8], hash: [u8; 32]) {
    let out = e.put_file_tree_bytes(row, blob).await.expect("put");
    assert!(
        matches!(out, TreePutOutcome::Stored(h) | TreePutOutcome::AlreadyHeld(h) if h == hash),
        "{out:?}"
    );
}

fn minute(n: i64) {
    MINUTES.store(n, Ordering::SeqCst);
}

/// The test clock, `n` minutes from the system clock while this lives. When
/// it is dropped (a failing assertion drops it too) the process is back on
/// the system clock.
struct ClockAt;

impl ClockAt {
    fn minutes(n: i64) -> Self {
        install(Arc::new(Moving(AtomicI64::new(0))));
        minute(n);
        Self
    }
}

impl Drop for ClockAt {
    fn drop(&mut self) {
        uninstall();
        minute(0);
    }
}

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn run(dsn: &str, other_signer: u8) {
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    // The same store, held by a node whose key authored none of the trees.
    let other = Engine::with_signer_pre_genesis(signer(other_signer), dsn)
        .await
        .expect("second node");
    let (r_own, b_own, h_own) = tree(&w, "t-own", &["bin/own"]).await;
    let (r_a, b_a, h_a) = tree(&w, "t-a", &["bin/a", "lib/a.so"]).await;
    let (r_b, b_b, h_b) = tree(&w, "t-b", &["bin/b"]).await;
    let (r_c, b_c, h_c) = tree(&w, "t-c", &["bin/c", "lib/c.so", "x/c"]).await;
    let _clock = ClockAt::minutes(0);
    let sizes = |bs: &[&Vec<u8>]| bs.iter().map(|b| b.len() as u64).sum::<u64>();
    // Keep: a at minute 100, b at 101, c at 102 (non-own, through the second
    // node), the own tree at 100 (through the authoring node).
    minute(100);
    put(&w.node, &r_own, &b_own, h_own).await;
    put(&other, &r_a, &b_a, h_a).await;
    minute(101);
    put(&other, &r_b, &b_b, h_b).await;
    minute(102);
    put(&other, &r_c, &b_c, h_c).await;
    let all = sizes(&[&b_own, &b_a, &b_b, &b_c]);
    assert_eq!(w.node.file_tree_cache_held_bytes().await.unwrap(), all);

    // Serving a at minute 103 makes it the most recently served.
    minute(103);
    assert!(w.node.file_bytes(&h_a).await.unwrap().is_some());

    // LRS first: b (101), then c (102); a (103) and the own tree stay.
    let budget = all - sizes(&[&b_b]);
    let ev = other.evict_file_tree_cache(budget).await.expect("evict");
    assert_eq!(ev.evicted, vec![h_b]);
    assert_eq!(ev.bytes_freed, sizes(&[&b_b]));
    assert_eq!(ev.held_bytes, budget);
    assert_eq!(other.file_tree_cache_held_bytes().await.unwrap(), budget);
    assert!(other.file_bytes(&h_b).await.unwrap().is_none(), "not held");
    assert!(other.file_bytes(&h_c).await.unwrap().is_some());

    // An in-flight blob is skipped: c is guarded, so the pass takes a.
    let guard = other.file_tree_serve_guard(&h_c);
    let ev = other
        .evict_file_tree_cache(sizes(&[&b_own]))
        .await
        .expect("evict");
    assert_eq!(ev.evicted, vec![h_a], "c is being served, a goes");
    assert!(other.file_bytes(&h_c).await.unwrap().is_some());
    assert_eq!(ev.held_bytes, sizes(&[&b_own, &b_c]));
    drop(guard);

    // A budget of 0 evicts every blob not authored by this node's own key.
    let ev = w.node.evict_file_tree_cache(0).await.expect("evict");
    assert_eq!(ev.evicted, vec![h_c]);
    assert_eq!(ev.held_bytes, sizes(&[&b_own]));
    assert!(
        w.node.file_bytes(&h_own).await.unwrap().is_some(),
        "own kept"
    );
    assert!(w.node.file_bytes(&h_c).await.unwrap().is_none());

    // Re-put keeps it again.
    put(&other, &r_c, &b_c, h_c).await;
    assert_eq!(
        w.node.file_bytes(&h_c).await.unwrap().as_deref(),
        Some(b_c.as_slice())
    );
    assert_eq!(
        w.node.file_tree_cache_held_bytes().await.unwrap(),
        sizes(&[&b_own, &b_c])
    );
}

/// v63.0.0 -- a held, public tree row is served to any peer (`may_serve`
/// Yes: the row is held, public and not withdrawn; whether the bytes are held
/// is `file_bytes`, as for a file row), is presented as a file row at its
/// manifest digest (what Edge's `blob_plan` reads), and a pulled blob lands
/// through the tree check and is listed for eviction.
async fn serve_and_plan(dsn: &str, other_signer: u8) {
    use ciris_persist::ask::blobs::{file_row_of, may_serve, FileAddress, MayServe, PutOutcome};
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    let other = Engine::with_signer_pre_genesis(signer(other_signer), dsn)
        .await
        .expect("second node");
    let (row, blob, hash) = tree(&w, "t-serve", &["bin/s", "lib/s.so"]).await;
    let dir = other.federation_directory();
    let peer = "peer-key-not-in-any-room".to_owned();

    // The plan: the row is a file row at the manifest digest and size.
    let f = file_row_of(dir.as_ref(), &row)
        .await
        .unwrap()
        .expect("a file row");
    assert_eq!(f.address, FileAddress::Digest(hash));
    assert_eq!(f.size, blob.len() as u64);
    assert!(f.bytes.is_none() && !f.sealed);
    // Served: Yes before the bytes are held (the caller reads `file_bytes`).
    let ans = may_serve(dir.as_ref(), &peer, &row, &hash).await.unwrap();
    assert_eq!(ans, MayServe::Yes);
    assert!(other.file_bytes(&hash).await.unwrap().is_none());
    // Another digest of the row is not served.
    assert_eq!(
        may_serve(dir.as_ref(), &peer, &row, &[7u8; 32])
            .await
            .unwrap(),
        MayServe::No
    );
    // A pulled blob: other bytes refused, the manifest lands and is listed.
    assert_eq!(
        other
            .put_file_bytes(&row, b"not the manifest")
            .await
            .unwrap(),
        PutOutcome::NotTheAddress
    );
    // Edge's held check reads `blob_len`; its chunk path is taken only for a
    // `Stream` address (`chunked_row`), which a tree row never has.
    assert_eq!(other.blob_len(&hash).await.unwrap(), None);
    assert_eq!(
        other.put_file_bytes(&row, &blob).await.unwrap(),
        PutOutcome::Stored(hash)
    );
    assert_eq!(
        other.blob_len(&hash).await.unwrap(),
        Some(blob.len() as u64)
    );
    let f = file_row_of(dir.as_ref(), &row)
        .await
        .unwrap()
        .expect("file");
    assert!(
        matches!(f.address, FileAddress::Digest(_)),
        "a tree row is never chunked: {:?}",
        f.address
    );
    assert_eq!(
        other.file_tree_cache_held_bytes().await.unwrap(),
        blob.len() as u64
    );
    assert_eq!(
        may_serve(dir.as_ref(), &peer, &row, &hash).await.unwrap(),
        MayServe::Yes
    );
    // Evicted: not held; still the row's blob, so the answer is Yes and the
    // caller's `file_bytes` read says not held; a later pull lands it again.
    let ev = other.evict_file_tree_cache(0).await.unwrap();
    assert_eq!(ev.evicted, vec![hash]);
    assert!(other.file_bytes(&hash).await.unwrap().is_none());
    assert_eq!(other.blob_len(&hash).await.unwrap(), None, "blob_len: gone");
    let f = file_row_of(dir.as_ref(), &row)
        .await
        .unwrap()
        .expect("file");
    assert!(matches!(f.address, FileAddress::Digest(_)));
    assert_eq!(
        other.put_file_bytes(&row, &blob).await.unwrap(),
        PutOutcome::Stored(hash)
    );
}

fn none_small() -> [u8; 32] {
    [0x78u8; 32]
}

fn word_is(got: &str, want: &str) {
    assert!(got == want, "panicked-detail answered {got}, wanted {want}");
}

/// v63.1.0 (CIRISEdge#1128) -- a file-tree manifest row goes THROUGH the
/// receipt gates and custody, read as `file_row_of` reads it: its blob is
/// never in the row, whatever its size. A small (at most 16 KiB) and a large
/// manifest: the sender's offer and the receiver's take are `go` once the
/// sender's own `here` is held; the holder's receipt drafts; the pulled bytes
/// land. A sender with no receipt, and a digest no row names, are refused with
/// the tokens a file row gets.
async fn gates_read_tree_rows(dsn: &str, other_signer: u8) {
    use ciris_persist::ask::blobs::{may_offer_blob, may_receive_blob, own_receipt, PutOutcome};
    use ciris_persist::ask::produce::RoomVoice;
    use ciris_persist::federation::custody_ack::CustodyState;
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    let other = Engine::with_signer_pre_genesis(signer(other_signer), dsn)
        .await
        .expect("second node");
    let a_pen = node_pen().await;
    let a = a_pen.iss.clone();
    let b = other.local_derived_key_id().await.expect("b key");
    let dir_a = w.node.federation_directory();
    let dir = dir_a.as_ref();
    let link = |peer: &str, size: u64| LinkFacts {
        attributed: Some(peer.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: size,
    };
    let long: Vec<String> = (0..400)
        .map(|i| format!("usr/lib/ciris/agent/payload/file-number-{i:04}-with-a-long-name.so"))
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    for (target, paths, small) in [
        ("t-small", vec!["bin/s", "lib/s.so"], true),
        ("t-large", long, false),
    ] {
        let (row, blob, hash) = tree(&w, target, &paths).await;
        assert_eq!(
            blob.len() <= 16_384,
            small,
            "{target}: the manifest is on the expected side of 16 KiB ({})",
            blob.len()
        );
        let size = blob.len() as u64;
        let (to_b, to_a) = (link(&b, size), link(&a, size));
        let offer = |held: bool| may_offer_blob(dir, &a, &b, &hash, &to_b, held);
        let receive = || may_receive_blob(dir, &b, &a, &hash, &to_a);
        // No receipt yet: the gate reads the tree row as a file row (never
        // `bytes_in_row` / `no_file_row` / `unsolicited_blob`).
        let got = offer(true).await.unwrap().word();
        assert!(
            got == "own_receipt_pending",
            "panicked-detail {target}: offer(true) answered {got}"
        );
        word_is(offer(false).await.unwrap().word(), "bytes_not_held");
        word_is(receive().await.unwrap().word(), "sender_no_receipt");
        // The holder's own `here`, drafted from the tree row.
        let here = own_receipt(
            dir,
            &a_pen,
            &row,
            CustodyState::Here,
            RoomVoice::Public,
            now_ms() + 4_000,
        )
        .await
        .unwrap_or_else(|e| panic!("{target}: the tree row's receipt drafts: {e}"));
        let here = w.node.sign_draft(&here).await.expect("A signs");
        w.node
            .put_edition2_statement(&here, None)
            .await
            .unwrap_or_else(|e| panic!("{target}: the receipt is kept: {e}"));
        word_is(offer(true).await.unwrap().word(), "go");
        word_is(receive().await.unwrap().word(), "go");
        // On a shaped-only link a small manifest passes the plane at its true
        // size (CC 3.1.2.1: never in-row; Kernel 0.7.2 `carries_bytes`).
        if small {
            let mut shaped_b = link(&b, size);
            shaped_b.shaping = LinkShaping::ShapedOnly {
                frame_limit: u64::MAX,
            };
            let got = may_offer_blob(dir, &a, &b, &hash, &shaped_b, true)
                .await
                .unwrap()
                .word();
            word_is(got, "go");
        }
        // The pull lands the manifest on the receiver.
        // (The two nodes share one store here, so this is the first copy.)
        assert_eq!(
            other.put_file_bytes(&row, &blob).await.unwrap(),
            PutOutcome::Stored(hash),
            "{target}"
        );
        assert_eq!(other.blob_len(&hash).await.unwrap(), Some(size), "{target}");
    }
    // A stranger link (no attributed key) is refused as a file row's is: the
    // tree row has no more standing than the file row it is read as.
    {
        let (_row, blob, hash) = tree(&w, "t-stranger", &["bin/x"]).await;
        let _ = (&blob, hash);
        let mut l = link(&b, blob.len() as u64);
        l.attributed = None;
        let got = may_offer_blob(dir, &a, &b, &hash, &l, true)
            .await
            .unwrap()
            .word();
        assert!(
            got == "not_audience",
            "panicked-detail stranger: answered {got}"
        );
    }
    // A small digest no row names is still `bytes_in_row`.
    word_is(
        may_offer_blob(dir, &a, &b, &none_small(), &link(&b, 100), true)
            .await
            .unwrap()
            .word(),
        "bytes_in_row",
    );
    // A digest no row names is refused as a file row's is.
    let none = [0x77u8; 32];
    word_is(
        may_receive_blob(dir, &b, &a, &none, &link(&a, 50_000))
            .await
            .unwrap()
            .word(),
        "unsolicited_blob",
    );
    word_is(
        may_offer_blob(dir, &a, &b, &none, &link(&b, 50_000), true)
            .await
            .unwrap()
            .word(),
        "no_file_row",
    );
}

/// v63.0.0 -- (1) a `file:v1` row's `file_row_of`, `may_serve` and
/// `holders_of` answers are what they were: the tree-row reading is reached
/// only by a row that is not a file row; (2) a tree row withdrawn by its
/// author is served to nobody. Whether the door lands a tree row's withdrawal
/// is recorded in the output; the No path is asserted where it lands.
async fn file_regression_and_withdrawn(dsn: &str) {
    use ciris_persist::ask::blobs::{file_row_of, may_serve, FileAddress as Addr, MayServe};
    use ciris_persist::ask::chunks::Holders;
    use ciris_persist::ask::produce::{
        content_withdraw, file_row, found_room, ContentFacts, FileAddress, FileBody, Founder,
        Founding, GroupKind, Retraction, RoomVoice,
    };
    use sha2::Digest as _;
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    let me = w.node_key.clone();

    // A public room founded by the owner, and a large file row in it.
    let a = owner().await;
    w.node
        .put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    let base = now_ms() - 600_000;
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "tree regression",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &[0x44; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    w.node
        .put_edition2_statement(&fa, None)
        .await
        .expect("room");
    let mut large = b"a large file".to_vec();
    large.resize(64 * 1024, b'.');
    let sha: [u8; 32] = sha2::Sha256::digest(&large).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: base + 1000,
    };
    let d = file_row(
        &a.pen,
        FileAddress::Digest(&digest),
        large.len() as u64,
        None,
        &FileBody::Public {
            format: "application/octet-stream",
            name: "large.bin",
            codec: None,
        },
        &facts,
    )
    .expect("file row");
    let st = a.engine.sign_blind_draft(&d).await.expect("signs");
    let frow = RowId::of_statement(&st).unwrap();
    w.node
        .put_edition2_statement(&st, None)
        .await
        .expect("file row");
    w.node
        .put_file_bytes(&frow, &large)
        .await
        .expect("bytes kept");
    let dir = w.node.federation_directory();
    let f = file_row_of(dir.as_ref(), &frow)
        .await
        .unwrap()
        .expect("file");
    assert_eq!(f.address, Addr::Digest(sha));
    assert_eq!(f.size, large.len() as u64);
    assert!(f.bytes.is_none() && !f.sealed);
    // A member of the room is served; another digest is not.
    assert_eq!(
        may_serve(dir.as_ref(), &a.pen.iss, &frow, &sha)
            .await
            .unwrap(),
        MayServe::Yes
    );
    assert_eq!(
        may_serve(dir.as_ref(), &a.pen.iss, &frow, &[9u8; 32])
            .await
            .unwrap(),
        MayServe::No
    );
    assert_eq!(
        w.node.file_holders(&me, &frow).await.unwrap(),
        Holders::Nodes(Vec::new())
    );
    // The file's blob is no tree cache entry.
    assert_eq!(w.node.file_tree_cache_held_bytes().await.unwrap(), 0);

    // A tree row: holders_of stays NotAFile; its author's withdrawal.
    let (row, _blob, hash, tst) = tree_st(&w, "t-wd", &["bin/w"]).await;
    assert_eq!(
        w.node.file_holders(&me, &row).await.unwrap(),
        Holders::Nodes(Vec::new()),
        "v63.1.0: a tree row is read as a file row by the holders read too"
    );
    assert_eq!(
        may_serve(dir.as_ref(), &a.pen.iss, &row, &hash)
            .await
            .unwrap(),
        MayServe::Yes
    );
    let wd = content_withdraw(
        &node_pen().await,
        &Retraction {
            target_statement: &tst,
            head: &w.bundle,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms() + 10_000,
        },
    );
    let wd = wd.expect("the producer drafts a tree row's withdraw");
    let wst = w.node.sign_draft(&wd).await.expect("signs");
    // CC gives the family the withdraw verb: the author's withdraw must land.
    w.node
        .put_edition2_statement(&wst, None)
        .await
        .expect("the door takes the author's withdraw of a tree row");
    assert_eq!(
        may_serve(dir.as_ref(), &a.pen.iss, &row, &hash)
            .await
            .unwrap(),
        MayServe::No,
        "a withdrawn tree row is served to nobody"
    );
}

/// The rows of the custody receipts `e` holds that `signer` signed, by row id.
async fn receipts_of(e: &Engine, signer: &str) -> Vec<RowId> {
    let fd = e.federation_directory();
    let mut out = std::collections::BTreeSet::new();
    let mut cur = None;
    loop {
        let page = fd
            .edition2_statements_since(cur.as_ref(), 500)
            .await
            .expect("feed");
        if page.is_empty() {
            break;
        }
        for s in &page {
            if let Ok(r) = ciris_persist::ask::rows::decode_statement(&s.bytes) {
                if r.family.starts_with("custody:") && r.iss == signer {
                    out.insert(r.row_id);
                }
            }
        }
        cur = page.last().map(|s| s.cursor);
    }
    out.into_iter().collect()
}

/// v63.4.0 -- a node that has signed its own `here` for a cached manifest
/// blob (the manifest door signs it) signs its `none` before the cache takes
/// the blob. The offer gate and a peer's receive gate answer `go` before the
/// eviction; after it the node's receipt is no longer read by either, and a
/// later put through the door signs `here` again.
async fn eviction_ends_the_nodes_receipt(dsn: &str, other_signer: u8) {
    use ciris_persist::ask::blobs::{may_offer_blob, may_receive_blob, ManifestReceipt};
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    // The same store, held by a second node with its own key record (its
    // receipts are kept) that authored none of the trees.
    let other = Engine::with_signer_pre_genesis(signer(other_signer), dsn)
        .await
        .expect("second node");
    other
        .register_self_federation_key("node", None, None)
        .await
        .expect("the second node's key record");
    let (_, b) = signer_identity(&signer(other_signer))
        .await
        .expect("identity");
    let a = node_pen().await.iss;
    let (row, blob, hash) = tree(&w, "t-receipted", &["bin/r", "lib/r.so"]).await;
    let dir = other.federation_directory();
    let dir = dir.as_ref();
    let size = blob.len() as u64;
    let link = |peer: &str| LinkFacts {
        attributed: Some(peer.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: size,
    };
    let (to_a, to_b) = (link(&a), link(&b));
    // The second node offers to the first; the first receives from it.
    let offer = || may_offer_blob(dir, &b, &a, &hash, &to_a, true);
    let receive = || may_receive_blob(dir, &a, &b, &hash, &to_b);
    word_is(offer().await.unwrap().word(), "own_receipt_pending");
    word_is(receive().await.unwrap().word(), "sender_no_receipt");

    // The door keeps the blob and signs the node's `here`.
    put(&other, &row, &blob, hash).await;
    let signed = receipts_of(&other, &b).await;
    assert_eq!(signed.len(), 1, "the door signed one receipt: {signed:?}");
    word_is(offer().await.unwrap().word(), "go");
    word_is(receive().await.unwrap().word(), "go");
    assert_eq!(
        other.sign_manifest_receipt(&row).await.unwrap(),
        ManifestReceipt::InForce
    );

    // The cache takes the blob: the node says first that it holds no copy.
    let ev = other.evict_file_tree_cache(0).await.expect("evict");
    assert_eq!(ev.evicted, vec![hash], "the receipted blob is evicted");
    assert!(other.file_bytes(&hash).await.unwrap().is_none(), "not held");
    let after = receipts_of(&other, &b).await;
    assert_eq!(
        after.len(),
        2,
        "the eviction signed one more receipt, the node's `none`: {after:?}"
    );
    word_is(offer().await.unwrap().word(), "own_receipt_pending");
    word_is(receive().await.unwrap().word(), "sender_no_receipt");
    assert_eq!(
        other.sign_manifest_receipt(&row).await.unwrap(),
        ManifestReceipt::BytesNotHeld
    );

    // A later put keeps the blob again and signs `here` again.
    put(&other, &row, &blob, hash).await;
    assert_eq!(receipts_of(&other, &b).await.len(), 3, "a new `here`");
    word_is(offer().await.unwrap().word(), "go");
    word_is(receive().await.unwrap().word(), "go");

    // The node's clock goes back an hour. Its `none` must be stamped after
    // the `here` it answers, and the node's own door takes no statement
    // stamped that far ahead of its clock: nothing is signed, and the blob
    // and its receipt stay.
    let before = receipts_of(&other, &b).await.len();
    let far_back = ClockAt::minutes(-60);
    let ev = other.evict_file_tree_cache(0).await;
    drop(far_back);
    let ev = ev.expect("evict");
    assert_eq!(
        ev.evicted,
        Vec::<[u8; 32]>::new(),
        "a receipt that cannot be ended keeps the blob"
    );
    assert!(other.file_bytes(&hash).await.unwrap().is_some(), "held");
    assert_eq!(
        receipts_of(&other, &b).await.len(),
        before,
        "no receipt was signed that ends nothing"
    );
    word_is(offer().await.unwrap().word(), "go");
    word_is(receive().await.unwrap().word(), "go");
    // With the clock right again the pass ends the receipt and takes it.
    let ev = other.evict_file_tree_cache(0).await.expect("evict");
    assert_eq!(ev.evicted, vec![hash]);
    word_is(offer().await.unwrap().word(), "own_receipt_pending");
    word_is(receive().await.unwrap().word(), "sender_no_receipt");
    // And a `here` the door cannot stamp after that `none` is not signed:
    // the bytes are kept, and the node says nothing it cannot mean.
    let before = receipts_of(&other, &b).await.len();
    let far_back = ClockAt::minutes(-60);
    put(&other, &row, &blob, hash).await;
    let refused = other.sign_manifest_receipt(&row).await;
    drop(far_back);
    assert!(
        refused.is_err(),
        "a receipt stamped an hour ahead of the clock is refused: {refused:?}"
    );
    assert!(other.file_bytes(&hash).await.unwrap().is_some(), "kept");
    assert_eq!(
        receipts_of(&other, &b).await.len(),
        before,
        "no receipt was signed that is not in force"
    );
    word_is(offer().await.unwrap().word(), "own_receipt_pending");
    // With the clock right again the node signs its `here`.
    assert!(
        matches!(
            other.sign_manifest_receipt(&row).await.unwrap(),
            ManifestReceipt::Signed(_)
        ),
        "the node signs once its clock has caught up"
    );
    word_is(offer().await.unwrap().word(), "go");
    word_is(receive().await.unwrap().word(), "go");

    // The node's clock goes back two minutes, inside the door's tolerance.
    // The node's receipts stay in order: each is stamped after its last one
    // for the blob. So the pass still ends the `here` and takes the blob.
    let before = receipts_of(&other, &b).await.len();
    let back = ClockAt::minutes(-2);
    let ev = other.evict_file_tree_cache(0).await;
    drop(back);
    let ev = ev.expect("evict");
    assert_eq!(
        ev.evicted,
        vec![hash],
        "the `none` is stamped after the `here` it ends"
    );
    assert_eq!(
        receipts_of(&other, &b).await.len(),
        before + 1,
        "the node's `none`"
    );
    word_is(offer().await.unwrap().word(), "own_receipt_pending");
    word_is(receive().await.unwrap().word(), "sender_no_receipt");
    // A put while the clock is still behind signs a `here` that is in force:
    // it is stamped after that `none`.
    let back = ClockAt::minutes(-2);
    put(&other, &row, &blob, hash).await;
    drop(back);
    assert_eq!(
        receipts_of(&other, &b).await.len(),
        before + 2,
        "the node's `here`"
    );
    assert!(
        other.file_bytes(&hash).await.unwrap().is_some(),
        "held again"
    );
    word_is(offer().await.unwrap().word(), "go");
    word_is(receive().await.unwrap().word(), "go");
    assert_eq!(
        other.sign_manifest_receipt(&row).await.unwrap(),
        ManifestReceipt::InForce
    );
}

/// v63.4.0 -- bytes that a held file row also names are not the cache's to
/// take: a member's file whose bytes are a tree manifest's stays through an
/// eviction to a budget of 0. Once the member withdraws the file the bytes
/// are a cached manifest only (the held tree row keeps them through the
/// withdrawal), and the next pass takes them.
async fn a_blob_a_file_row_names_is_not_evicted(dsn: &str, other_signer: u8) {
    use ciris_persist::ask::produce::{
        content_withdraw, file_row, found_room, ContentFacts, FileAddress, FileBody, Founder,
        Founding, GroupKind, Retraction, RoomVoice,
    };
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    let other = Engine::with_signer_pre_genesis(signer(other_signer), dsn)
        .await
        .expect("second node");
    other
        .register_self_federation_key("node", None, None)
        .await
        .expect("the second node's key record");
    other
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    // A manifest over 16 KiB: a smaller file carries its bytes in its row.
    let long: Vec<String> = (0..400)
        .map(|i| format!("usr/lib/ciris/agent/payload/file-number-{i:04}-with-a-long-name.so"))
        .collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    let (row, blob, hash) = tree(&w, "t-shared", &long).await;
    assert!(blob.len() > 16_384, "the manifest is {} bytes", blob.len());

    // A member's public room, and a file in it whose bytes are the manifest.
    let m = owner().await;
    let base = now_ms() - 600_000;
    let founded = found_room(
        &m.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a member's room",
            founders: &[Founder {
                key: m.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &[0x51; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = m.engine.sign_draft(&founded.draft).await.expect("signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    other.put_edition2_statement(&fa, None).await.expect("room");
    let digest = format!("sha256:{}", hex::encode(hash));
    let d = file_row(
        &m.pen,
        FileAddress::Digest(&digest),
        blob.len() as u64,
        None,
        &FileBody::Public {
            format: "application/octet-stream",
            name: "manifest.bin",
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
            asserted_at_ms: base + 1_000,
        },
    )
    .expect("file row");
    let st = m.engine.sign_blind_draft(&d).await.expect("signs");
    let frow = RowId::of_statement(&st).unwrap();
    other
        .put_edition2_statement(&st, None)
        .await
        .expect("file row");
    other
        .put_file_bytes(&frow, &blob)
        .await
        .expect("the member's bytes kept");
    // The same bytes come in through the tree door: listed in the cache.
    put(&other, &row, &blob, hash).await;
    assert_eq!(
        other.file_tree_cache_held_bytes().await.unwrap(),
        blob.len() as u64
    );

    let ev = other.evict_file_tree_cache(0).await.expect("evict");
    assert_eq!(
        ev.evicted,
        Vec::<[u8; 32]>::new(),
        "the member's file names the bytes: the cache does not take them"
    );
    assert_eq!(ev.held_bytes, blob.len() as u64);
    assert_eq!(
        other.file_bytes(&hash).await.unwrap().as_deref(),
        Some(blob.as_slice()),
        "the member's file is still held"
    );

    // The member withdraws the file: the held tree row keeps the bytes, and
    // they are a cached manifest only.
    let wd = content_withdraw(
        &m.pen,
        &Retraction {
            target_statement: &st,
            head: &head,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 6_000,
        },
    )
    .expect("withdraw");
    let wd = m.engine.sign_draft(&wd).await.expect("signs");
    other
        .put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept");
    assert_eq!(
        other.file_bytes(&hash).await.unwrap().as_deref(),
        Some(blob.as_slice()),
        "the tree row keeps its manifest through the file's withdrawal"
    );
    // An open does not take them, though this node says now that it holds no copy: the host has
    // not told the device keys there, and until then a withdrawn file keeps its bytes.
    let (kid, iss) = signer_identity(&signer(other_signer))
        .await
        .expect("identity");
    let pen = Pen { kid, iss };
    let dir = other.federation_directory();
    let none = ciris_persist::ask::blobs::own_receipt(
        dir.as_ref(),
        &pen,
        &row,
        ciris_persist::federation::custody_ack::CustodyState::None,
        RoomVoice::Public,
        now_ms() + 1_000,
    );
    let none = none.await.expect("none");
    let none = other.sign_draft(&none).await;
    let none = none.expect("signs");
    let kept = other.put_edition2_statement(&none, None).await;
    kept.expect("kept");
    let again = Engine::with_signer_pre_genesis(signer(other_signer), dsn).await;
    drop(again.expect("another open"));
    assert!(other.file_bytes(&hash).await.unwrap().is_some());
    let ev = other.evict_file_tree_cache(0).await.expect("evict");
    assert_eq!(ev.evicted, vec![hash], "now the cache takes it");
    assert!(other.file_bytes(&hash).await.unwrap().is_none());
}

/// An eviction that was cut after the node signed its `none` and before the bytes were deleted
/// is finished at the next open. A blob whose `here` is in force stays.
async fn a_cut_eviction_is_finished_at_the_open(dsn: &str, other_signer: u8) {
    use ciris_persist::ask::blobs::own_receipt;
    use ciris_persist::ask::produce::RoomVoice;
    use ciris_persist::federation::custody_ack::CustodyState;
    let _one = ONE_AT_A_TIME.lock().await;
    let w = world(dsn, Case::OwnerAccepts).await;
    let open = || Engine::with_signer_pre_genesis(signer(other_signer), dsn);
    let node = open().await.expect("the node");
    let registered = node.register_self_federation_key("node", None, None).await;
    registered.expect("the node's key record");
    let (_, me) = signer_identity(&signer(other_signer))
        .await
        .expect("identity");
    let (kept, blob, held) = tree(&w, "t-kept", &["bin/k"]).await;
    put(&node, &kept, &blob, held).await;
    let (cut, blob, gone) = tree(&w, "t-cut", &["bin/c", "lib/c.so"]).await;
    put(&node, &cut, &blob, gone).await;
    assert_eq!(receipts_of(&node, &me).await.len(), 2, "two are receipted");

    // What a cut eviction leaves: the node's `none` is held, and the bytes.
    let (kid, iss) = signer_identity(&signer(other_signer))
        .await
        .expect("identity");
    let dir = node.federation_directory();
    let pen = Pen { kid, iss };
    let none = own_receipt(
        dir.as_ref(),
        &pen,
        &cut,
        CustodyState::None,
        RoomVoice::Public,
        now_ms() + 1_000,
    );
    let none = node
        .sign_draft(&none.await.expect("none"))
        .await
        .expect("signs");
    node.put_edition2_statement(&none, None)
        .await
        .expect("kept");
    let bytes = |e: &Engine, sha: [u8; 32]| {
        let e = e.clone();
        async move { e.file_bytes(&sha).await.expect("read").is_some() }
    };
    assert!(bytes(&node, gone).await, "the bytes are here still");
    drop(node);

    let node = open().await.expect("the node again");
    assert!(!bytes(&node, gone).await, "the open finished the eviction");
    assert!(bytes(&node, held).await, "its `here` is in force");
    assert_eq!(receipts_of(&node, &me).await.len(), 3, "nothing is signed");
    // It can be kept again, and the next open leaves it.
    put(&node, &cut, &blob, gone).await;
    drop(node);
    let node = open().await.expect("the node a third time");
    assert!(bytes(&node, gone).await, "a new `here` is in force");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_cut_eviction_is_finished_at_the_open() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("tc.db").display());
    a_cut_eviction_is_finished_at_the_open(&dsn, 0xEE).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_cut_eviction_is_finished_at_the_open() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_cut_eviction_is_finished_at_the_open(&dsn, 0xEF).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_eviction_ends_the_nodes_own_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("te.db").display());
    eviction_ends_the_nodes_receipt(&dsn, 0xEB).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_eviction_ends_the_nodes_own_receipt() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    eviction_ends_the_nodes_receipt(&dsn, 0xEC).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_blob_a_file_row_names_is_not_evicted() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("tk.db").display());
    a_blob_a_file_row_names_is_not_evicted(&dsn, 0xED).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_blob_a_file_row_names_is_not_evicted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_blob_a_file_row_names_is_not_evicted(&dsn, 0xEE).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_tree_cache_evicts_least_recently_served_and_keeps_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("tc.db").display());
    run(&dsn, 0xE5).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_tree_cache_evicts_least_recently_served_and_keeps_its_own() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, 0xE6).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_held_tree_row_is_planned_served_and_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("ts.db").display());
    serve_and_plan(&dsn, 0xE7).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_held_tree_row_is_planned_served_and_adopted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    serve_and_plan(&dsn, 0xE8).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_file_row_is_unchanged_and_a_withdrawn_tree_row_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("tf.db").display());
    file_regression_and_withdrawn(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_file_row_is_unchanged_and_a_withdrawn_tree_row_is_not_served() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    file_regression_and_withdrawn(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_receipt_gates_and_custody_read_a_tree_row() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", dir.path().join("tg.db").display());
    gates_read_tree_rows(&dsn, 0xE9).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_receipt_gates_and_custody_read_a_tree_row() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    gates_read_tree_rows(&dsn, 0xEA).await;
    fresh_pg::drop_pg(&base, &name).await;
}
