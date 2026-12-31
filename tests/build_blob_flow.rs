//! v63.4.0 (CIRISServer#1074) -- a build manifest's blob between nodes.
//!
//! A build manifest row names its blob by digest (CC 3.1.2.1); the blob is
//! never in the row. The row replicates; the blob moves on the blob plane,
//! through the Kernel's receipt gates, as a file's and a file-tree manifest's
//! do.
//!
//! (1) The blob gates (`ask::blobs::may_offer_blob` / `may_receive_blob`)
//!     read a build row: no receipt is `own_receipt_pending` (sender) /
//!     `sender_no_receipt` (receiver); the holder's own `here`, drafted from
//!     the build row, is `go`. A pulled blob lands through the build check:
//!     bytes that are no manifest of the row are not kept.
//! (2) Three stores: a build registered on one; the second receives it and,
//!     once it signs its own `here`, offers it to the third. No node offers on
//!     another node's receipt. The build stands on each node once its blob is
//!     held there.
//! (3) `Engine::build_blobs_missing` lists the held manifest rows whose blob
//!     is not held, and judges nothing: a withdrawn row is still listed, and
//!     the gate refuses its pull.
//! (4) A blob a held manifest row names is kept when another row naming the
//!     same digest is withdrawn.
//! (5) The listing covers both manifest families, build rows first, each
//!     with the project, version and target its row states.
//!
//! SQLite runs in memory; Postgres runs on `CIRIS_PERSIST_TEST_PG_URL` and is
//! skipped (printed) without it.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]
#![allow(dead_code)]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::blobs::{
    file_row_of, may_offer_blob, may_receive_blob, may_serve, own_receipt, FileAddress,
    ManifestReceipt, ManifestRowKind, MayServe, PutOutcome,
};
use ciris_persist::ask::produce::{
    build_manifest, content_withdraw, file_row, found_room, further_voice, grant_acceptance,
    pipeline_grant, BindingScope, BuildManifest, ContentFacts, FileBody, Founder, Founding,
    GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "build-blob-flow").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("build-blob-flow-{seed}"),
        Some(Arc::new(mldsa)),
        Some("build-blob-flow".into()),
    ))
}

async fn pen_of(seed: u8) -> Pen {
    let (kid, iss) = signer_identity(&signer(seed)).await.expect("identity");
    Pen { kid, iss }
}

/// A person with a key record of its own (signed on an engine of its own).
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8) -> Person {
    let s = signer(seed);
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

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// A node on the fixture genesis, with its own key record held.
async fn node(dsn: &str, seed: u8) -> (Engine, Pen) {
    // The fixture genesis's custody evidence chains to the MOCK attestation root.
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let e = Engine::with_signer_test_genesis(signer(seed), dsn)
        .await
        .expect("node");
    e.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    (e, pen_of(seed).await)
}

/// The pipeline's node with a grant in force for project `agent`, accepted by
/// its owner.
struct World {
    node: Engine,
    pen: Pen,
    bundle: [u8; 32],
    acceptance: RowId,
}

const PIPELINE: u8 = 0xD1;

async fn world(dsn: &str) -> World {
    let (node, pen) = node(dsn, PIPELINE).await;
    let owner = person(0xB2).await;
    let key = node.local_derived_key_id().await.expect("node key");
    node.put_edition2_statement(&owner.record, None)
        .await
        .expect("the owner's key record");
    let draft = node
        .owner_binding_draft(
            &key,
            &["infra:attest".to_owned()],
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            &BindingScope::Federation,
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
    let binding = RowId::of_statement(&signed).expect("binding row").0;
    let dir = node.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    let g = pipeline_grant(
        &holder_pen(1),
        &key,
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
    let ok = grant_acceptance(&owner.pen, &key, &grant.0, &binding, now_ms() + 2_000)
        .expect("acceptance");
    let ok = owner.engine.sign_draft(&ok).await.expect("owner signs");
    node.submit_voice(&ok)
        .await
        .unwrap_or_else(|e| panic!("the door admits the acceptance: {e}"));
    World {
        node,
        pen,
        bundle,
        acceptance: RowId::of_statement(&ok).expect("acceptance row"),
    }
}

/// A build row's blob: a manifest of `agent` at `version` with `leaves`
/// functions (enough of them puts it over 16 KiB).
fn manifest_blob(version: &str, salt: u8, leaves: usize) -> Vec<u8> {
    let functions = (0..leaves)
        .map(|i| FunctionLeaf {
            name: format!("function_{i:05}_with_a_long_enough_name"),
            offset: (i as u64) * 32,
            size: 32,
            hash: [salt; 32],
        })
        .collect();
    let m = BinaryManifest::new(
        "agent",
        version,
        TARGET,
        [2; 32],
        functions,
        true,
        "ciris-manifest-tool/23.6.0",
    )
    .expect("manifest");
    encode(&m).expect("encode")
}

struct Build {
    row: RowId,
    statement: Vec<u8>,
    blob: Vec<u8>,
    hash: [u8; 32],
}

/// A build row of `agent` at `version` signed by the pipeline and admitted on
/// its node, naming `hash` and `size` as its blob. The blob is NOT put.
async fn build_row_naming(w: &World, version: &str, hash: [u8; 32], size: u64) -> (RowId, Vec<u8>) {
    let d = build_manifest(
        &w.pen,
        &BuildManifest {
            target: TARGET,
            project: "agent",
            version,
            manifest_hash: &hash,
            manifest_size: size,
            head: &w.bundle,
            stands_on: Some(&w.acceptance.0),
            supersedes: None,
            cites: &[],
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("build row draft");
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    w.node
        .submit_voice(&st)
        .await
        .unwrap_or_else(|e| panic!("the door admits the build row: {e}"));
    (RowId::of_statement(&st).expect("build row"), st)
}

/// [`build_row_naming`] over a real manifest blob. The blob is NOT put.
async fn build(w: &World, version: &str, salt: u8, leaves: usize) -> Build {
    let blob = manifest_blob(version, salt, leaves);
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let (row, statement) = build_row_naming(w, version, hash, blob.len() as u64).await;
    Build {
        row,
        statement,
        blob,
        hash,
    }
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

fn word_is(what: &str, got: &str, want: &str) {
    assert!(
        got == want,
        "panicked-detail {what}: answered {got}, wanted {want}"
    );
}

/// This node's own `here` for `row`, drafted from the row, signed by the
/// node's key and kept through the door. The statement is returned.
async fn sign_here(e: &Engine, pen: &Pen, row: &RowId) -> Vec<u8> {
    let dir = e.federation_directory();
    let here = own_receipt(
        dir.as_ref(),
        pen,
        row,
        CustodyState::Here,
        RoomVoice::Public,
        now_ms() + 4_000,
    )
    .await
    .unwrap_or_else(|e| panic!("the build row's receipt drafts: {e}"));
    let here = e.sign_draft(&here).await.expect("the node signs");
    e.put_edition2_statement(&here, None)
        .await
        .unwrap_or_else(|e| panic!("the receipt is kept: {e}"));
    here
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

/// One replication step from `from` to the node `to`, whose key is `to_key`:
/// every row statement `from` holds that the audience gate serves to that
/// peer (`ask::audience::may_receive`), put through `to`'s door. A row the
/// gate does not serve is not carried. The gate's answer for each row is
/// returned, so a caller can assert that a row travelled because the gate
/// served it, not because the test put it there.
async fn replicate(from: &Engine, to: &Engine, to_key: &str) -> BTreeMap<RowId, MayReceive> {
    let fd = from.federation_directory();
    let mut answers = BTreeMap::new();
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
            let Some(row) = RowId::of_statement(&s.bytes) else {
                continue;
            };
            let answer = match answers.get(&row) {
                Some(a) => a,
                None => {
                    let a = may_receive(fd.as_ref(), &row, &to_key.to_owned())
                        .await
                        .expect("the audience gate answers");
                    answers.entry(row).or_insert(a)
                }
            };
            if *answer != MayReceive::Yes {
                continue;
            }
            if let Err(e) = to.put_edition2_statement(&s.bytes, None).await {
                eprintln!("replicate: {e}");
            }
        }
        cur = page.last().map(|s| s.cursor);
    }
    answers
}

/// [`replicate`], asserting the gate serves `row` to the peer.
async fn replicate_serving(from: &Engine, to: &Engine, to_key: &str, row: &RowId, what: &str) {
    let answers = replicate(from, to, to_key).await;
    assert_eq!(
        answers.get(row),
        Some(&MayReceive::Yes),
        "{what}: the audience gate serves it to the peer"
    );
}

// ── (1) the gates read a build row ──────────────────────────────────────────

/// Two nodes on one store. A small (at most 16 KiB) and a large manifest: the
/// sender's offer and the receiver's take are `go` once the sender's own
/// `here` is held; the pulled bytes land through the build check.
async fn gates_read_build_rows(dsn: &str, other_seed: u8) {
    let w = world(dsn).await;
    let other = Engine::with_signer_pre_genesis(signer(other_seed), dsn)
        .await
        .expect("second node");
    let a = w.pen.iss.clone();
    let b = other.local_derived_key_id().await.expect("b key");
    let dir_a = w.node.federation_directory();
    let dir = dir_a.as_ref();
    for (version, leaves, small) in [("9.0.1", 1, true), ("9.0.2", 400, false)] {
        let x = build(&w, version, 7, leaves).await;
        let size = x.blob.len() as u64;
        assert_eq!(
            size <= 16_384,
            small,
            "{version}: the manifest is on the expected side of 16 KiB ({size})"
        );
        // The row is the file row of its manifest blob.
        let f = file_row_of(dir, &x.row)
            .await
            .unwrap()
            .expect("a build row is presented as a file row");
        assert_eq!(f.address, FileAddress::Digest(x.hash), "{version}");
        assert_eq!(f.size, size, "{version}");
        assert!(f.bytes.is_none() && !f.sealed, "{version}");
        assert_eq!(f.scope, "federation", "{version}");

        let (to_b, to_a) = (link(&b, size), link(&a, size));
        let offer = |held: bool| may_offer_blob(dir, &a, &b, &x.hash, &to_b, held);
        let receive = || may_receive_blob(dir, &b, &a, &x.hash, &to_a);
        // No receipt yet: the gate reads the build row as a row naming the
        // blob (never `bytes_in_row` / `no_file_row` / `unsolicited_blob`).
        word_is(
            version,
            offer(true).await.unwrap().word(),
            "own_receipt_pending",
        );
        word_is(
            version,
            offer(false).await.unwrap().word(),
            "bytes_not_held",
        );
        word_is(
            version,
            receive().await.unwrap().word(),
            "sender_no_receipt",
        );
        // The holder's own `here`, drafted from the build row.
        sign_here(&w.node, &w.pen, &x.row).await;
        word_is(version, offer(true).await.unwrap().word(), "go");
        word_is(version, receive().await.unwrap().word(), "go");
        // On a shaped-only link a small manifest passes the plane at its true
        // size (CC 3.1.2.1: never in the row).
        if small {
            let mut shaped = link(&b, size);
            shaped.shaping = LinkShaping::ShapedOnly {
                frame_limit: u64::MAX,
            };
            word_is(
                "shaped",
                may_offer_blob(dir, &a, &b, &x.hash, &shaped, true)
                    .await
                    .unwrap()
                    .word(),
                "go",
            );
        }
        // A link with no attributed key is refused, as a file row's is.
        let mut stranger = link(&b, size);
        stranger.attributed = None;
        word_is(
            "stranger",
            may_offer_blob(dir, &a, &b, &x.hash, &stranger, true)
                .await
                .unwrap()
                .word(),
            "not_audience",
        );
        // The pull: other bytes are refused; the manifest lands.
        assert_eq!(
            other
                .put_file_bytes(&x.row, b"not the manifest")
                .await
                .unwrap(),
            PutOutcome::NotTheAddress,
            "{version}"
        );
        assert_eq!(other.blob_len(&x.hash).await.unwrap(), None, "{version}");
        assert_eq!(
            other.put_file_bytes(&x.row, &x.blob).await.unwrap(),
            PutOutcome::Stored(x.hash),
            "{version}"
        );
        assert_eq!(
            other.blob_len(&x.hash).await.unwrap(),
            Some(size),
            "{version}"
        );
        // The older audience read: a held build row at `federation`, not
        // withdrawn, is served to any peer.
        assert_eq!(
            may_serve(dir, &"a-peer-in-no-room".to_owned(), &x.row, &x.hash)
                .await
                .unwrap(),
            MayServe::Yes,
            "{version}"
        );
        // A build's blob is no tree cache entry.
        assert_eq!(
            other.file_tree_cache_held_bytes().await.unwrap(),
            0,
            "{version}"
        );
    }
    // A build row whose `manifest_hash` is the digest of bytes that are no
    // manifest: the bytes hash to the address and are still not kept, by the
    // door a pull lands through and by the registration door alike.
    let junk = b"these bytes hash to the digest the row names, and are no manifest".to_vec();
    let junk_hash: [u8; 32] = Sha256::digest(&junk).into();
    let (junk_row, _) = build_row_naming(&w, "9.0.3", junk_hash, junk.len() as u64).await;
    assert_eq!(
        other.put_file_bytes(&junk_row, &junk).await.unwrap(),
        PutOutcome::NotTheAddress,
        "a pull lands through the build check"
    );
    assert_eq!(
        other
            .put_build_manifest_bytes(&junk_row, &junk)
            .await
            .unwrap(),
        PutOutcome::NotTheAddress
    );
    assert_eq!(other.blob_len(&junk_hash).await.unwrap(), None);
    // A digest no row names is refused as a file row's is.
    let none = [0x77u8; 32];
    word_is(
        "no row, receive",
        may_receive_blob(dir, &b, &a, &none, &link(&a, 50_000))
            .await
            .unwrap()
            .word(),
        "unsolicited_blob",
    );
    word_is(
        "no row, offer",
        may_offer_blob(dir, &a, &b, &none, &link(&b, 50_000), true)
            .await
            .unwrap()
            .word(),
        "no_file_row",
    );
}

// ── (2) and (3): three stores, and the listing ──────────────────────────────

/// What `build_blobs_missing` lists on `e`, as (row, kind, digest, size).
/// Every entry carries the family as held and the project, version and target
/// the row states.
async fn missing(e: &Engine) -> Vec<(RowId, ManifestRowKind, [u8; 32], u64)> {
    e.build_blobs_missing()
        .await
        .expect("listing")
        .into_iter()
        .map(|m| {
            assert_eq!(m.family, "provenance:build_manifest:.target");
            assert_eq!(
                (m.project.as_str(), m.version.as_str(), m.target.as_str()),
                ("agent", "9.1.0", TARGET),
                "the row's own project, version and target"
            );
            (m.row, m.kind, m.digest, m.size)
        })
        .collect()
}

// ── (5) the listing covers both manifest families ───────────────────────────

/// A file-tree manifest blob of `agent` at `version`: the deterministic
/// encoding of `ciris-file-manifest/1`, its files in byte order of path.
fn tree_blob(version: &str) -> Vec<u8> {
    let text = |s: &str| Value::Text(s.to_owned());
    let files: Vec<Value> = ["bin/agent", "lib/x.so"]
        .iter()
        .enumerate()
        .map(|(i, p)| {
            sorted_map(vec![
                (text("path"), text(p)),
                (text("size"), Value::Uint(100 + i as u64)),
                (text("sha256"), Value::Bytes(vec![i as u8 + 1; 32])),
            ])
        })
        .collect();
    cde::encode(&sorted_map(vec![
        (text("format"), text("ciris-file-manifest/1")),
        (text("project"), text("agent")),
        (text("version"), text(version)),
        (text("target"), text(TARGET)),
        (text("tool"), text("ciris-manifest-tool/23.6.0")),
        (text("files"), Value::Array(files)),
    ]))
}

/// One node holding a build row and a file-tree row, neither blob held: the
/// listing has both, the build row first, each with what its row states. A
/// blob put through its own door takes its row off the list.
async fn the_listing_covers_both_families(dsn: &str) -> World {
    use ciris_persist::ask::blobs::TreePutOutcome;
    use ciris_persist::ask::produce::{file_manifest, FileManifest};
    let w = world(dsn).await;
    assert!(
        w.node
            .build_blobs_missing()
            .await
            .expect("listing")
            .is_empty(),
        "no manifest row is held yet"
    );
    assert!(
        w.node.build_blobs_held().await.expect("listing").is_empty(),
        "and no manifest blob"
    );
    let b = build(&w, "9.3.0", 13, 3).await;
    let tree = tree_blob("9.3.1");
    let tree_hash: [u8; 32] = Sha256::digest(&tree).into();
    let d = file_manifest(
        &w.pen,
        &FileManifest {
            target: TARGET,
            project: "agent",
            version: "9.3.1",
            manifest_hash: &tree_hash,
            manifest_size: tree.len() as u64,
            head: &w.bundle,
            stands_on: Some(&w.acceptance.0),
            cites: &[],
            supersedes: None,
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("tree row draft");
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    w.node
        .submit_voice(&st)
        .await
        .unwrap_or_else(|e| panic!("the door admits the tree row: {e}"));
    let tree_row = RowId::of_statement(&st).expect("tree row");

    let listed = w.node.build_blobs_missing().await.expect("listing");
    let facts: Vec<_> = listed
        .iter()
        .map(|m| {
            (
                m.row,
                m.kind,
                m.family.as_str(),
                m.digest,
                m.size,
                m.project.as_str(),
                m.version.as_str(),
                m.target.as_str(),
            )
        })
        .collect();
    assert_eq!(
        facts,
        vec![
            (
                b.row,
                ManifestRowKind::Build,
                "provenance:build_manifest:.target",
                b.hash,
                b.blob.len() as u64,
                "agent",
                "9.3.0",
                TARGET
            ),
            (
                tree_row,
                ManifestRowKind::Tree,
                "provenance:file_manifest:.target",
                tree_hash,
                tree.len() as u64,
                "agent",
                "9.3.1",
                TARGET
            ),
        ],
        "both families, the build row first, each as its row states"
    );
    // The tree blob through its own door: only the build row is left.
    assert_eq!(
        w.node.put_file_tree_bytes(&tree_row, &tree).await.unwrap(),
        TreePutOutcome::Stored(tree_hash)
    );
    let left: Vec<_> = w
        .node
        .build_blobs_missing()
        .await
        .expect("listing")
        .into_iter()
        .map(|m| (m.row, m.kind))
        .collect();
    assert_eq!(left, vec![(b.row, ManifestRowKind::Build)]);
    // The other listing has exactly what this one left out, with the same
    // fields: the tree row, its blob now held.
    let held = w.node.build_blobs_held().await.expect("listing");
    let held_facts: Vec<_> = held
        .iter()
        .map(|m| {
            (
                m.row,
                m.kind,
                m.family.as_str(),
                m.digest,
                m.size,
                m.project.as_str(),
                m.version.as_str(),
                m.target.as_str(),
            )
        })
        .collect();
    assert_eq!(
        held_facts,
        vec![(
            tree_row,
            ManifestRowKind::Tree,
            "provenance:file_manifest:.target",
            tree_hash,
            tree.len() as u64,
            "agent",
            "9.3.1",
            TARGET
        )],
        "the held listing has the tree row, as its row states"
    );
    // Each manifest door signs the node's own `here` for the row it kept the
    // bytes for (63.4.0), and the audience gate serves that receipt to a peer
    // in no room: it follows its manifest row, placed at the commons.
    let me = w.pen.iss.clone();
    let peer = "a-peer-in-no-room".to_owned();
    let dir = w.node.federation_directory();
    let of_tree = receipts_of(&w.node, &me).await;
    assert_eq!(of_tree.len(), 1, "the tree door signed one receipt");
    assert_eq!(
        may_receive(dir.as_ref(), &of_tree[0], &peer).await.unwrap(),
        MayReceive::Yes,
        "a tree row's receipt is served to a peer"
    );
    assert_eq!(
        w.node.sign_manifest_receipt(&tree_row).await.unwrap(),
        ManifestReceipt::InForce
    );
    w.node
        .put_build_manifest_bytes(&b.row, &b.blob)
        .await
        .expect("registered");
    assert!(
        w.node
            .build_blobs_missing()
            .await
            .expect("listing")
            .is_empty(),
        "both blobs are held"
    );
    let held: Vec<_> = w
        .node
        .build_blobs_held()
        .await
        .expect("listing")
        .into_iter()
        .map(|m| (m.row, m.kind))
        .collect();
    assert_eq!(
        held,
        vec![
            (b.row, ManifestRowKind::Build),
            (tree_row, ManifestRowKind::Tree)
        ],
        "both families, the build row first"
    );
    let both = receipts_of(&w.node, &me).await;
    assert_eq!(both.len(), 2, "the build door signed the second receipt");
    for r in &both {
        assert_eq!(
            may_receive(dir.as_ref(), r, &peer).await.unwrap(),
            MayReceive::Yes,
            "each manifest row's receipt is served to a peer"
        );
    }
    // A row that is no manifest row is not signed for by this call.
    assert_eq!(
        w.node.sign_manifest_receipt(&both[0]).await.unwrap(),
        ManifestReceipt::NoManifestRow
    );
    w
}

/// Both listings answer while somebody else holds the blobs for a write: they look, and count no
/// use (`BlobStorage::holds_blob`, CIRISPersist#1389).
async fn the_listing_waits_for_no_writer(w: &World) {
    let look = async {
        assert_eq!(w.node.build_blobs_missing().await.expect("listing"), []);
        let held = w.node.build_blobs_held().await.expect("listing");
        assert_eq!(held.len(), 2);
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), look)
        .await
        .expect("a listing waited for a write that is not its own");
}

async fn stands(e: &Engine, row: &RowId) -> (bool, bool, String) {
    let s = e.build_standing(row).await.expect("read");
    (s.standing.stands, s.blob_held, s.standing.token())
}

/// Three nodes, three stores. The build is registered on A.
async fn three_stores(dsn_a: &str, dsn_b: &str, dsn_c: &str) {
    let w = world(dsn_a).await;
    let (eb, pen_b) = node(dsn_b, 0xE1).await;
    let (ec, pen_c) = node(dsn_c, 0xE2).await;
    // B and C are servers: they hold no device key of anyone.
    for e in [&eb, &ec] {
        e.set_local_device_keys(Default::default())
            .await
            .expect("keys told");
    }
    let (a, b, c) = (w.pen.iss.clone(), pen_b.iss.clone(), pen_c.iss.clone());
    // Rows move between the stores only by `replicate`: what the audience
    // gate serves to the peer. B and C hold each other's key records first: a
    // receipt signed by a key a node holds no record of is not counted there.
    replicate(&eb, &ec, &c).await;
    replicate(&ec, &eb, &b).await;
    let x = build(&w, "9.1.0", 9, 3).await;
    let size = x.blob.len() as u64;
    let entry = (x.row, ManifestRowKind::Build, x.hash, size);

    // (3) Before the blob is put anywhere, every node holding the row lists it.
    assert_eq!(missing(&w.node).await, vec![entry]);
    // No blob held: a node signs no `here`.
    assert_eq!(
        w.node.sign_manifest_receipt(&x.row).await.unwrap(),
        ManifestReceipt::BytesNotHeld
    );
    assert_eq!(receipts_of(&w.node, &a).await, vec![]);

    // The row replicates before the blob is uploaded anywhere.
    replicate_serving(&w.node, &eb, &b, &x.row, "the build row, to B").await;
    replicate_serving(&w.node, &ec, &c, &x.row, "the build row, to C").await;
    for (name, e) in [("B", &eb), ("C", &ec)] {
        assert_eq!(missing(e).await, vec![entry], "{name} lacks the blob");
        let (st, held, token) = stands(e, &x.row).await;
        assert!(
            !st && !held,
            "{name}: without its blob the build does not stand: {token}"
        );
    }
    let (da, db, dc) = (
        w.node.federation_directory(),
        eb.federation_directory(),
        ec.federation_directory(),
    );
    let (da, db, dc) = (da.as_ref(), db.as_ref(), dc.as_ref());
    // B holds the row and no receipt of A's: it does not take.
    word_is(
        "B takes, no receipt",
        may_receive_blob(db, &b, &a, &x.hash, &link(&a, size))
            .await
            .unwrap()
            .word(),
        "sender_no_receipt",
    );

    // (2) The host uploads the manifest on A. The registration door signs
    // A's own `here` (63.4.0): the host signs nothing itself, A offers at
    // once, and a second upload or an explicit call signs no second receipt.
    w.node
        .put_build_manifest_bytes(&x.row, &x.blob)
        .await
        .expect("registered on A");
    assert_eq!(missing(&w.node).await, vec![], "A holds the blob");
    let (st, held, token) = stands(&w.node, &x.row).await;
    assert!(st && held, "the build stands on A: {token}");
    let here_a = receipts_of(&w.node, &a).await;
    assert_eq!(here_a.len(), 1, "the door signed one receipt: {here_a:?}");
    let here_a = here_a[0];
    word_is(
        "A offers",
        may_offer_blob(da, &a, &b, &x.hash, &link(&b, size), true)
            .await
            .unwrap()
            .word(),
        "go",
    );
    assert_eq!(
        w.node.sign_manifest_receipt(&x.row).await.unwrap(),
        ManifestReceipt::InForce
    );
    assert_eq!(
        w.node
            .put_build_manifest_bytes(&x.row, &x.blob)
            .await
            .unwrap(),
        PutOutcome::AlreadyHeld(x.hash)
    );
    assert_eq!(
        receipts_of(&w.node, &a).await,
        vec![here_a],
        "a `here` in force is not signed again"
    );
    // B takes once it holds A's `here`. The receipt travels as a row does:
    // the audience gate serves it to B.
    replicate_serving(&w.node, &eb, &b, &here_a, "A's receipt, to B").await;
    word_is(
        "B takes from A",
        may_receive_blob(db, &b, &a, &x.hash, &link(&a, size))
            .await
            .unwrap()
            .word(),
        "go",
    );
    // C holds no receipt of B's: it does not take from B.
    replicate_serving(&w.node, &ec, &c, &here_a, "A's receipt, to C").await;
    word_is(
        "C takes from B, no receipt of B's",
        may_receive_blob(dc, &c, &b, &x.hash, &link(&b, size))
            .await
            .unwrap()
            .word(),
        "sender_no_receipt",
    );
    assert_eq!(
        eb.put_file_bytes(&x.row, &x.blob).await.unwrap(),
        PutOutcome::Stored(x.hash)
    );
    assert_eq!(missing(&eb).await, vec![], "B holds the blob");
    let (st, held, token) = stands(&eb, &x.row).await;
    assert!(st && held, "the build stands on B: {token}");
    // The door a pull lands through signs nothing (the caller that adopted
    // the bytes signs). B holds the bytes and A's receipt, and no receipt of
    // its own: it may not offer on A's.
    assert_eq!(receipts_of(&eb, &b).await, vec![]);
    word_is(
        "B offers on A's receipt",
        may_offer_blob(db, &b, &c, &x.hash, &link(&c, size), true)
            .await
            .unwrap()
            .word(),
        "own_receipt_pending",
    );
    // B signs by the explicit call: the bytes it holds pass the row's check.
    let ManifestReceipt::Signed(here_b) = eb.sign_manifest_receipt(&x.row).await.unwrap() else {
        panic!("B signs its own `here` for the build row")
    };
    assert_eq!(receipts_of(&eb, &b).await, vec![here_b]);
    assert_eq!(
        eb.sign_manifest_receipt(&x.row).await.unwrap(),
        ManifestReceipt::InForce
    );
    word_is(
        "B offers",
        may_offer_blob(db, &b, &c, &x.hash, &link(&c, size), true)
            .await
            .unwrap()
            .word(),
        "go",
    );
    replicate_serving(&eb, &ec, &c, &here_b, "B's receipt, to C").await;
    word_is(
        "C takes from B",
        may_receive_blob(dc, &c, &b, &x.hash, &link(&b, size))
            .await
            .unwrap()
            .word(),
        "go",
    );
    assert_eq!(
        ec.put_file_bytes(&x.row, &x.blob).await.unwrap(),
        PutOutcome::Stored(x.hash)
    );
    assert_eq!(missing(&ec).await, vec![], "C holds the blob");
    let (st, held, token) = stands(&ec, &x.row).await;
    assert!(st && held, "the build stands on C: {token}");
    sign_here(&ec, &pen_c, &x.row).await;
    word_is(
        "C offers",
        may_offer_blob(dc, &c, &a, &x.hash, &link(&a, size), true)
            .await
            .unwrap()
            .word(),
        "go",
    );

    // (3) The pipeline withdraws the build row. The signer keeps its copy
    // (CC 2.4); a node that is not the signer's cuts the blob (the family's
    // descent is bytes and words). The listing judges nothing: B lists the
    // row again, and the gate refuses the pull.
    let wd = content_withdraw(
        &w.pen,
        &Retraction {
            target_statement: &x.statement,
            head: &w.bundle,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms() + 10_000,
        },
    )
    .expect("the producer drafts a build row's withdraw");
    let wd = w.node.sign_draft(&wd).await.expect("the pipeline signs");
    w.node
        .put_edition2_statement(&wd, None)
        .await
        .expect("the door takes the pipeline's withdraw of its build row");
    assert_eq!(
        w.node.file_bytes(&x.hash).await.unwrap().as_deref(),
        Some(x.blob.as_slice()),
        "the signer's own copy is kept"
    );
    let wd_row = RowId::of_statement(&wd).expect("the withdrawal is a row");
    replicate_serving(&w.node, &eb, &b, &wd_row, "the withdrawal, to B").await;
    assert_eq!(
        eb.file_bytes(&x.hash).await.unwrap(),
        None,
        "B is not the signer: the withdrawn build's blob is cut"
    );
    assert_eq!(
        ec.file_bytes(&x.hash).await.unwrap().as_deref(),
        Some(x.blob.as_slice()),
        "C has not seen the withdrawal"
    );
    // B had said `here` for the blob and no longer holds it, so B says
    // `none` (CC 3.1.3.3: a holder ends its own report; the pipeline's
    // withdrawal of the row does not end it). A keeps its copy and signs
    // nothing more.
    let after_b = receipts_of(&eb, &b).await;
    assert_eq!(after_b.len(), 2, "B signed its `none`: {after_b:?}");
    let none_b = *after_b
        .iter()
        .find(|r| **r != here_b)
        .expect("B's new receipt");
    assert_eq!(
        receipts_of(&w.node, &a).await,
        vec![here_a],
        "the signer keeps its copy and its `here`"
    );
    // C has not seen the withdrawal and still reads B's `here`. Once B's
    // `none` reaches C, C takes from B no more.
    word_is(
        "C takes from B, on B's `here`",
        may_receive_blob(dc, &c, &b, &x.hash, &link(&b, size))
            .await
            .unwrap()
            .word(),
        "go",
    );
    for st in db
        .edition2_voices(&none_b)
        .await
        .expect("B's `none`, as held")
    {
        ec.put_edition2_statement(&st, None)
            .await
            .unwrap_or_else(|e| panic!("C keeps B's `none`: {e}"));
    }
    word_is(
        "C takes from B, after B's `none`",
        may_receive_blob(dc, &c, &b, &x.hash, &link(&b, size))
            .await
            .unwrap()
            .word(),
        "sender_no_receipt",
    );
    // A second sweep of the same withdrawal signs nothing more.
    eb.withdrawal_sweep().await.expect("B sweeps");
    assert_eq!(
        receipts_of(&eb, &b).await,
        after_b,
        "one `none` ends the `here`: none is signed twice"
    );
    assert_eq!(missing(&eb).await, vec![entry], "listed again: a listing");
    word_is(
        "B takes a withdrawn build's blob",
        may_receive_blob(db, &b, &a, &x.hash, &link(&a, size))
            .await
            .unwrap()
            .word(),
        "withdrawn",
    );
    let (st, _, token) = stands(&eb, &x.row).await;
    assert!(!st, "a withdrawn build does not stand on B: {token}");

    // A pull that lands after the withdrawal: neither byte door keeps the
    // blob on B, and B signs no `here` for it. The signer's own copy is not
    // cut by putting it again.
    let refused = |r: Result<PutOutcome, _>, door: &str| {
        let e = format!("{:?}", r.map_err(|e| format!("{e:?}")).expect_err(door));
        assert!(e.contains("row_withdrawn"), "{door}: {e}");
    };
    refused(eb.put_file_bytes(&x.row, &x.blob).await, "put_file_bytes");
    assert_eq!(eb.file_bytes(&x.hash).await.unwrap(), None, "not kept");
    refused(
        eb.put_build_manifest_bytes(&x.row, &x.blob).await,
        "put_build_manifest_bytes",
    );
    assert_eq!(eb.file_bytes(&x.hash).await.unwrap(), None, "not kept");
    assert_eq!(receipts_of(&eb, &b).await, after_b, "and no `here` signed");
    assert_eq!(
        w.node.put_file_bytes(&x.row, &x.blob).await.unwrap(),
        PutOutcome::AlreadyHeld(x.hash),
        "the signer keeps its copy"
    );
}

// ── (4) a blob a held manifest row names is kept ────────────────────────────

/// On a node that is nobody's device: the build's manifest blob, a member's
/// `file:v1` row naming that same digest, and (the control) a file of the
/// member's own. The member withdraws both file rows. The member's own bytes
/// are cut; the manifest's stay, because the held build row names them.
async fn a_manifest_blob_is_kept(dsn: &str) {
    let w = world(dsn).await;
    w.node
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let x = build(&w, "9.2.0", 11, 3).await;
    w.node
        .put_build_manifest_bytes(&x.row, &x.blob)
        .await
        .expect("registered");

    // A member, and a public room of its own.
    let m = person(0xC7).await;
    w.node
        .put_edition2_statement(&m.record, None)
        .await
        .expect("the member's key record");
    let base = now_ms() - 600_000;
    let nonce: [u8; 32] = Sha256::digest(base.to_be_bytes()).into();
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
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = m.engine.sign_draft(&founded.draft).await.expect("signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    w.node
        .put_edition2_statement(&fa, None)
        .await
        .expect("room");
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "a.bin",
        codec: None,
    };
    // The control: a file of the member's own, its bytes held here.
    let mut own = format!("the member's own file {base} ").into_bytes();
    own.resize(64 * 1024, b'.');
    let own_sha: [u8; 32] = Sha256::digest(&own).into();
    let mut rows = Vec::new();
    // The address a file row carries is text its author types: the second
    // row names the build manifest's digest.
    for (i, (sha, size)) in [(own_sha, own.len() as u64), (x.hash, 64 * 1024)]
        .into_iter()
        .enumerate()
    {
        let digest = format!("sha256:{}", hex::encode(sha));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 1_000 + i as u64,
        };
        let d = file_row(
            &m.pen,
            ciris_persist::ask::produce::FileAddress::Digest(&digest),
            size,
            None,
            &body,
            &facts,
        )
        .expect("file row");
        let st = m.engine.sign_blind_draft(&d).await.expect("signs");
        w.node
            .put_edition2_statement(&st, None)
            .await
            .expect("file row");
        rows.push((RowId::of_statement(&st).unwrap(), st));
    }
    w.node
        .put_file_bytes(&rows[0].0, &own)
        .await
        .expect("the member's own bytes kept");
    let dir = w.node.federation_directory();
    for (row, _) in &rows {
        assert!(file_row_of(dir.as_ref(), row).await.unwrap().is_some());
    }
    assert!(w.node.file_bytes(&own_sha).await.unwrap().is_some());
    assert!(w.node.file_bytes(&x.hash).await.unwrap().is_some());
    // The registration door signed this node's `here` for the build row.
    // The member's file row names the same digest at another placement (its
    // room); the receipt states the build row's placement, follows the build
    // row, and is served to a peer in no room.
    let here = receipts_of(&w.node, &w.pen.iss).await;
    assert_eq!(here.len(), 1, "one receipt, the build row's: {here:?}");
    assert_eq!(
        may_receive(dir.as_ref(), &here[0], &"a-peer-in-no-room".to_owned())
            .await
            .unwrap(),
        MayReceive::Yes,
        "the receipt follows the row whose placement it states"
    );
    // A build row that names the digest of the member's own file. This node
    // holds those bytes, kept for the member's file row; they are no manifest
    // of that build row, so the node signs no `here` for it.
    let (odd_row, _) = build_row_naming(&w, "9.2.1", own_sha, own.len() as u64).await;
    assert_eq!(
        w.node.sign_manifest_receipt(&odd_row).await.unwrap(),
        ManifestReceipt::BytesNotHeld,
        "bytes kept under another row are not this row's manifest"
    );
    assert_eq!(
        receipts_of(&w.node, &w.pen.iss).await,
        here,
        "no receipt was signed for it"
    );

    for (i, (_, st)) in rows.iter().enumerate() {
        let wd = content_withdraw(
            &m.pen,
            &Retraction {
                target_statement: st,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 6_000 + i as u64,
            },
        )
        .expect("withdraw");
        let wd = m.engine.sign_draft(&wd).await.expect("signs");
        w.node
            .put_edition2_statement(&wd, None)
            .await
            .expect("withdrawal kept");
    }
    assert_eq!(
        w.node.file_bytes(&own_sha).await.unwrap(),
        None,
        "the control: this node cuts a withdrawn file's bytes"
    );
    assert_eq!(
        w.node.file_bytes(&x.hash).await.unwrap().as_deref(),
        Some(x.blob.as_slice()),
        "the manifest's bytes stay: the held build row names them"
    );
    let (st, held, token) = stands(&w.node, &x.row).await;
    assert!(st && held, "the build still stands: {token}");
}

// ── per backend ─────────────────────────────────────────────────────────────

/// Every scenario of this file runs on a large stack. A long scenario's own
/// poll frame, in a debug build, is close to the 2 MiB a test thread has, and
/// the door's deepest path needs the rest (measured for the three-store
/// scenario: 2.1 MiB in all).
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

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_the_blob_gates_read_a_build_row() {
    big(|| async {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("sqlite:///{}", dir.path().join("bb.db").display());
        gates_read_build_rows(&dsn, 0xE5).await;
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_the_blob_gates_read_a_build_row() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        gates_read_build_rows(&dsn, 0xE6).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_a_build_blob_moves_across_three_stores() {
    big(|| async {
        three_stores("sqlite::memory:", "sqlite::memory:", "sqlite::memory:").await;
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_build_blob_moves_across_three_stores() {
    big(|| async {
        let mut dbs: Vec<(String, String, String)> = Vec::new();
        for _ in 0..3 {
            let Some(db) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                // No database made so far is left behind.
                for (_, base, name) in &dbs {
                    fresh_pg::drop_pg(base, name).await;
                }
                return;
            };
            dbs.push(db);
        }
        three_stores(&dbs[0].0, &dbs[1].0, &dbs[2].0).await;
        for (_, base, name) in &dbs {
            fresh_pg::drop_pg(base, name).await;
        }
    });
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_the_listing_covers_both_manifest_families() {
    big(|| async {
        let home = tempfile::tempdir().expect("a folder");
        let path = home.path().join("listing.db");
        let dsn = format!("sqlite:///{}", path.display());
        let w = the_listing_covers_both_families(&dsn).await;
        let other = rusqlite::Connection::open(&path).expect("another connection");
        other
            .busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        other.execute_batch("BEGIN IMMEDIATE").expect("the writer");
        the_listing_waits_for_no_writer(&w).await;
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_the_listing_covers_both_manifest_families() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let w = the_listing_covers_both_families(&dsn).await;
        let (other, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
            .await
            .expect("another connection");
        tokio::spawn(conn);
        other
            .batch_execute("BEGIN; SELECT 1 FROM cirislens.federation_blobs FOR UPDATE")
            .await
            .expect("every blob's row");
        the_listing_waits_for_no_writer(&w).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_a_blob_a_held_manifest_row_names_is_kept() {
    big(|| async {
        a_manifest_blob_is_kept("sqlite::memory:").await;
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_blob_a_held_manifest_row_names_is_kept() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        a_manifest_blob_is_kept(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}
