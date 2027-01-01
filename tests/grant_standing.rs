//! v62.0.3 (CC 3.1.2.1) — an acceptance outside the rule is ADMITTED and
//! concludes nothing; whether a root grant stands is Verify's reading
//! (`build_standing::grant_in_force`, through `Engine::root_grant_confers`).
//!
//! A grantee (a node, its key owned by a person through a live owner binding)
//! is granted `infra:attest` for a project by two of the three fixture
//! holders. Then, in a world of its own each:
//! - the owner's acceptance citing the live binding: the grant confers;
//! - an acceptance signed and authored by the grantee: admitted, confers nothing;
//! - an acceptance about another grantee: admitted, confers nothing;
//! - an acceptance for a grantee with no owner: admitted, confers nothing.
//!
//! v62.8.0 (CIRISPersist#1325; CC rc24, 3.1.2.1, "The file-tree manifest"):
//! the same grant, found by key, confers the file-tree scope; the tree row
//! (`provenance:file_manifest:{target}`, member `tree`) is judged by Verify
//! through the seam in `ask::file_trees` (CIRISVerify 23.16), listed beside and
//! apart from the build rows, its blob bounded before any read. The rows of
//! these witnesses cannot be held: the door's blind check is the Kernel's
//! (kernel-v0.6.22, CC pre15) refused the family (`family_unknown`) until
//! CIRISKernel#122; at kernel-v0.6.23 (CC rc24-pre1) it admits it, so the tree
//! and approval witnesses run, on sqlite and on postgres.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/big_stack.rs"]
mod big_stack;
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::GrantRefusal;
use ciris_persist::ask::manifest_standing::ManifestVerdict;
use ciris_persist::ask::produce::{further_voice, grant_acceptance, pipeline_grant, Pen};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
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
    world_over(dsn, case, None).await
}

/// [`world`], its grant naming the later bundle `later` (imported first)
/// instead of the bundle in force.
async fn world_over(
    dsn: &str,
    case: Case,
    later: Option<&ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2>,
) -> World {
    world_scoped(dsn, case, later, &["infra:attest"]).await
}

/// [`world_over`], its grant giving `scopes`.
async fn world_scoped(
    dsn: &str,
    case: Case,
    later: Option<&ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2>,
    scopes: &[&str],
) -> World {
    world_built(dsn, case, later, scopes, true).await
}

/// [`world_scoped`]. With `import_first` false the later bundle the grant
/// names is NOT imported: the node hears the grant before it holds the
/// bundle, and the caller imports it.
async fn world_built(
    dsn: &str,
    case: Case,
    later: Option<&ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2>,
    scopes: &[&str],
    import_first: bool,
) -> World {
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
    let bundle = match later {
        Some(v2) => {
            if import_first {
                import_bundle(&node, v2).await;
            }
            v2.object_id
        }
        None => {
            ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
                .await
                .expect("the genesis in force")
                .bundle
                .expect("one bundle")
                .0
        }
    };
    let g = pipeline_grant(
        &holder_pen(1),
        &node_key,
        scopes,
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

async fn confers(w: &World) -> Result<(), GrantRefusal> {
    w.node
        .root_grant_confers(
            &w.grant_hex,
            "infra:attest:provenance:build_manifest",
            Some("agent"),
        )
        .await
        .map(|_| ())
}

/// v62.6.0 (CIRISPersist#1325; CIRISServer 0.7.0) — the pipeline's
/// standing found by its key, its build row and blob, and Verify's verdict.
async fn a_pipelines_build_stands(w: &World) {
    use ciris_persist::ask::accord_root::KeyConfers;
    use ciris_persist::ask::blobs::PutOutcome;
    use ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE;
    use ciris_persist::ask::produce::{build_manifest, BuildManifest};
    use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
    use sha2::{Digest, Sha256};

    // The grant, found by the pipeline's key.
    let k = w
        .node
        .key_confers(&w.node_key, BUILD_MANIFEST_SCOPE, Some("agent"))
        .await
        .expect("read");
    // v62.8.0 (CIRISPersist#1325): `Yes` names the owner's acceptance row,
    // the `stands_on` a build row draft needs.
    let acceptance = match &k {
        KeyConfers::Yes(_, acceptance) => *acceptance,
        other => panic!("the accepted grant confers: {other:?}"),
    };
    assert_eq!(
        acceptance, w.answer,
        "`Yes` carries the owner's acceptance row"
    );
    let k = w
        .node
        .key_confers(&w.node_key, BUILD_MANIFEST_SCOPE, Some("edge"))
        .await
        .expect("read");
    assert!(
        matches!(&k, KeyConfers::No(r) if !r.is_empty()),
        "a project the grant does not list: {k:?}"
    );
    let k = w
        .node
        .key_confers(&identity_ref_of(0x7E), BUILD_MANIFEST_SCOPE, None)
        .await
        .expect("read");
    assert!(
        matches!(&k, KeyConfers::No(r) if r.is_empty()),
        "a key no grant names: {k:?}"
    );

    // The blob and the row the pipeline signs over its digest.
    let target = "x86_64-unknown-linux-gnu";
    let m = BinaryManifest::new(
        "agent",
        "3.0.2",
        target,
        [1; 32],
        vec![FunctionLeaf {
            name: "main".into(),
            offset: 0,
            size: 16,
            hash: [7; 32],
        }],
        true,
        "ciris-manifest-tool/23.6.0",
    )
    .expect("manifest");
    let blob = encode(&m).expect("encode");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let d = build_manifest(
        &node_pen().await,
        &BuildManifest {
            target,
            project: "agent",
            version: "3.0.2",
            manifest_hash: &hash,
            manifest_size: u64::try_from(blob.len()).unwrap(),
            head: &w.bundle,
            stands_on: Some(&acceptance.0),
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
    let row = RowId::of_statement(&st).expect("build row");

    let e = w.node.build_standing(&row).await.expect("read");
    println!(
        "BUILD before its blob: stands {}, blob held {}, refusal {:?}",
        e.standing.stands, e.blob_held, e.standing.refusal
    );
    assert!(!e.standing.stands && !e.blob_held, "no blob, no standing");
    assert_eq!(
        w.node
            .put_build_manifest_bytes(&row, b"not the manifest")
            .await
            .expect("put"),
        PutOutcome::NotTheAddress,
        "other bytes are refused"
    );
    assert_eq!(
        w.node
            .put_build_manifest_bytes(&row, &blob)
            .await
            .expect("put"),
        PutOutcome::Stored(hash)
    );
    let e = w.node.build_standing(&row).await.expect("read");
    println!(
        "BUILD with its blob: stands {}, row {}, grant {:?}, refusal {:?}, waiting {:?}",
        e.standing.stands,
        e.standing.manifest_row_verdict,
        e.standing.grant_verdict,
        e.standing.refusal,
        e.standing.waiting
    );
    assert!(
        e.blob_held && e.standing.stands,
        "the build stands: {:?}",
        e.standing
    );
    let all = w
        .node
        .builds_of("agent", "3.0.2", None)
        .await
        .expect("read");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].row, row);
    assert!(
        w.node
            .builds_of("agent", "3.0.2", Some(target))
            .await
            .expect("read")
            .len()
            == 1
    );
    assert!(w
        .node
        .builds_of("agent", "3.0.2", Some("aarch64-apple-darwin"))
        .await
        .expect("read")
        .is_empty());
    assert!(w
        .node
        .builds_of("agent", "9.9.9", None)
        .await
        .expect("read")
        .is_empty());
    assert_eq!(
        w.node.file_bytes(&hash).await.expect("read").as_deref(),
        Some(blob.as_slice()),
        "the blob is served by its digest"
    );
}

/// A held build row of `agent` at `version` citing `cites`, with its blob when
/// `with_blob`. Returns the row id.
async fn cited_build(w: &World, version: &str, cites: &[[u8; 32]], with_blob: bool) -> RowId {
    slot_build(w, version, cites, with_blob, 9, None).await
}

/// As [`cited_build`], with the manifest's content chosen by `salt` (so two
/// rows at one slot can differ) and optionally superseding an earlier row.
async fn slot_build(
    w: &World,
    version: &str,
    cites: &[[u8; 32]],
    with_blob: bool,
    salt: u8,
    supersedes: Option<&[u8]>,
) -> RowId {
    slot_build_st(w, version, cites, with_blob, salt, supersedes)
        .await
        .0
}

/// [`slot_build`], and the statement the pipeline signed.
async fn slot_build_st(
    w: &World,
    version: &str,
    cites: &[[u8; 32]],
    with_blob: bool,
    salt: u8,
    supersedes: Option<&[u8]>,
) -> (RowId, Vec<u8>) {
    slot_build_at(w, version, cites, with_blob, salt, supersedes, &w.bundle).await
}

/// [`slot_build_st`] for a manifest that names the bundle `head`.
#[allow(clippy::too_many_arguments)]
async fn slot_build_at(
    w: &World,
    version: &str,
    cites: &[[u8; 32]],
    with_blob: bool,
    salt: u8,
    supersedes: Option<&[u8]>,
    head: &[u8; 32],
) -> (RowId, Vec<u8>) {
    use ciris_persist::ask::accord_root::KeyConfers;
    use ciris_persist::ask::produce::{build_manifest, BuildManifest};
    use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
    use sha2::{Digest, Sha256};
    let target = "x86_64-unknown-linux-gnu";
    let acceptance = match w
        .node
        .key_confers(
            &w.node_key,
            ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE,
            Some("agent"),
        )
        .await
        .expect("read")
    {
        KeyConfers::Yes(_, a) => a,
        other => panic!("the accepted grant confers: {other:?}"),
    };
    let m = BinaryManifest::new(
        "agent",
        version,
        target,
        [2; 32],
        vec![FunctionLeaf {
            name: "main".into(),
            offset: 0,
            size: 16,
            hash: [salt; 32],
        }],
        true,
        "ciris-manifest-tool/23.6.0",
    )
    .expect("manifest");
    let blob = encode(&m).expect("encode");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let d = build_manifest(
        &node_pen().await,
        &BuildManifest {
            target,
            project: "agent",
            version,
            manifest_hash: &hash,
            manifest_size: u64::try_from(blob.len()).unwrap(),
            head,
            stands_on: Some(&acceptance.0),
            supersedes,
            cites,
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("build row draft");
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    w.node
        .submit_voice(&st)
        .await
        .unwrap_or_else(|e| panic!("the door admits the build row: {e}"));
    let row = RowId::of_statement(&st).expect("build row");
    if with_blob {
        w.node
            .put_build_manifest_bytes(&row, &blob)
            .await
            .expect("put");
    }
    (row, st)
}

/// v62.8.0 (CC 3.1.2.1, "Builds that compose") — the cited rows are folded
/// into a build's verdict: a citation of a standing row stands; of an unheld
/// row waits, naming it; of a row that fails fails, naming row and line; two
/// levels deep; past eight levels waits.
///
/// v63.8.0 — one function per case, each with a frame of its own: as one, its
/// frame was a third of the 2 MiB stack a test runs on.
async fn a_build_that_cites_folds_its_cited_rows(w: &World) {
    let ok = Box::pin(a_citation_of_a_standing_or_an_unheld_row(w)).await;
    Box::pin(a_citation_of_a_failing_row(w, &ok)).await;
    Box::pin(a_chain_of_citations_past_the_bound(w)).await;
    Box::pin(the_order_of_the_citations(w)).await;
}

/// Cites a standing row (returned: a row that cites one and stands), and one
/// nobody holds.
async fn a_citation_of_a_standing_or_an_unheld_row(w: &World) -> RowId {
    use ciris_verify_core::edition2::build_standing::StandingWait;
    let base = cited_build(w, "c-base", &[], true).await;
    assert!(w.node.build_standing(&base).await.unwrap().standing.stands);

    // Cites a standing row: stands, and the verdict names it.
    let ok = cited_build(w, "c-ok", &[base.0], true).await;
    let e = w.node.build_standing(&ok).await.expect("read");
    assert!(e.standing.stands, "{:?}", e.standing);
    assert_eq!(
        e.standing.cited_verdicts,
        vec![(base.0, "stands".to_owned())]
    );

    // Cites a row nobody holds: waits, naming it; never stands.
    let ghost = [0xC1u8; 32];
    let w1 = cited_build(w, "c-ghost", &[ghost], true).await;
    let e = w.node.build_standing(&w1).await.expect("read");
    assert!(
        !e.standing.stands && e.standing.refusal.is_none(),
        "{:?}",
        e.standing
    );
    assert!(e.standing.waiting.contains(&StandingWait::Cited(ghost)));
    assert_eq!(
        e.verdict,
        Some(ManifestVerdict::Waits(vec![("cited", RowId(ghost))])),
        "the Kernel waits on the cited row alone"
    );
    assert_eq!(
        e.standing.cited_verdicts,
        vec![(ghost, "not_held".to_owned())]
    );
    ok
}

/// Cites a row that fails, at one level and at two; `ok` cites a standing row.
async fn a_citation_of_a_failing_row(w: &World, ok: &RowId) {
    use ciris_verify_core::edition2::build_standing::StandingRefusal;
    // Cites a row that fails (its blob is not held): refused, naming the row
    // and its line.
    let bad = cited_build(w, "c-bad", &[], false).await;
    assert!(!w.node.build_standing(&bad).await.unwrap().standing.stands);
    let on_bad = cited_build(w, "c-on-bad", &[bad.0], true).await;
    let e = w.node.build_standing(&on_bad).await.expect("read");
    assert!(!e.standing.stands);
    match &e.standing.refusal {
        Some(StandingRefusal::CitedRow { row, refusal }) => {
            assert_eq!(*row, bad.0);
            assert_eq!(refusal.token(), "build_manifest_descriptor_mismatch");
        }
        other => panic!("refused naming the cited row: {other:?}"),
    }
    assert_eq!(
        e.standing.token(),
        "refused:cited_row_refused:build_manifest_descriptor_mismatch"
    );

    // Two levels: a row citing the one that cites a standing row stands; one
    // citing the one that cites the failing row fails, naming the line.
    let deep_ok = cited_build(w, "c-deep-ok", &[ok.0], true).await;
    assert!(
        w.node
            .build_standing(&deep_ok)
            .await
            .unwrap()
            .standing
            .stands
    );
    let deep_bad = cited_build(w, "c-deep-bad", &[on_bad.0], true).await;
    let e = w.node.build_standing(&deep_bad).await.expect("read");
    assert!(!e.standing.stands);
    assert_eq!(
        e.standing.token(),
        "refused:cited_row_refused:cited_row_refused:build_manifest_descriptor_mismatch"
    );
}

/// A chain past the depth bound (8) waits where one within it stands.
async fn a_chain_of_citations_past_the_bound(w: &World) {
    use ciris_verify_core::edition2::build_standing::StandingWait;
    let mut prev = cited_build(w, "c-chain-0", &[], true).await;
    let mut chain = vec![prev];
    for i in 1..=9 {
        prev = cited_build(w, &format!("c-chain-{i}"), &[prev.0], true).await;
        chain.push(prev);
    }
    let within = w.node.build_standing(&chain[8]).await.expect("read");
    assert!(within.standing.stands, "{:?}", within.standing);
    let past = w.node.build_standing(&chain[9]).await.expect("read");
    assert!(
        !past.standing.stands && past.standing.refusal.is_none(),
        "past the bound the row waits, never passes: {:?}",
        past.standing
    );
    // It waits on the row whose own verdict waits (the one that cites the
    // row past the bound), not on any other.
    assert!(
        past.standing
            .waiting
            .contains(&StandingWait::Cited(chain[8].0)),
        "{:?}",
        past.standing.waiting
    );
}

/// The same rows within the bound stand whatever the order of the cites
/// (R cites A and B; A -> a2 -> .. -> a6 -> B; B -> C -> D).
async fn the_order_of_the_citations(w: &World) {
    let d = cited_build(w, "o-d", &[], true).await;
    let c = cited_build(w, "o-c", &[d.0], true).await;
    let b = cited_build(w, "o-b", &[c.0], true).await;
    let mut tip = b;
    for i in (1..=6).rev() {
        tip = cited_build(w, &format!("o-a{i}"), &[tip.0], true).await;
    }
    let r1 = cited_build(w, "o-r1", &[tip.0, b.0], true).await;
    let r2 = cited_build(w, "o-r2", &[b.0, tip.0], true).await;
    for r in [r1, r2] {
        let e = w.node.build_standing(&r).await.expect("read");
        assert!(e.standing.stands, "{:?}", e.standing);
    }
}

/// v62.8.0 (CC 2.7.7 rule 2; CC 3.1.2.1) — persist presents the signer's other
/// rows of the slot, so Verify sees equivocation and a supersession: two
/// builds by one signer at one (project, version, target) with different
/// manifests are each refused; a `supersedes` of the earlier row is not
/// equivocation (the earlier one is superseded, the later one stands); a
/// row of another signer is not a peer.
async fn a_slot_peer_is_seen(w: &World) {
    let x = slot_build(w, "e-1", &[], true, 9, None).await;
    assert!(
        w.node.build_standing(&x).await.unwrap().standing.stands,
        "alone it stands"
    );
    let y = slot_build(w, "e-1", &[], true, 10, None).await;
    for r in [x, y] {
        let e = w.node.build_standing(&r).await.expect("read");
        assert!(!e.standing.stands, "{:?}", e.standing);
        assert_eq!(
            e.standing.token(),
            "refused:build_manifest_equivocation",
            "whichever is asked"
        );
        assert_eq!(kernel_token(&e), "refused:build_manifest_equivocation");
    }
    // A legitimate supersession is not equivocation.
    let (z1, z1_st) = slot_build_st(w, "e-2", &[], true, 9, None).await;
    let z2 = slot_build(w, "e-2", &[], true, 10, Some(&z1_st)).await;
    let e = w.node.build_standing(&z2).await.expect("read");
    assert!(e.standing.stands, "{:?}", e.standing);
    let e = w.node.build_standing(&z1).await.expect("read");
    assert_eq!(e.standing.token(), "refused:build_manifest_superseded");
    assert_eq!(kernel_token(&e), "refused:build_manifest_superseded");
    // Another signer's row at the same (project, version, target) is not a
    // peer: the pipeline's own row there still stands.
    {
        use ciris_persist::ask::produce::{build_manifest, BuildManifest};
        let other = holder_pen(7);
        let d = build_manifest(
            &other,
            &BuildManifest {
                target: "x86_64-unknown-linux-gnu",
                project: "agent",
                version: "e-3",
                manifest_hash: &[1u8; 32],
                manifest_size: 10,
                head: &w.bundle,
                stands_on: Some(&w.answer.0),
                supersedes: None,
                cites: &[],
                asserted_at_ms: now_ms() + 3_000,
            },
        )
        .expect("draft");
        let st = holder_sign(7, &d);
        w.node
            .put_edition2_statement(&st, None)
            .await
            .expect("another signer's row is held");
        let mine = slot_build(w, "e-3", &[], true, 9, None).await;
        let e = w.node.build_standing(&mine).await.expect("read");
        assert!(e.standing.stands, "{:?}", e.standing);
    }
    // A row citing more than 256 rows is not walked: it waits, naming the cap.
    let many: Vec<[u8; 32]> = (0..257u16)
        .map(|i| {
            let mut d = [0xEEu8; 32];
            d[..2].copy_from_slice(&i.to_be_bytes());
            d
        })
        .collect();
    let capped = slot_build(w, "e-cap", &many, true, 9, None).await;
    let e = w.node.build_standing(&capped).await.expect("read");
    assert!(
        !e.standing.stands && e.standing.refusal.is_none(),
        "{:?}",
        e.standing
    );
    assert!(
        e.standing
            .cited_verdicts
            .contains(&(capped.0, "cites_over_cap:256".to_owned())),
        "{:?}",
        e.standing.cited_verdicts
    );
    // A listing sees the same.
    let all = w.node.builds_of("agent", "e-1", None).await.expect("read");
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|e| !e.standing.stands));
}

/// v62.8.0 (reviewer, CIRISPersist#1325) — the slot peers are the signer's
/// own rows, by PROVEN author. A stranger can write `sub` (the index key) and
/// `iss` (stored even where the key is not of it): neither puts a stranger's
/// row into the victim's peers, its cap, or Verify's equivocation reading.
async fn a_stranger_is_not_a_slot_peer(w: &World) {
    use ciris_persist::ask::produce::{build_manifest, claim_withdraw, BuildManifest};
    let stranger = holder_pen(7);
    let victim_pen = node_pen().await;
    let (victim, vst) = slot_build_st(w, "s-1", &[], true, 9, None).await;
    assert!(
        w.node
            .build_standing(&victim)
            .await
            .unwrap()
            .standing
            .stands
    );
    let target = "x86_64-unknown-linux-gnu";
    let stranger_row = |hash: [u8; 32], at: u64, pen: &Pen| {
        build_manifest(
            pen,
            &BuildManifest {
                target,
                project: "agent",
                version: "s-1",
                manifest_hash: &hash,
                manifest_size: 10,
                head: &w.bundle,
                stands_on: Some(&w.answer.0),
                supersedes: None,
                cites: &[],
                asserted_at_ms: at,
            },
        )
        .expect("draft")
    };
    // (i) 65 rows by a stranger key whose `sub` is the victim, at the victim's
    // slot: the victim's build still stands.
    for i in 0..65u16 {
        let mut hash = [0x30u8; 32];
        hash[..2].copy_from_slice(&i.to_be_bytes());
        let d = stranger_row(hash, now_ms() + 4_000 + u64::from(i), &stranger);
        let rd = redraft(
            &holder_sign(7, &d),
            &stranger,
            &victim_pen.iss,
            &stranger.iss,
        );
        let st = holder_sign(7, &rd);
        w.node
            .put_edition2_statement(&st, None)
            .await
            .unwrap_or_else(|e| panic!("the stranger's row about the victim is held: {e:?}"));
    }
    let e = w.node.build_standing(&victim).await.expect("read");
    assert!(
        e.standing.stands,
        "65 strangers' rows with the victim's `sub` do not move it: {:?}",
        e.standing
    );
    // (ii) a row whose `iss` is the victim's, signed by the stranger's key
    // (held, its key not of the issuer), with another manifest: not equivocation.
    let forged_pen = Pen {
        kid: stranger.kid,
        iss: victim_pen.iss.clone(),
    };
    let d = stranger_row([0x77; 32], now_ms() + 5_000, &forged_pen);
    let st = holder_sign(7, &d);
    w.node
        .put_edition2_statement(&st, None)
        .await
        .unwrap_or_else(|e| panic!("the forged-issuer row is held: {e:?}"));
    let e = w.node.build_standing(&victim).await.expect("read");
    assert!(
        e.standing.stands,
        "a row naming the victim as issuer, signed by another key, is not equivocation: {:?}",
        e.standing
    );
    // (ii-b) 65 DISTINCT other keys, each writing one row whose `iss` is the
    // victim's at the slot: no stranger's key count makes the victim wait.
    for seed in 100..165u8 {
        let pen = Pen {
            kid: kid_of(seed),
            iss: victim_pen.iss.clone(),
        };
        let d = stranger_row([seed; 32], now_ms() + 5_100 + u64::from(seed), &pen);
        let st = holder_sign(seed, &d);
        w.node
            .put_edition2_statement(&st, None)
            .await
            .unwrap_or_else(|e| panic!("the forged-issuer row of key {seed} is held: {e:?}"));
    }
    let e = w.node.build_standing(&victim).await.expect("read");
    assert!(
        e.standing.stands,
        "65 other keys writing the victim's `iss` do not make it wait: {:?}",
        e.standing
    );
    // (iii) 65 withdrawals naming the victim's row. By the stranger's own
    // identity the door STORES them (probe 48927180667: it did not refuse):
    // they reach the filter, which drops them (another `iss`)...
    let mut stored = 0usize;
    for i in 0..65u64 {
        let d = claim_withdraw(&stranger, &vst, Some(&w.bundle), now_ms() + 6_000 + i)
            .expect("withdraws draft");
        if w.node
            .put_edition2_statement(&holder_sign(7, &d), None)
            .await
            .is_ok()
        {
            stored += 1;
        }
    }
    assert_eq!(stored, 65, "the door stores a stranger's withdrawal");
    let e = w.node.build_standing(&victim).await.expect("read");
    assert!(e.standing.stands, "{:?}", e.standing);
    // ...and the hand-drafted variant: `iss` = the victim, signed by another
    // key (held, its key not of the issuer).
    for i in 0..65u64 {
        let d = claim_withdraw(&forged_pen, &vst, Some(&w.bundle), now_ms() + 7_000 + i)
            .expect("withdraws draft");
        w.node
            .put_edition2_statement(&holder_sign(7, &d), None)
            .await
            .unwrap_or_else(|e| panic!("the forged-issuer withdrawal is held: {e:?}"));
    }
    let e = w.node.build_standing(&victim).await.expect("read");
    assert!(
        e.standing.stands,
        "65 forged-issuer withdrawals do not withdraw or stall it: {:?}",
        e.standing
    );
    // (iii-b) a `withdraws` by the signer itself that states another family
    // than the row's is no withdrawal of it.
    {
        let d = claim_withdraw(&victim_pen, &vst, Some(&w.bundle), now_ms() + 8_000)
            .expect("withdraws draft");
        let d = draft_row(
            &victim_pen.kid,
            &victim_pen.iss,
            &victim_pen.iss,
            "withdraws",
            &ciris_persist::federation::edition2::emit::family_of_dimension("config:x:v1")
                .expect("a family"),
            &cde::decode(&d.payload).expect("payload"),
        )
        .expect("row");
        let st = w.node.sign_draft(&d).await.expect("sign");
        w.node
            .put_edition2_statement(&st, None)
            .await
            .unwrap_or_else(|e| panic!("the row is held: {e:?}"));
        let e = w.node.build_standing(&victim).await.expect("read");
        assert!(e.standing.stands, "{:?}", e.standing);
    }
    // (iv) the signer's own second, un-superseded row at the slot still
    // equivocates (the first witness of `a_slot_peer_is_seen`, here at the
    // slot the strangers wrote to).
    let own2 = slot_build(w, "s-1", &[], true, 10, None).await;
    for r in [victim, own2] {
        let e = w.node.build_standing(&r).await.expect("read");
        assert_eq!(e.standing.token(), "refused:build_manifest_equivocation");
    }
    // The cap: 66 of the signer's own rows at one slot read as waiting.
    let mut last = None;
    for salt in 1..=66u8 {
        last = Some(slot_build(w, "s-cap", &[], false, salt, None).await);
    }
    let last = last.unwrap();
    let e = w.node.build_standing(&last).await.expect("read");
    assert!(!e.standing.stands, "{:?}", e.standing);
    assert!(
        e.standing
            .cited_verdicts
            .contains(&(last.0, "slot_peers_over_cap:64".to_owned())),
        "{:?}",
        e.standing.cited_verdicts
    );
}

/// A `ciris-file-manifest/1` blob, as the CC rc24 text states it: a map of
/// exactly `format`, `project`, `version`, `target`, `tool` and `files`; each
/// entry of `files` a map of `path`, `size` and `sha256` (32 bytes), in
/// ascending byte order of path; no float; the deterministic encoding.
fn tree_blob(project: &str, version: &str, target: &str, paths: &[&str]) -> Vec<u8> {
    let text = |s: &str| Value::Text(s.to_owned());
    let files: Vec<Value> = paths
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

/// v62.8.0 — the draft states what the CC text says of a file-tree row, and
/// nothing of a build row.
#[test]
fn a_tree_row_draft_states_tree_not_build() {
    use ciris_persist::ask::produce::{file_manifest, FileManifest};
    let pen = holder_pen(7);
    let (head, on, cite, hash) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
    let f = FileManifest {
        target: "x86_64-unknown-linux-gnu",
        project: "agent",
        version: "3.0.2",
        manifest_hash: &hash,
        manifest_size: 10,
        head: &head,
        stands_on: Some(&on),
        cites: &[cite],
        supersedes: None,
        asserted_at_ms: 1_000,
    };
    let d = file_manifest(&pen, &f).expect("draft");
    let p = cde::decode(&d.payload).expect("payload");
    assert_eq!(
        p.get_text("dimension").and_then(Value::as_text),
        Some("provenance:file_manifest:x86_64-unknown-linux-gnu:v1")
    );
    assert!(
        p.get_text("build").is_none(),
        "a tree row carries `tree` in place of `build`"
    );
    let tree = p.get_text("tree").expect("tree");
    for m in ["project", "version", "manifest_hash", "manifest_size"] {
        assert!(tree.get_text(m).is_some(), "tree.{m}");
    }
    let Value::Map(members) = tree else {
        panic!("tree is a map")
    };
    assert_eq!(members.len(), 4, "exactly the four members of `build`");
    assert_eq!(
        p.get_text("evidence_refs")
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(1),
        "the blob's digest in evidence_refs"
    );
    let refs = p.get_text("refs").expect("refs");
    assert!(refs.get_text("head").is_some());
    let also = refs.get_text("also").expect("also");
    assert!(also.get_text("stands_on").is_some(), "stands_on named");
    assert!(also.get_text("cites").is_some(), "the bundled build named");
    assert!(
        file_manifest(
            &pen,
            &FileManifest {
                manifest_size: 0,
                ..f.clone()
            }
        )
        .is_err(),
        "a tree of 0 bytes is refused"
    );
}

/// v62.8.0 (CC rc24, 3.1.2.1, CC#279) — the approval draft states exactly its
/// members: the tree blob's digest in `evidence_refs`, `head`, `stands_on`
/// and `cites`; no descriptor, score or `subject_key_ids`; `cohort_scope`
/// `federation`.
#[test]
fn an_approval_draft_states_the_blob_digest_and_its_refs() {
    use ciris_persist::ask::produce::{build_approval, BuildApproval};
    let pen = holder_pen(7);
    let (head, on, build, hash) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
    let d = build_approval(
        &pen,
        &BuildApproval {
            target: "x86_64-unknown-linux-gnu",
            tree_hash: &hash,
            head: &head,
            stands_on: &on,
            build_row: &build,
            asserted_at_ms: 1_000,
        },
    )
    .expect("draft");
    let p = cde::decode(&d.payload).expect("payload");
    assert_eq!(
        p.get_text("dimension").and_then(Value::as_text),
        Some("agent_files:build:x86_64-unknown-linux-gnu:v1")
    );
    let Value::Map(members) = &p else {
        panic!("a map")
    };
    let mut names: Vec<&str> = members.iter().filter_map(|(k, _)| k.as_text()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "asserted_at",
            "author",
            "cohort_scope",
            "dimension",
            "evidence_refs",
            "refs"
        ],
        "no descriptor, no score, no subject_key_ids"
    );
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("federation")
    );
    assert_eq!(
        p.get_text("evidence_refs")
            .and_then(Value::as_array)
            .map(<[Value]>::len),
        Some(1)
    );
    let refs = p.get_text("refs").expect("refs");
    assert!(refs.get_text("head").is_some());
    let also = refs.get_text("also").expect("also");
    assert!(also.get_text("stands_on").is_some() && also.get_text("cites").is_some());
}

/// An approval nobody holds waits naming it; one held fails closed until
/// Verify's approval reader is pinned.
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_approval_nobody_holds_waits() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    let e = w
        .node
        .approval_standing(&RowId([0x6B; 32]))
        .await
        .expect_err("not held");
    assert!(
        matches!(e, ciris_persist::ask::root::RootError::Waiting { ref lacks, .. } if lacks == &[RowId([0x6B; 32])]),
        "{e:?}"
    );
}

/// v62.8.0 — a pipeline's grant may now carry the two new scope tokens, and
/// no other (CC rc24, `trust-confers`).
#[test]
fn a_pipeline_grant_may_carry_the_file_tree_scopes() {
    let bundle = [5u8; 32];
    for scope in [
        "infra:attest:provenance:file_manifest",
        "infra:attest:agent_files:build",
    ] {
        pipeline_grant(
            &holder_pen(1),
            &identity_ref_of(9),
            &[scope],
            &["agent"],
            &bundle,
            1,
        )
        .unwrap_or_else(|e| panic!("{scope}: {e}"));
    }
    assert!(pipeline_grant(
        &holder_pen(1),
        &identity_ref_of(9),
        &["infra:attest:provenance:slsa"],
        &["agent"],
        &bundle,
        1
    )
    .is_err());
}

/// v62.8.0 — `Pen::from_identity_ref` is the pen of a never-rotated key.
#[tokio::test]
async fn a_pen_comes_from_an_identity_ref() {
    let node = node_pen().await;
    assert_eq!(Pen::from_identity_ref(&node.iss), Some(node));
    assert_eq!(Pen::from_identity_ref("not an identity reference"), None);
}

/// v62.8.0 (CIRISPersist#1325) — the grant found by key confers the two new
/// scopes and carries the owner's acceptance; the tree blob's bound is checked
/// before anything reads it, and a row nobody holds keeps nothing.
async fn a_pipelines_file_tree_scopes_and_bound(w: &World) {
    use ciris_persist::ask::accord_root::KeyConfers;
    use ciris_persist::ask::blobs::TreePutOutcome;
    use ciris_persist::ask::file_trees::{
        AGENT_FILES_BUILD_SCOPE, FILE_MANIFEST_MAX_BYTES, FILE_MANIFEST_SCOPE,
    };

    // The grant `infra:attest` reaches both new scopes, for a listed project.
    for scope in [FILE_MANIFEST_SCOPE, AGENT_FILES_BUILD_SCOPE] {
        let k = w
            .node
            .key_confers(&w.node_key, scope, Some("agent"))
            .await
            .expect("read");
        match k {
            KeyConfers::Yes(_, acceptance) => assert_eq!(acceptance, w.answer, "{scope}"),
            other => panic!("{scope}: the accepted grant confers: {other:?}"),
        }
    }
    let k = w
        .node
        .key_confers(&w.node_key, FILE_MANIFEST_SCOPE, Some("edge"))
        .await
        .expect("read");
    assert!(matches!(&k, KeyConfers::No(r) if !r.is_empty()), "{k:?}");

    // The bound is checked before anything reads the bytes (8 MiB).
    assert_eq!(
        w.node
            .put_file_tree_bytes(&RowId([0x5A; 32]), &vec![0u8; FILE_MANIFEST_MAX_BYTES + 1])
            .await
            .expect("put"),
        TreePutOutcome::Refused("file_manifest_oversize".to_owned())
    );
    // Between the store's inline cap (1 MiB) and 8 MiB: the STORE's capacity
    // refusal, never the CC's `file_manifest_oversize`.
    let over_cap = vec![0u8; ciris_persist::federation::DEFAULT_INLINE_BYTES_CAP + 1];
    let e = w
        .node
        .put_file_tree_bytes(&RowId([0x5A; 32]), &over_cap)
        .await
        .expect_err("over the inline cap");
    assert!(
        matches!(
            e,
            ciris_persist::ask::blobs::BlobPlaneError::Store(
                ciris_persist::federation::BlobError::InlineSizeExceeded { .. }
            )
        ),
        "{e:?}"
    );
    // A row nobody holds keeps nothing.
    let blob = tree_blob("agent", "3.0.2", "x86_64-unknown-linux-gnu", &["bin/agent"]);
    assert_eq!(
        w.node
            .put_file_tree_bytes(&RowId([0x5A; 32]), &blob)
            .await
            .expect("put"),
        TreePutOutcome::NoTreeRow
    );
}

/// v62.8.0 (CIRISPersist#1325) — the file-tree row, admitted and listed
/// (Verify 23.16's family model carries `provenance:file_manifest:{target}`).
async fn a_pipelines_file_tree_row_is_listed(w: &World, door: bool) {
    let target = "x86_64-unknown-linux-gnu";
    let blob = tree_blob("agent", "3.0.2", target, &["bin/agent", "lib/x.so"]);
    let (d, _hash) = tree_draft(&node_pen().await, w, target, &blob, &w.answer, &[]);
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    hold(w, &st, door).await;
    let row = RowId::of_statement(&st).expect("tree row");

    let all = w
        .node
        .file_trees_of("agent", "3.0.2", None)
        .await
        .expect("read");
    assert_eq!(all.len(), 1, "the tree row is listed");
    assert_eq!(all[0].row, row);
    assert!(!all[0].blob_held, "no blob yet");
    assert!(!all[0].standing.stands, "no blob, no standing");
    assert_eq!(
        w.node
            .file_trees_of("agent", "3.0.2", Some(target))
            .await
            .expect("read")
            .len(),
        1
    );
    for (project, version, target) in [
        ("agent", "3.0.2", Some("aarch64-apple-darwin")),
        ("agent", "9.9.9", None),
        ("edge", "3.0.2", None),
    ] {
        assert!(
            w.node
                .file_trees_of(project, version, target)
                .await
                .expect("read")
                .is_empty(),
            "{project} {version} {target:?}"
        );
    }
    assert!(
        w.node
            .builds_of("agent", "3.0.2", None)
            .await
            .expect("read")
            .is_empty(),
        "a tree row is not a build row"
    );
    let one = w.node.file_tree_standing(&row).await.expect("read");
    assert_eq!(one.row, row);
}

/// v62.8.0 — what waits on CIRISVerify 23.16 (the seam): the blob is checked
/// against the row, kept at its digest, served by it, and the row stands.
async fn a_pipelines_file_tree_stands(w: &World, door: bool) {
    use ciris_persist::ask::blobs::TreePutOutcome;
    let target = "x86_64-unknown-linux-gnu";
    let blob = tree_blob("agent", "3.0.2", target, &["bin/agent", "lib/x.so"]);
    let (d, hash) = tree_draft(&node_pen().await, w, target, &blob, &w.answer, &[]);
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    hold(w, &st, door).await;
    let row = RowId::of_statement(&st).expect("tree row");

    // Other bytes: refused, with Verify's token; an unsorted tree is refused
    // `file_manifest_unsorted`, a path with `..` `file_manifest_path_not_relative`.
    let out = w
        .node
        .put_file_tree_bytes(&row, b"not the manifest")
        .await
        .expect("put");
    assert!(matches!(out, TreePutOutcome::Refused(_)), "{out:?}");
    let e = w.node.file_tree_standing(&row).await.expect("read");
    assert!(!e.standing.stands && !e.blob_held, "no blob, no standing");
    assert_eq!(
        w.node.put_file_tree_bytes(&row, &blob).await.expect("put"),
        TreePutOutcome::Stored(hash)
    );
    let e = w.node.file_tree_standing(&row).await.expect("read");
    assert!(
        e.blob_held && e.standing.stands,
        "the tree stands: {:?}",
        e.standing
    );
    assert_eq!(
        w.node.file_bytes(&hash).await.expect("read").as_deref(),
        Some(blob.as_slice()),
        "the blob is served by its digest"
    );
}

/// Hold a row `st` through the door (`submit_voice`). There is no seeding
/// path that avoids the Kernel's blind check: `put_edition2_statement` asks it too.
async fn hold(w: &World, st: &[u8], _door: bool) {
    w.node
        .submit_voice(st)
        .await
        .unwrap_or_else(|e| panic!("the door admits the row: {e}"));
}

/// v62.8.0 (CC rc24, 3.1.2.1, CC#279) — an approval stands as its manifest
/// row does, once the tree blob its `evidence_refs` names is held; before, it
/// waits on the blob.
async fn an_approval_stands_once_its_blob_is_held(w: &World) {
    use ciris_persist::ask::blobs::TreePutOutcome;
    use ciris_persist::ask::produce::{build_approval, BuildApproval};
    use ciris_verify_core::edition2::build_standing::StandingWait;
    let target = "x86_64-unknown-linux-gnu";
    let blob = tree_blob("agent", "3.0.2", target, &["bin/agent"]);
    let (d, hash) = tree_draft(&node_pen().await, w, target, &blob, &w.answer, &[]);
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    hold(w, &st, false).await;
    let build = cited_build(w, "ap-build", &[], true).await;
    let d = build_approval(
        &node_pen().await,
        &BuildApproval {
            target,
            tree_hash: &hash,
            head: &w.bundle,
            stands_on: &w.answer.0,
            build_row: &build.0,
            asserted_at_ms: now_ms() + 3_000,
        },
    )
    .expect("approval draft");
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    hold(w, &st, false).await;
    let row = RowId::of_statement(&st).expect("approval row");
    let e = w.node.approval_standing(&row).await.expect("read");
    assert!(!e.standing.stands && !e.blob_held, "{:?}", e.standing);
    assert!(
        e.standing.waiting.contains(&StandingWait::Blob),
        "waits on the blob: {:?}",
        e.standing
    );
    let rows = w
        .node
        .file_trees_of("agent", "3.0.2", Some(target))
        .await
        .expect("read");
    assert_eq!(
        w.node
            .put_file_tree_bytes(&rows[0].row, &blob)
            .await
            .expect("put"),
        TreePutOutcome::Stored(hash)
    );
    let e = w.node.approval_standing(&row).await.expect("read");
    assert!(e.blob_held && e.standing.stands, "{:?}", e.standing);
}

async fn run(dsn: impl Fn() -> String) {
    let w = world(&dsn(), Case::OwnerAccepts).await;
    assert!(w.stored_answer, "the owner's acceptance is stored");
    confers(&w)
        .await
        .expect("a valid owner acceptance under a live binding confers");
    a_pipelines_build_stands(&w).await;
    a_pipelines_file_tree_scopes_and_bound(&w).await;
    a_build_that_cites_folds_its_cited_rows(&w).await;
    a_slot_peer_is_seen(&w).await;
    a_stranger_is_not_a_slot_peer(&w).await;
    for case in [
        Case::SignedByGrantee,
        Case::AboutAnotherGrantee,
        Case::GranteeHasNoOwner,
    ] {
        let w = world(&dsn(), case).await;
        // v62.6.0 — found by the key, the same grant confers nothing.
        let k = w
            .node
            .key_confers(
                &w.node_key,
                ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE,
                Some("agent"),
            )
            .await
            .expect("read");
        assert!(
            matches!(k, ciris_persist::ask::accord_root::KeyConfers::No(_)),
            "{case:?}: {k:?}"
        );
        assert!(
            w.stored_answer,
            "{case:?}: the answer is admitted and stored"
        );
        match confers(&w).await {
            Err(GrantRefusal::NotAccepted(why)) => println!("{case:?}: concludes nothing: {why}"),
            other => panic!("{case:?}: the grant confers nothing, got {other:?}"),
        }
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_an_acceptance_outside_the_rule_is_admitted_and_concludes_nothing() {
    big_stack::big(|| run(|| "sqlite::memory:".to_owned()));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_an_acceptance_outside_the_rule_is_admitted_and_concludes_nothing() {
    big_stack::big(outside_the_rule_on_postgres);
}

#[cfg(feature = "postgres")]
async fn outside_the_rule_on_postgres() {
    let Some((first, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    // One database per world.
    let mut names = vec![name];
    let mut dsns = vec![first];
    for _ in 0..3 {
        let (d, _, n) = fresh_pg::fresh_pg().await.expect("db");
        dsns.push(d);
        names.push(n);
    }
    let dsns = std::sync::Mutex::new(dsns);
    run(|| dsns.lock().unwrap().pop().expect("a database")).await;
    for n in names {
        fresh_pg::drop_pg(&base, &n).await;
    }
}

/// v62.8.0 — the seam in `ask::file_trees` is connected to CIRISVerify 23.16
/// (CIRISVerify#384): the twelve refusals and tree standing are Verify's, and
/// persist writes no second decoder.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_file_tree_stands_once_verify_is_connected() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    a_pipelines_file_tree_stands(&w, true).await;
}

/// v62.8.0 — the tree row is admitted and listed.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_file_tree_row_is_admitted_and_listed_once_verify_is_connected() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    a_pipelines_file_tree_row_is_listed(&w, true).await;
}

/// v62.8.0 — an approval stands once its tree blob is held.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_approval_stands_once_its_blob_is_held() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    an_approval_stands_once_its_blob_is_held(&w).await;
}

/// Kernel 0.6.23 / CC rc24-pre1 (3.1.2.1, 2.1): the tree row, the build row and
/// the approval are placed at `federation`. A tree row placed anywhere else
/// does not stand: it is refused at the door, or held and refused by Verify's
/// standing reading naming `cohort_scope` (`edition2_payload_invalid`).
async fn a_tree_row_placed_elsewhere_does_not_stand(w: &World) {
    let target = "aarch64-apple-darwin";
    let blob = tree_blob("agent", "3.0.2", target, &["bin/agent"]);
    let (d, _hash) = tree_draft(&node_pen().await, w, target, &blob, &w.answer, &[]);
    let protected = cde::decode(&d.protected).expect("protected");
    let Value::Map(m) = cde::decode(&d.payload).expect("payload") else {
        panic!("payload is a map")
    };
    let m: Vec<(Value, Value)> = m
        .into_iter()
        .map(|(k, v)| {
            if k.as_text() == Some("cohort_scope") {
                (k, Value::Text("self".into()))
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
    let pen = node_pen().await;
    let Ok(other) = draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        &text(-70001),
        &text(-70002),
        &sorted_map(m),
    ) else {
        return; // persist's own payload gate refused to draft it: the same refusal
    };
    let st = w.node.sign_draft(&other).await.expect("the pipeline signs");
    match w.node.submit_voice(&st).await {
        Err(e) => {
            let e = e.to_string();
            assert!(
                e.contains("cohort_scope") || e.contains("payload_invalid"),
                "refused, naming the member: {e}"
            );
        }
        Ok(_) => {
            let row = RowId::of_statement(&st).expect("tree row");
            let e = w.node.file_tree_standing(&row).await.expect("read");
            assert!(
                !e.standing.stands,
                "a tree row at self stands: {:?}",
                e.standing
            );
            assert!(
                format!("{:?}", e.standing.refusal).contains("cohort_scope"),
                "refusal names cohort_scope: {:?}",
                e.standing
            );
        }
    }
}

#[cfg(feature = "postgres")]
async fn on_postgres(
    f: impl for<'a> Fn(&'a World) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>>,
) {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let w = world(&dsn, Case::OwnerAccepts).await;
    f(&w).await;
    drop(w);
    fresh_pg::drop_pg(&base, &name).await;
}

/// A member's room key owns the granted key inside a private room (CC 3.2,
/// "The owner of a room key"). It is no second owner outside the room: the
/// grant still confers, a build judged before still stands, and so does one
/// signed after.
async fn a_room_keys_binding_takes_no_grant_away(w: &World) {
    use ciris_persist::ask::produce::{key_record, owner_binding, BindingScope};
    use ciris_persist::ask::produce::{GroupKind, KeyRecord, RoomKeyFacts};

    let before = cited_build(w, "4.0.1", &[], true).await;
    let e = w.node.build_standing(&before).await.expect("read");
    assert!(e.standing.stands, "before any room: {:?}", e.standing);

    let s = signer(0xC7);
    let room_key = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let pen = Pen { kid, iss };
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[pen.iss.as_str()],
        1000,
        &[7; 32],
    );
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(&group, &pen.kid, &pen.iss, &[5; 32])
            .expect("commitment");
    let xwing = vec![0x42u8; 1216];
    let record = key_record(&KeyRecord {
        key: &key,
        identity_types: &["user"],
        asserted_at_ms: 900,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xwing,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let d = owner_binding(
        &pen,
        &w.node_key,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&group),
        now_ms() + 1_500,
    )
    .expect("the binding in the room");
    let half = room_key.sign_draft(&d).await.expect("the room key signs");
    let voice = further_voice(&half, &node_pen().await).expect("voice");
    let other = w.node.sign_draft(&voice).await.expect("the node signs");
    for st in [
        &room_key.sign_draft(&record).await.expect("sign"),
        &half,
        &other,
    ] {
        let out = w.node.put_edition2_statement(st, None).await;
        out.expect("the room's row is kept");
    }
    let binding = RowId::of_statement(&half).expect("row");
    let dir = w.node.federation_directory();
    assert!(
        matches!(
            ciris_persist::ask::rows::load_row(dir.as_ref(), &binding).await,
            Ok(ciris_persist::ask::rows::Loaded::Row(_))
        ),
        "the binding in the room is held in both voices"
    );

    confers(w).await.expect("the grant still confers");
    let after = cited_build(w, "4.0.2", &[], true).await;
    for (when, row) in [("signed before", before), ("signed after", after)] {
        let e = w.node.build_standing(&row).await.expect("read");
        assert!(e.standing.stands, "{when}: {:?}", e.standing);
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_room_keys_binding_takes_no_grant_away() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    a_room_keys_binding_takes_no_grant_away(&w).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_room_keys_binding_takes_no_grant_away() {
    on_postgres(|w| Box::pin(a_room_keys_binding_takes_no_grant_away(w))).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_tree_row_placed_elsewhere_does_not_stand() {
    let w = world("sqlite::memory:", Case::OwnerAccepts).await;
    a_tree_row_placed_elsewhere_does_not_stand(&w).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_tree_row_placed_elsewhere_does_not_stand() {
    on_postgres(|w| Box::pin(a_tree_row_placed_elsewhere_does_not_stand(w))).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_file_tree_stands_once_verify_is_connected() {
    on_postgres(|w| Box::pin(a_pipelines_file_tree_stands(w, true))).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_file_tree_row_is_admitted_and_listed_once_verify_is_connected() {
    on_postgres(|w| Box::pin(a_pipelines_file_tree_row_is_listed(w, true))).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_approval_stands_once_its_blob_is_held() {
    on_postgres(|w| Box::pin(an_approval_stands_once_its_blob_is_held(w))).await;
}

/// Import `c` through the door with no anchor supplied.
async fn import_bundle(
    node: &Engine,
    c: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2,
) {
    let dir = node.federation_directory();
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    ciris_persist::federation::edition2::genesis::put_genesis_bundle(
        dir.as_ref(),
        &statements,
        None,
    )
    .await
    .expect("the door takes the bundle");
}

/// The node accepts `v2` (its `trust:accepts:v1` edge naming it).
async fn accept_bundle(
    node: &Engine,
    v2: &ciris_persist::federation::edition2::fixture_genesis::TestCeremonyV2,
) {
    use ciris_persist::ask::produce::{accept_root, BindingScope};
    use ciris_persist::federation::edition2::fixture_genesis::FAMILY_KEY_ID;
    let draft = accept_root(
        &node_pen().await,
        FAMILY_KEY_ID,
        Some(&v2.object_id),
        &[],
        now_ms() + 5_000,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let edge = node.sign_draft(&draft).await.expect("sign acceptance");
    let out = node
        .put_edition2_statement(&edge, None)
        .await
        .expect("the acceptance is held");
    assert!(
        !matches!(
            out,
            ciris_persist::federation::edition2::ingest::StatementOutcome::Pending { .. }
                | ciris_persist::federation::edition2::ingest::StatementOutcome::Dropped { .. }
        ),
        "the acceptance is admitted: {out:?}"
    );
}

/// A manifest names the bundle in force when it is signed (CC 2.6.1.4 and
/// 3.1.2.1): under a grant that names one bundle, a manifest naming a later
/// bundle of the lineage stands once that bundle is held and counted, whether
/// or not this node has accepted it.
async fn a_manifest_names_a_later_bundle(dsn: &str) {
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2};
    use ciris_verify_core::edition2::build_standing::StandingWait;
    let w = world(dsn, Case::OwnerAccepts).await;
    let v2 = later_v2(bundle_v2(), &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    // A manifest naming the grant's own bundle, the first: it stands at every
    // step below (a grant is counted where it was made and stands until
    // ended; a later bundle that keeps its signers ends nothing).
    let first = slot_build(&w, "first-1", &[], true, 7, None).await;
    let first_stands = |when: &'static str| {
        let (node, first) = (&w.node, first);
        async move {
            let e = node.build_standing(&first).await.expect("read");
            assert!(
                e.standing.stands,
                "{when}: the manifest naming the first bundle: {:?}",
                e.standing
            );
        }
    };
    first_stands("only the first bundle held").await;
    let (row, _) = slot_build_at(&w, "later-1", &[], true, 3, None, &v2.object_id).await;
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        !e.standing.stands
            && e.standing
                .waiting
                .contains(&StandingWait::Bundle(v2.object_id)),
        "the bundle is not held: waits on it: {:?}",
        e.standing
    );
    import_bundle(&w.node, &v2).await;
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        e.standing.stands,
        "the bundle is held and counted: {:?}",
        e.standing
    );
    first_stands("the later bundle held, not accepted").await;
    accept_bundle(&w.node, &v2).await;
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        e.standing.stands,
        "accepting the bundle leaves the grant in force: {:?}",
        e.standing
    );
    first_stands("the later bundle accepted").await;
}

/// Whether the node's reader has acknowledged the bundle `id`.
async fn acknowledged(node: &Engine, id: &[u8; 32]) -> bool {
    node.node_root_reader()
        .await
        .expect("the node's reader")
        .is_some_and(|r| r.acks.contains(&RowId(*id)))
}

/// What a node holds and has accepted before it hears a grant that names a
/// later bundle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Before {
    /// It holds the later bundle already, and has accepted nothing.
    HoldsTheBundle,
    /// It holds only the first bundle, and has accepted nothing.
    AcceptedNothing,
    /// It holds only the first bundle, and accepted it then.
    AcceptedTheFirstBundle,
}

/// A grant that names a LATER bundle of the lineage (CC 3.2, "The bundle in
/// force at a node": "A later bundle is in force at an attached node once the
/// node holds it with its predecessor, it is counted, and it is not behind
/// that reader's line. No acceptance names each bundle"; CC 3.1.2.1).
///
/// A file-tree row under the grant, naming that bundle, stands as soon as the
/// node holds the bundle and it counts. The node's acceptance of the later
/// bundle is never read: the row stands on a node that accepted nothing and
/// on one that accepted the first bundle, the later bundle is in force for
/// both, and accepting it afterwards changes nothing.
///
/// Where the node hears the grant, the owner's acceptance, the tree row and
/// its blob BEFORE it holds the bundle, the door takes each. The tree row
/// waits on the bundle, and stands once the bundle is held.
async fn a_file_tree_under_a_grant_naming_a_later_bundle(dsn: &str, before: Before) {
    use ciris_persist::ask::blobs::TreePutOutcome;
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2};
    use ciris_verify_core::edition2::build_standing::StandingWait;
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let held_first = before == Before::HoldsTheBundle;
    let w = world_built(
        dsn,
        Case::OwnerAccepts,
        Some(&v2),
        &["infra:attest"],
        held_first,
    )
    .await;
    assert_eq!(w.bundle, v2.object_id, "the grant names the later bundle");
    assert!(w.stored_answer, "the owner's acceptance is stored");
    if before == Before::AcceptedTheFirstBundle {
        accept_bundle(&w.node, v1).await;
    }
    assert_eq!(
        acknowledged(&w.node, &v1.object_id).await,
        before == Before::AcceptedTheFirstBundle,
        "{before:?}: the node's acceptance of the first bundle"
    );
    assert!(
        !acknowledged(&w.node, &v2.object_id).await,
        "{before:?}: the node has not accepted the later bundle"
    );
    let target = "x86_64-unknown-linux-gnu";
    let blob = tree_blob("agent", "3.0.2", target, &["bin/agent", "lib/x.so"]);
    let (d, hash) = tree_draft(&node_pen().await, &w, target, &blob, &w.answer, &[]);
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    hold(&w, &st, true).await;
    let row = RowId::of_statement(&st).expect("tree row");
    assert_eq!(
        w.node.put_file_tree_bytes(&row, &blob).await.expect("put"),
        TreePutOutcome::Stored(hash)
    );
    let dir = w.node.federation_directory();
    let head_in_force = || async {
        let reader = w.node.node_root_reader().await.expect("reader");
        ciris_persist::ask::root::in_force(dir.as_ref(), reader.as_ref(), None)
            .await
            .expect("the bundle in force")
            .bundle
    };
    if !held_first {
        assert_eq!(
            head_in_force().await,
            Some(RowId(v1.object_id)),
            "{before:?}: only the first bundle is held"
        );
        let e = w.node.file_tree_standing(&row).await.expect("read");
        assert!(
            !e.standing.stands
                && e.standing
                    .waiting
                    .contains(&StandingWait::Bundle(v2.object_id)),
            "{before:?}: the bundle the grant names is not held, the row waits on it: {:?}",
            e.standing
        );
        import_bundle(&w.node, &v2).await;
    }
    assert!(
        !acknowledged(&w.node, &v2.object_id).await,
        "{before:?}: the later bundle is held and not accepted"
    );
    assert_eq!(
        head_in_force().await,
        Some(RowId(v2.object_id)),
        "{before:?}: the later bundle is in force for this node with no acceptance of it"
    );
    let e = w.node.file_tree_standing(&row).await.expect("read");
    assert!(
        e.blob_held && e.standing.stands,
        "{before:?}: the bundle is held and counts: {:?}",
        e.standing
    );
    accept_bundle(&w.node, &v2).await;
    assert!(
        acknowledged(&w.node, &v2.object_id).await,
        "{before:?}: the node has accepted the later bundle"
    );
    assert_eq!(head_in_force().await, Some(RowId(v2.object_id)));
    let e = w.node.file_tree_standing(&row).await.expect("read");
    assert!(
        e.standing.stands,
        "{before:?}: accepting the bundle changes nothing: {:?}",
        e.standing
    );
}

/// [`a_file_tree_under_a_grant_naming_a_later_bundle`] on a postgres database
/// of its own.
#[cfg(feature = "postgres")]
async fn later_bundle_grant_on_postgres(before: Before) {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_file_tree_under_a_grant_naming_a_later_bundle(&dsn, before).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_file_tree_under_a_grant_naming_a_later_bundle() {
    a_file_tree_under_a_grant_naming_a_later_bundle("sqlite::memory:", Before::HoldsTheBundle)
        .await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_grant_heard_before_the_bundle_it_names() {
    a_file_tree_under_a_grant_naming_a_later_bundle("sqlite::memory:", Before::AcceptedNothing)
        .await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_later_bundle_is_in_force_on_a_node_that_accepted_the_first() {
    a_file_tree_under_a_grant_naming_a_later_bundle(
        "sqlite::memory:",
        Before::AcceptedTheFirstBundle,
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_file_tree_under_a_grant_naming_a_later_bundle() {
    later_bundle_grant_on_postgres(Before::HoldsTheBundle).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_grant_heard_before_the_bundle_it_names() {
    later_bundle_grant_on_postgres(Before::AcceptedNothing).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_later_bundle_is_in_force_on_a_node_that_accepted_the_first() {
    later_bundle_grant_on_postgres(Before::AcceptedTheFirstBundle).await;
}

/// A later bundle that drops enough of the grant's signers: the manifest
/// registered while only the first bundle is held stands; once the later one
/// is held and counted it is in force with no acceptance, and the manifest
/// stops standing (the kernel's own reason is the grant's verdict). A reading
/// as of the registration does not move.
async fn a_later_bundle_that_drops_the_grants_signers(dsn: &str) {
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2};
    let w = world(dsn, Case::OwnerAccepts).await;
    let v2 = later_v2(bundle_v2(), &[1, 3, 4], &[11, 12, 13], &[1, 2, 4]);
    let row = slot_build(&w, "later-2", &[], true, 4, None).await;
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        e.standing.stands,
        "only the first bundle held: {:?}",
        e.standing
    );
    // v63.4.0 -- a row that cites another (CC 3.1.2.1, builds that compose).
    // Both stand while only the first bundle is held.
    let cited = slot_build(&w, "later-2-cited", &[], true, 5, None).await;
    let citing = slot_build(&w, "later-2-citing", &[cited.0], true, 6, None).await;
    for r in [&cited, &citing] {
        let e = w.node.build_standing(r).await.expect("read");
        assert!(
            e.standing.stands,
            "only the first bundle held: {:?}",
            e.standing
        );
    }
    import_bundle(&w.node, &v2).await;
    assert!(
        standing_as_of(&w, &row).await,
        "as of its registration: stands"
    );
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        !e.standing.stands
            && e.standing
                .grant_verdict
                .as_deref()
                .is_some_and(|v| v.starts_with("refused:grant_")),
        "the later bundle held and counted: the grant is not in force: {:?}",
        e.standing
    );
    // A row that does not stand does not stand after the rows it cites are
    // folded in: the cited row, and the row that cites it.
    for (what, r) in [
        ("the cited row", &cited),
        ("the row that cites it", &citing),
    ] {
        let e = w.node.build_standing(r).await.expect("read");
        assert!(
            !e.standing.stands,
            "{what}: the grant is not in force: {:?}",
            e.standing
        );
    }
    let listed = w
        .node
        .builds_of("agent", "later-2-citing", None)
        .await
        .expect("read");
    assert!(
        listed.len() == 1 && !listed[0].standing.stands,
        "the listing reads the same: {:?}",
        listed.iter().map(|e| &e.standing).collect::<Vec<_>>()
    );
    accept_bundle(&w.node, &v2).await;
    assert!(
        standing_as_of(&w, &row).await,
        "a reading as of a registration does not move with the node's acceptance"
    );
    let e = w.node.build_standing(&row).await.expect("read");
    assert!(
        !e.standing.stands
            && e.standing
                .grant_verdict
                .as_deref()
                .is_some_and(|v| v.starts_with("refused:grant_")),
        "the node reads at the later bundle: the grant is not in force: {:?}",
        e.standing
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_manifest_names_a_later_bundle() {
    a_manifest_names_a_later_bundle("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_later_bundle_that_drops_the_grants_signers() {
    a_later_bundle_that_drops_the_grants_signers("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_manifest_names_a_later_bundle() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_manifest_names_a_later_bundle(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_later_bundle_that_drops_the_grants_signers() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_later_bundle_that_drops_the_grants_signers(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// Whether the row stands read as of its own causal past (the reading the
/// seat lane makes of an occurrence's build).
async fn standing_as_of(w: &World, row: &RowId) -> bool {
    let dir = w.node.federation_directory();
    let as_of =
        ciris_persist::ask::rows::past(dir.as_ref(), &std::collections::BTreeSet::from([*row]))
            .await
            .expect("past");
    #[cfg(feature = "sqlite")]
    if let Some(b) = w.node.sqlite_backend() {
        return ciris_persist::ask::builds::build_standing_in(b.as_ref(), row, Some(&as_of))
            .await
            .expect("read")
            .standing
            .stands;
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = w.node.backend() {
        return ciris_persist::ask::builds::build_standing_in(b.as_ref(), row, Some(&as_of))
            .await
            .expect("read")
            .standing
            .stands;
    }
    #[cfg(feature = "postgres")]
    if let Some(b) = w.node.postgres_backend() {
        return ciris_persist::ask::builds::build_standing_in(b.as_ref(), row, Some(&as_of))
            .await
            .expect("read")
            .standing
            .stands;
    }
    panic!("no backend")
}

/// A manifest that names a bundle that does not descend from the one its grant
/// names is refused as naming another head, not waited on: the grant names the
/// later bundle and the manifest the first, both held. (A sibling bundle, and
/// a later bundle that does not count, are the pure test
/// `descent_tests` in `ask::root`.)
async fn a_manifest_naming_an_older_bundle_than_its_grant(dsn: &str) {
    use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2};
    use ciris_verify_core::edition2::build_standing::StandingRefusal;
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let w = world_over(dsn, Case::OwnerAccepts, Some(&v2)).await;
    assert_eq!(w.bundle, v2.object_id, "the grant names the later bundle");
    let (at_grant, _) = slot_build_at(&w, "older-1", &[], true, 5, None, &v2.object_id).await;
    let e = w.node.build_standing(&at_grant).await.expect("read");
    assert!(
        e.standing.stands,
        "the manifest names the grant's bundle: {:?}",
        e.standing
    );
    let (older, _) = slot_build_at(&w, "older-2", &[], true, 6, None, &v1.object_id).await;
    let e = w.node.build_standing(&older).await.expect("read");
    assert!(!e.standing.stands, "{:?}", e.standing);
    assert_eq!(
        e.standing.refusal,
        Some(StandingRefusal::BuildRowOtherHead),
        "an older bundle is refused, not waited on: {:?}",
        e.standing
    );
    assert_eq!(kernel_token(&e), "refused:build_row_other_head");
    // A withdrawal of the grant that acts from a bundle older than the
    // grant's concludes nothing, whoever signs it.
    withdraw_grant(&w, &v1.object_id, &[1, 2]).await;
    let e = w.node.build_standing(&at_grant).await.expect("read");
    assert!(
        e.standing.stands,
        "a withdrawal from an older bundle ends nothing: {:?}",
        e.verdict
    );
}

/// The Kernel's own token for a read, whatever Verify measured.
fn kernel_token(e: &ciris_persist::ask::builds::BuildEntry) -> String {
    e.verdict.as_ref().expect("the Kernel was asked").token()
}

/// The holders `signers` withdraw the world's grant, acting from `head`.
async fn withdraw_grant(w: &World, head: &[u8; 32], signers: &[u8]) {
    let id = RowId(hex::decode(&w.grant_hex).unwrap().try_into().unwrap());
    let dir = w.node.federation_directory();
    let grant = dir.edition2_voices(&id).await.expect("the grant, as held");
    let d = ciris_persist::ask::produce::counted_withdraw(
        &holder_pen(signers[0]),
        &grant[0],
        Some(head),
        now_ms() + 20_000,
        &ciris_persist::ask::produce::VoiceEntries::NoneCited,
    )
    .expect("the withdrawal");
    let first = holder_sign(signers[0], &d);
    let mut all = vec![first.clone()];
    for x in &signers[1..] {
        all.push(holder_sign(
            *x,
            &further_voice(&first, &holder_pen(*x)).expect("voice"),
        ));
    }
    for st in &all {
        w.node
            .put_edition2_statement(st, None)
            .await
            .expect("the door takes a holder's withdrawal");
    }
}

/// CC 4.2.1, CC 2.4.1.1 -- a grant's withdrawal is counted as the grant is.
/// One holder of three ends nothing. Two of three end the grant, and a build
/// that stood on it stands no more, for a build uncited and for one that
/// cites it.
///
/// `lone_first`: one holder's own withdrawal is held beside the counted one.
/// Two withdrawal rows of one grant end it as one does.
async fn a_counted_withdrawal_of_the_grant_ends_its_builds(dsn: &str, lone_first: bool) {
    let w = world(dsn, Case::OwnerAccepts).await;
    let base = cited_build(&w, "w-base", &[], true).await;
    let on_it = cited_build(&w, "w-on", &[base.0], true).await;
    let stands = |r: RowId| {
        let node = &w.node;
        async move { node.build_standing(&r).await.expect("read") }
    };
    for r in [base, on_it] {
        assert!(stands(r).await.standing.stands, "before any withdrawal");
    }
    if lone_first {
        withdraw_grant(&w, &w.bundle, &[1]).await;
        for r in [base, on_it] {
            let e = stands(r).await;
            assert!(
                e.standing.stands,
                "one holder ends nothing: {:?}",
                e.verdict
            );
        }
    }
    withdraw_grant(&w, &w.bundle, &[1, 2]).await;
    for r in [base, on_it] {
        let e = stands(r).await;
        assert!(!e.standing.stands, "{:?}", e.verdict);
        assert_eq!(kernel_token(&e), "refused:grant_withdrawn");
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_counted_withdrawal_of_the_grant_ends_its_builds() {
    a_counted_withdrawal_of_the_grant_ends_its_builds("sqlite::memory:", false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_counted_withdrawal_of_the_grant_ends_its_builds() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_counted_withdrawal_of_the_grant_ends_its_builds(&dsn, false).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_manifest_naming_an_older_bundle_than_its_grant() {
    a_manifest_naming_an_older_bundle_than_its_grant("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_manifest_naming_an_older_bundle_than_its_grant() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_manifest_naming_an_older_bundle_than_its_grant(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// CIRISPersist#1356 (Kernel 0.8.2): a grant of a sub-scope of a charter's
/// duty counts, and confers its own scope. A scope covers its sub-scopes and
/// never the reverse: the sub-scope grant confers neither its parent nor a
/// sibling.
async fn a_sub_scope_grant_confers_its_scope_only(dsn: &str) {
    use ciris_persist::ask::accord_root::KeyConfers;
    use ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE;
    use ciris_persist::ask::file_trees::FILE_MANIFEST_SCOPE;
    let w = Box::pin(world_scoped(
        dsn,
        Case::OwnerAccepts,
        None,
        &[BUILD_MANIFEST_SCOPE],
    ))
    .await;
    let k = w
        .node
        .key_confers(&w.node_key, BUILD_MANIFEST_SCOPE, Some("agent"))
        .await
        .expect("read");
    assert!(
        matches!(&k, KeyConfers::Yes(_, a) if *a == w.answer),
        "the sub-scope grant confers its scope: {k:?}"
    );
    for wider in ["infra:attest", FILE_MANIFEST_SCOPE] {
        let k = w
            .node
            .key_confers(&w.node_key, wider, Some("agent"))
            .await
            .expect("read");
        assert!(
            matches!(&k, KeyConfers::No(r) if !r.is_empty()),
            "a sub-scope grant does not confer {wider}: {k:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_sub_scope_grant_confers_its_scope_only() {
    a_sub_scope_grant_confers_its_scope_only("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_sub_scope_grant_confers_its_scope_only() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_sub_scope_grant_confers_its_scope_only(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_two_withdrawals_of_one_grant_end_its_builds() {
    a_counted_withdrawal_of_the_grant_ends_its_builds("sqlite::memory:", true).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_two_withdrawals_of_one_grant_end_its_builds() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_counted_withdrawal_of_the_grant_ends_its_builds(&dsn, true).await;
    fresh_pg::drop_pg(&base, &name).await;
}
