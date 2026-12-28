//! v62.8.0 (Constitution rc24, CC 3.3.6 / CC 3.1.2.1) -- the build a claim's
//! signer ran (`Engine::build_of_claim`) and the rows a read route serves for
//! a claim (`Engine::read_from_claim`). Both backends.
//!
//! The pipeline is the node (its key is the grantee), as in `grant_standing`.
//! An agent runs the build: its own occurrence row names it, and a claim (a
//! deferral request the agent signs) cites that occurrence row under
//! `refs.also.cites`.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::PutOutcome;
use ciris_persist::ask::claim_build::{occurrence_counts, ClaimBuild, OccurrenceBuild, SlotState};
use ciris_persist::ask::produce::{
    build_manifest, claim_withdraw, deferral_request, further_voice, grant_acceptance, occurrence,
    pipeline_grant, BindingScope, BuildManifest, DeferralCell, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::hash_digest_value;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "claim-build").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("claim-build-{seed}"),
        Some(Arc::new(mldsa)),
        Some("claim-build".into()),
    ))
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

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn row_ref(id: &RowId) -> Value {
    Value::Array(vec![Value::Uint(2), hash_digest_value(&id.0)])
}

fn ref_set(ids: &[RowId]) -> Value {
    let mut v: Vec<Value> = ids.iter().map(row_ref).collect();
    v.sort_by_key(cde::encode);
    Value::Array(v)
}

/// `d` re-drafted by `pen`: `row_type` replaced where given, `remove`d
/// members dropped, `members` added, and `refs` added to (`target`, or
/// `also.cites`).
fn amend(
    d: &Draft,
    pen: &Pen,
    row_type: Option<&str>,
    remove: &[&str],
    members: Vec<(&str, Value)>,
    cites: &[RowId],
    target: Option<&RowId>,
) -> Draft {
    let protected = cde::decode(&d.protected).expect("protected");
    let Value::Map(m) = cde::decode(&d.payload).expect("payload") else {
        panic!("payload is a map")
    };
    let text = |k: i64| {
        protected
            .get_int(k)
            .and_then(Value::as_text)
            .unwrap()
            .to_owned()
    };
    let sub = protected
        .get_int(15)
        .and_then(|c| c.get_int(2))
        .and_then(Value::as_text)
        .unwrap()
        .to_owned();
    let mut out: Vec<(Value, Value)> = Vec::new();
    let mut refs: Vec<(Value, Value)> = Vec::new();
    for (k, v) in m {
        match k.as_text() {
            Some(n) if remove.contains(&n) => {}
            Some("refs") => {
                if let Value::Map(r) = v {
                    refs = r;
                }
            }
            _ => out.push((k, v)),
        }
    }
    for (k, v) in members {
        out.push((t(k), v));
    }
    if let Some(x) = target {
        refs.push((t("target"), row_ref(x)));
    }
    if !cites.is_empty() {
        refs.push((t("also"), sorted_map(vec![(t("cites"), ref_set(cites))])));
    }
    if !refs.is_empty() {
        out.push((t("refs"), sorted_map(refs)));
    }
    draft_row(
        &pen.kid,
        &pen.iss,
        &sub,
        row_type.unwrap_or(&text(-70001)),
        &text(-70002),
        &sorted_map(out),
    )
    .expect("amend")
}

struct World {
    node: Engine,
    /// The agent that signs the claims: its own key, never the pipeline's
    /// (an occurrence citing a build row, in the key lane of the pipeline
    /// that signed it, is a seat reading's "root lane" matter).
    agent: Engine,
    agent_pen: Pen,
    agent_record: RowId,
    node_record: RowId,
    pen: Pen,
    bundle: [u8; 32],
    grant: RowId,
    grant_statement: Vec<u8>,
    answer: RowId,
    base: u64,
    tick: std::cell::Cell<u64>,
}

impl World {
    /// A fresh, distinct instant (each row is its own).
    fn at(&self) -> u64 {
        let n = self.tick.get() + 100;
        self.tick.set(n);
        self.base + n
    }
}

async fn put(w: &World, st: &[u8]) -> RowId {
    w.node
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("the door keeps the row: {e}"));
    RowId::of_statement(st).expect("row id")
}

/// The node, its owner, the pipeline's grant and the owner's acceptance.
async fn world(dsn: &str) -> World {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("node");
    let owner_signer = signer(0xB2);
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:")
        .await
        .expect("owner engine");
    let (okid, oiss) = signer_identity(&owner_signer).await.expect("identity");
    let okey = composite_public_key(&owner_signer).await.expect("key");
    let orec = key_record_draft(&okey, &["user"], 0, None, None).expect("record draft");
    let orecord = owner.sign_draft(&orec).await.expect("sign record");
    let owner_pen = Pen {
        kid: okid,
        iss: oiss,
    };
    let node_key = node.local_derived_key_id().await.expect("node key");
    node.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    node.put_edition2_statement(&orecord, None)
        .await
        .expect("the owner's key record");
    let base = now_ms();
    let draft = node
        .owner_binding_draft(
            &node_key,
            &["infra:attest".to_owned()],
            &owner_pen.iss,
            &hex::encode(owner_pen.kid),
            &ciris_persist::ask::produce::BindingScope::Federation,
            None,
            base + 1_000,
        )
        .await
        .expect("binding draft");
    let signed = owner.sign_draft(&draft).await.expect("owner signs");
    let out = node
        .submit_owner_binding(&signed)
        .await
        .expect("binding submitted");
    assert!(out.is_seated(), "the owner binding seats: {out:?}");
    let binding = RowId::of_statement(&signed).expect("binding row");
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
        base,
    )
    .expect("grant");
    let g1 = holder_sign(1, &g);
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
    for st in [&g1, &g2] {
        node.put_edition2_statement(st, None).await.expect("grant");
    }
    let grant = RowId::of_statement(&g1).expect("grant row");
    let ok = grant_acceptance(&owner_pen, &node_key, &grant.0, &binding.0, base + 2_000)
        .expect("acceptance");
    let ok = owner.sign_draft(&ok).await.expect("owner signs");
    node.submit_voice(&ok)
        .await
        .expect("the door admits the answer");
    let (kid, iss) = signer_identity(&signer(0xD1)).await.expect("identity");
    let pen = Pen { kid, iss };
    let agent_signer = signer(0xA7);
    let agent = Engine::with_signer_pre_genesis(agent_signer.clone(), "sqlite::memory:")
        .await
        .expect("agent engine");
    let (akid, aiss) = signer_identity(&agent_signer).await.expect("identity");
    let akey = composite_public_key(&agent_signer).await.expect("key");
    let arec = key_record_draft(&akey, &["agent"], base, None, None).expect("record draft");
    let arec = agent.sign_draft(&arec).await.expect("sign record");
    node.put_edition2_statement(&arec, None)
        .await
        .expect("the agent's key record");
    World {
        node,
        agent,
        agent_pen: Pen {
            kid: akid,
            iss: aiss,
        },
        agent_record: RowId::of_statement(&arec).expect("record row"),
        node_record: *ciris_persist::ask::rows::rows_about_in_family(
            dir.as_ref(),
            &family_id("key:record"),
            &pen.iss,
        )
        .await
        .expect("records")
        .first()
        .expect("the node's key record"),
        pen,
        bundle,
        grant,
        grant_statement: g1,
        answer: RowId::of_statement(&ok).expect("answer row"),
        base,
        tick: std::cell::Cell::new(10_000),
    }
}

/// A build row of `version`, its blob held; the row and its manifest hash.
async fn build(w: &World, version: &str) -> (RowId, [u8; 32]) {
    build_ex(w, version, 1, None, true).await
}

/// A build row of `version`, its content made by `salt`, superseding
/// `supersedes`; its blob held where `put_blob`.
async fn build_ex(
    w: &World,
    version: &str,
    salt: u8,
    supersedes: Option<&RowId>,
    put_blob: bool,
) -> (RowId, [u8; 32]) {
    let m = BinaryManifest::new(
        "agent",
        version,
        TARGET,
        [salt; 32],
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
    let earlier = match supersedes {
        Some(r) => Some(
            w.node
                .federation_directory()
                .edition2_voices(r)
                .await
                .expect("read")
                .remove(0),
        ),
        None => None,
    };
    let d = build_manifest(
        &w.pen,
        &BuildManifest {
            target: TARGET,
            project: "agent",
            version,
            manifest_hash: &hash,
            manifest_size: u64::try_from(blob.len()).unwrap(),
            head: &w.bundle,
            stands_on: Some(&w.answer.0),
            supersedes: earlier.as_deref(),
            cites: &[],
            asserted_at_ms: w.at(),
        },
    )
    .expect("build row draft");
    let st = w.node.sign_draft(&d).await.expect("the pipeline signs");
    w.node
        .submit_voice(&st)
        .await
        .expect("the door admits the build row");
    let row = RowId::of_statement(&st).expect("build row");
    if put_blob {
        assert_eq!(
            w.node
                .put_build_manifest_bytes(&row, &blob)
                .await
                .expect("put"),
            PutOutcome::Stored(hash)
        );
    }
    (row, hash)
}

/// The agent's own occurrence row: `hash` as `build_manifest_hash`, `cites`
/// as `refs.also.cites`, and `supersedes` the row it replaces.
async fn occ(
    w: &World,
    hash: Option<[u8; 32]>,
    cites: &[RowId],
    supersedes: Option<&RowId>,
) -> RowId {
    occ_ex(w, false, None, hash, cites, supersedes).await
}

/// [`occ`] addressed to `to` (`for_key_id`, at `self`).
async fn occ_to(w: &World, to: &str, hash: Option<[u8; 32]>, cites: &[RowId]) -> RowId {
    occ_ex(w, false, Some(to), hash, cites, None).await
}

/// [`occ`], signed by the node (the pipeline) where `by_node`.
async fn occ_by(
    w: &World,
    by_node: bool,
    hash: Option<[u8; 32]>,
    cites: &[RowId],
    supersedes: Option<&RowId>,
) -> RowId {
    occ_ex(w, by_node, None, hash, cites, supersedes).await
}

async fn occ_ex(
    w: &World,
    by_node: bool,
    to: Option<&str>,
    hash: Option<[u8; 32]>,
    cites: &[RowId],
    supersedes: Option<&RowId>,
) -> RowId {
    let (engine, pen, record) = if by_node {
        (&w.node, &w.pen, w.node_record)
    } else {
        (&w.agent, &w.agent_pen, w.agent_record)
    };
    let d = occurrence(
        pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &pen.iss,
            occurrence_key_id: &pen.iss,
            device_class: "agent",
            asserted_at_ms: w.at(),
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &record.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: to,
            at: if to.is_some() {
                BindingScope::SelfScope
            } else {
                BindingScope::Federation
            },
        },
    )
    .expect("occurrence draft");
    let members: Vec<(&str, Value)> = hash
        .iter()
        .map(|h| ("build_manifest_hash", hash_digest_value(h)))
        .collect();
    let d = amend(
        &d,
        pen,
        supersedes.map(|_| "supersedes"),
        &[],
        members,
        cites,
        supersedes,
    );
    let st = engine
        .sign_draft(&d)
        .await
        .expect("the occurrence's signer signs");
    put(w, &st).await
}

/// A claim the agent signs, citing `cites` under `refs.also.cites`.
async fn claim(w: &World, cites: &[RowId]) -> RowId {
    let at = w.at();
    let d = deferral_request(
        &w.agent_pen,
        &format!("claim-{at}"),
        &[7; 32],
        DeferralCell::Steward,
        at,
    )
    .expect("claim draft");
    let d = amend(&d, &w.agent_pen, None, &[], Vec::new(), cites, None);
    let st = w.agent.sign_draft(&d).await.expect("the agent signs");
    put(w, &st).await
}

/// The holders' counted withdrawal of the grant; its row.
async fn revoke_grant(w: &World) -> RowId {
    let d = claim_withdraw(&holder_pen(1), &w.grant_statement, Some(&w.bundle), w.at())
        .expect("withdraw draft");
    let d = amend(&d, &holder_pen(1), None, &["author"], Vec::new(), &[], None);
    let g1 = holder_sign(1, &d);
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
    let id = put(w, &g1).await;
    put(w, &g2).await;
    id
}

fn stands(e: &ciris_persist::ask::builds::BuildEntry) -> bool {
    e.standing.stands
}

async fn run(dsn: impl Fn() -> String) {
    // ONE world: every case is a claim whose past is its own.
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;

    // No occurrence in the claim's past: NoBuild.
    let c = claim(&w, &[]).await;
    assert!(matches!(
        w.node.build_of_claim(&c).await.expect("read"),
        ClaimBuild::NoBuild
    ));

    // An occurrence naming no build: NoBuild.
    let o = occ(&w, None, &[], None).await;
    let c = claim(&w, &[o]).await;
    assert!(matches!(
        w.node.build_of_claim(&c).await.expect("read"),
        ClaimBuild::NoBuild
    ));

    // A claim not held waits on itself.
    assert!(matches!(
        w.node.build_of_claim(&RowId([3; 32])).await.expect("read"),
        ClaimBuild::Waiting { .. }
    ));

    // A hash with no build row cited (it cites the node's key record): the
    // occurrence concludes nothing. The door admitted a cite of a family that
    // is no build family.
    let o = occ(&w, Some(h1), &[w.agent_record], None).await;
    let c = claim(&w, &[o]).await;
    assert!(matches!(
        w.node.build_of_claim(&c).await.expect("read"),
        ClaimBuild::Unnamed { .. }
    ));

    // A hash that is not the manifest's: its own outcome, not a pass.
    let o = occ(&w, Some([9; 32]), &[b1], None).await;
    let c = claim(&w, &[o]).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::HashMismatch {
            named, published, ..
        } => {
            assert_eq!(named, [9; 32]);
            assert_eq!(published, h1);
        }
        other => panic!("a hash mismatch concludes nothing: {other:?}"),
    }

    // The build stands: both answers stand.
    let o1 = occ(&w, Some(h1), &[b1], None).await;
    let c1 = claim(&w, &[o1]).await;
    match w.node.build_of_claim(&c1).await.expect("read") {
        ClaimBuild::Named {
            occurrence,
            build_row,
            at_registration,
            at_head,
            slot_at_head,
            slot_at_registration,
        } => {
            assert_eq!(
                (slot_at_head, slot_at_registration),
                (SlotState::Clear, SlotState::Clear)
            );
            assert_eq!((occurrence, build_row), (o1, b1));
            assert!(stands(&at_registration), "{:?}", at_registration.standing);
            assert!(stands(&at_head), "{:?}", at_head.standing);
        }
        other => panic!("a standing build is named: {other:?}"),
    }

    // The occurrence's build changes: it supersedes its row. The claim that
    // cites the OLD row still answers with the old build.
    let (b2, h2) = build(&w, "3.0.3").await;
    let o2 = occ(&w, Some(h2), &[b2], Some(&o1)).await;
    let c2 = claim(&w, &[o2]).await;
    match w.node.build_of_claim(&c2).await.expect("read") {
        ClaimBuild::Named {
            occurrence,
            build_row,
            at_head,
            ..
        } => {
            assert_eq!((occurrence, build_row), (o2, b2));
            assert!(stands(&at_head));
        }
        other => panic!("the superseding occurrence names the new build: {other:?}"),
    }
    match w.node.build_of_claim(&c1).await.expect("read") {
        ClaimBuild::Named {
            occurrence,
            build_row,
            ..
        } => assert_eq!((occurrence, build_row), (o1, b1)),
        other => panic!("the claim citing the old row keeps the old build: {other:?}"),
    }

    // Several cited occurrence rows naming ONE build are one answer.
    let o1b = occ(&w, Some(h1), &[b1], None).await;
    let cs = claim(&w, &[o1, o1b]).await;
    match w.node.build_of_claim(&cs).await.expect("read") {
        ClaimBuild::Named { build_row, .. } => assert_eq!(build_row, b1),
        other => panic!("two occurrences of one build are one: {other:?}"),
    }
    // Several naming DIFFERENT builds (a fork): never a pass, never a pick.
    let o_fork = occ(&w, Some(h2), &[b2], None).await;
    let cf = claim(&w, &[o1, o_fork]).await;
    match w.node.build_of_claim(&cf).await.expect("read") {
        ClaimBuild::Forked { occurrences } => {
            let want: BTreeSet<RowId> = [o1, o_fork].into_iter().collect();
            assert_eq!(occurrences.into_iter().collect::<BTreeSet<_>>(), want);
        }
        other => panic!("a fork concludes nothing: {other:?}"),
    }

    // An ADDRESSED occurrence of the same signer naming another build is
    // skipped: the claim answers from the unaddressed one, never Forked.
    let o_addr = occ_to(&w, &w.pen.iss, Some(h2), &[b2]).await;
    let ca = claim(&w, &[o1, o_addr]).await;
    match w.node.build_of_claim(&ca).await.expect("read") {
        ClaimBuild::Named {
            occurrence,
            build_row,
            ..
        } => {
            assert_eq!((occurrence, build_row), (o1, b1));
        }
        other => panic!("an addressed occurrence is skipped: {other:?}"),
    }

    // A read from a claim: exactly the claim's closure, the signer's key
    // record, and each manifest row's standing.
    let served = w.node.read_from_claim(&c2).await.expect("read");
    let dir = w.node.federation_directory();
    let past = ciris_persist::ask::rows::past_of(dir.as_ref(), &c2, 4096)
        .await
        .expect("past");
    // The rows the claim's names reach, by the loader, not continuing through
    // a signed object (a genesis bundle): the rows the index closure serves.
    let mut expect: BTreeSet<RowId> = BTreeSet::from([c2]);
    let mut queue = vec![c2];
    while let Some(id) = queue.pop() {
        for n in past
            .rows
            .get(&id)
            .map(|r| r.names.clone())
            .unwrap_or_default()
        {
            if past.rows.contains_key(&n) && expect.insert(n) {
                queue.push(n);
            }
        }
    }
    expect.extend(
        ciris_persist::ask::rows::rows_about_in_family(
            dir.as_ref(),
            &family_id("key:record"),
            &w.agent_pen.iss,
        )
        .await
        .expect("records"),
    );
    // A signed object (a genesis bundle) the closure names.
    let others: BTreeSet<RowId> = past.objects.iter().copied().collect();
    println!(
        "READ: served {}, loader rows {}, objects {}, lacks {}",
        served.rows.len(),
        expect.len(),
        others.len(),
        past.lacks.len()
    );
    let missing: Vec<&RowId> = expect.difference(&served.rows).collect();
    for m in &missing {
        let h = ciris_persist::ask::rows::heads(dir.as_ref(), &[**m])
            .await
            .expect("heads");
        println!("MISSING {m:?}: {:?}", h.get(*m).map(|h| h.family.clone()));
    }
    assert!(
        missing.is_empty(),
        "rows the loader reaches, not served: {missing:?}"
    );
    let extra: Vec<&RowId> = served
        .rows
        .iter()
        .filter(|r| !expect.contains(r) && !others.contains(r))
        .collect();
    assert!(
        extra.is_empty(),
        "rows served that the loader does not reach: {extra:?}"
    );
    for must in [c2, o2, o1, b2, w.answer, w.grant, w.agent_record] {
        assert!(served.rows.contains(&must), "serves {must:?}");
    }
    assert!(!served.rows.contains(&c1), "another claim is not served");
    assert!(
        served.rows.contains(&b2) && served.builds.iter().any(|e| e.row == b2 && stands(e)),
        "the manifest row, with its standing"
    );

    // Revoked AFTER the occurrence registered: it stood at registration.
    let w = world(&dsn()).await;
    let (b, h) = build(&w, "3.0.2").await;
    let o = occ(&w, Some(h), &[b], None).await;
    let c = claim(&w, &[o]).await;
    revoke_grant(&w).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::Named {
            at_registration,
            at_head,
            ..
        } => {
            assert!(
                stands(&at_registration),
                "stood at registration: {:?}",
                at_registration.standing
            );
            assert!(
                !stands(&at_head),
                "ended at the head: {:?}",
                at_head.standing
            );
        }
        other => panic!("{other:?}"),
    }

    // Revoked BEFORE (the occurrence's past holds the revocation): neither.
    let w = world(&dsn()).await;
    let (b, h) = build(&w, "3.0.2").await;
    let rev = revoke_grant(&w).await;
    let o = occ(&w, Some(h), &[b, rev], None).await;
    let c = claim(&w, &[o]).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::Named {
            at_registration,
            at_head,
            ..
        } => {
            assert!(!stands(&at_registration), "{:?}", at_registration.standing);
            assert!(!stands(&at_head));
        }
        other => panic!("{other:?}"),
    }

    // The cited build row is not held: the claim waits on it. (A world of its
    // own: an occurrence of the node that cites a row not held makes every
    // read of the node's key lane wait.)
    let w = world(&dsn()).await;
    let (_, h) = build(&w, "3.0.2").await;
    let absent = RowId([0xAB; 32]);
    let o = occ(&w, Some(h), &[absent], None).await;
    let c = claim(&w, &[o]).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::Waiting { lacks, .. } => assert_eq!(lacks, vec![absent]),
        other => panic!("a build row not held waits: {other:?}"),
    }
}

/// The seat reading of `key` over `w`'s store.
async fn seat_of(
    w: &World,
    key: &str,
) -> Result<ciris_persist::ask::seats::OwnerReading, ciris_persist::ask::root::RootError> {
    let dir = w.node.federation_directory();
    ciris_persist::ask::accord_root::owner_of(
        dir.as_ref(),
        key,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
}

/// CC 3.3.6 -- the build an occurrence names never gates its seat.
async fn run_gather(dsn: impl Fn() -> String) {
    // (a) the cited build row is NOT held: the owner reads, nothing waits.
    let w = world(&dsn()).await;
    let absent = RowId([0xAB; 32]);
    let _o = occ(&w, Some([7; 32]), &[absent], None).await;
    seat_of(&w, &w.agent_pen.iss)
        .await
        .expect("a build cite not held does not wait the seat");
    // (b) the build row and its bundle are held: the owner reads, never
    // Undecided (a signed object named).
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o = occ(&w, Some(h1), &[b1], None).await;
    seat_of(&w, &w.agent_pen.iss)
        .await
        .expect("a held build cite does not make the seat undecided");
    // (c) the build is still judged through its own path.
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Counts);
    // (d) the occurrence also cites a row that is not held. Who owns the agent
    // does not stand on the agent's own route row: the owner reads.
    let w = world(&dsn()).await;
    let owner = own_the_agent(&w).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let other = RowId([0xCD; 32]);
    let o = occ(&w, Some(h1), &[b1, other], None).await;
    let read = seat_of(&w, &w.agent_pen.iss)
        .await
        .expect("the owner reads");
    assert_eq!(read.owner, Some(owner), "the agent's owner");
    // The occurrence itself waits on that row.
    let dir = w.node.federation_directory();
    match ciris_persist::ask::seats::row_reading(dir.as_ref(), &o).await {
        Err(ciris_persist::ask::seats::AskError::Waiting { lacks, .. }) => {
            assert!(lacks.contains(&other), "the row waits on it: {lacks:?}");
        }
        other => panic!("an occurrence with an unheld cite waits: {other:?}"),
    }
    match verdict(&w, &o).await {
        OccurrenceBuild::Waits { lacks } => {
            assert!(lacks.contains(&other), "its build waits on it: {lacks:?}");
        }
        other => panic!("an occurrence with an unheld cite waits: {other:?}"),
    }
}

/// The world's owner binds the agent, both voices held; the owner's key.
async fn own_the_agent(w: &World) -> String {
    let s = signer(0xB2);
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let pen = Pen { kid, iss };
    let owner = Engine::with_signer_pre_genesis(s, "sqlite::memory:")
        .await
        .expect("owner engine");
    let d = ciris_persist::ask::produce::owner_binding(
        &pen,
        &w.agent_pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        w.at(),
    )
    .expect("binding draft");
    let by_owner = owner.sign_draft(&d).await.expect("the owner signs");
    let voice = further_voice(&by_owner, &w.agent_pen).expect("voice");
    let by_agent = w.agent.sign_draft(&voice).await.expect("the agent signs");
    put(w, &by_owner).await;
    put(w, &by_agent).await;
    pen.iss
}

async fn verdict(w: &World, o: &RowId) -> OccurrenceBuild {
    let dir = w.node.federation_directory();
    occurrence_counts(dir.as_ref(), o).await.expect("verdict")
}

/// v62.8.0 -- an occurrence that cites its build is a condition judged once
/// over its own past (CC 3.3.6): the build never gates a seat.
async fn run_verdict(dsn: impl Fn() -> String) {
    // COUNTS: the cited build stands within the occurrence's past and its
    // manifest hash is the occurrence's.
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o1 = occ(&w, Some(h1), &[b1], None).await;
    assert_eq!(verdict(&w, &o1).await, OccurrenceBuild::Counts);

    // CC 3.3.6: the occurrence cites the row of its build. One that names the
    // manifest hash and cites no build row names no build it can count.
    let w2 = world(&dsn()).await;
    let (_b, h) = build(&w2, "3.0.2").await;
    let o = occ(&w2, Some(h), &[], None).await;
    assert_eq!(verdict(&w2, &o).await, OccurrenceBuild::Nothing);

    // A later end never unseats: the grant withdrawn after it counted.
    revoke_grant(&w).await;
    assert_eq!(verdict(&w, &o1).await, OccurrenceBuild::Counts);

    // NOTHING: the hash is not the manifest's; .
    let w = world(&dsn()).await;
    let (b1, _) = build(&w, "3.0.2").await;
    let o = occ(&w, Some([9; 32]), &[b1], None).await;
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Nothing);

    // NOTHING: the grant was withdrawn before (in the occurrence's past).
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let rev = revoke_grant(&w).await;
    let o = occ(&w, Some(h1), &[b1, rev], None).await;
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Nothing);

    // WAITS: the build row is held and its blob is not (the SEAM).
    let w = world(&dsn()).await;
    let (b1, h1) = build_ex(&w, "3.0.2", 1, None, false).await;
    let o = occ(&w, Some(h1), &[b1], None).await;
    assert_eq!(
        verdict(&w, &o).await,
        OccurrenceBuild::Waits { lacks: vec![b1] }
    );

    // EQUIVOCATION: a second row of the slot with other content lands after
    // the occurrence counted: it concludes nothing from then.
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o = occ(&w, Some(h1), &[b1], None).await;
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Counts);
    let (_peer, _) = build_ex(&w, "3.0.2", 2, None, true).await;
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Nothing);

    // SUPERSEDE: inside the past it fails; outside it is a later end.
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o_before = occ(&w, Some(h1), &[b1], None).await;
    let (b1s, _) = build_ex(&w, "3.0.2", 2, Some(&b1), true).await;
    assert_eq!(
        verdict(&w, &o_before).await,
        OccurrenceBuild::Counts,
        "a supersede outside the past is a later end"
    );
    let o_after = occ(&w, Some(h1), &[b1, b1s], None).await;
    assert_eq!(
        verdict(&w, &o_after).await,
        OccurrenceBuild::Nothing,
        "the cited row was superseded when it registered"
    );

    // BOOTSTRAP, the pipeline as signer: an occurrence naming no build, the
    // build, then a superseding occurrence that cites it.
    let w = world(&dsn()).await;
    let o0 = occ_by(&w, true, None, &[], None).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o1 = occ_by(&w, true, Some(h1), &[b1], Some(&o0)).await;
    assert_eq!(verdict(&w, &o1).await, OccurrenceBuild::Counts);

    // DEGENERATE: the pipeline's first and only occurrence cites a build it
    // signed. It terminates; the build stands on its own past, so it counts.
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o = occ_by(&w, true, Some(h1), &[b1], None).await;
    assert_eq!(verdict(&w, &o).await, OccurrenceBuild::Counts);

    // THE READ reports the slot: equivocated and superseded rows are never a
    // build that merely "stands".
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o = occ(&w, Some(h1), &[b1], None).await;
    let c = claim(&w, &[o]).await;
    let (_peer, _) = build_ex(&w, "3.0.2", 2, None, true).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::Named {
            slot_at_head,
            slot_at_registration,
            ..
        } => assert_eq!(
            (slot_at_head, slot_at_registration),
            (SlotState::Equivocated, SlotState::Equivocated)
        ),
        other => panic!("{other:?}"),
    }
    let w = world(&dsn()).await;
    let (b1, h1) = build(&w, "3.0.2").await;
    let o = occ(&w, Some(h1), &[b1], None).await;
    let c = claim(&w, &[o]).await;
    let (_s, _) = build_ex(&w, "3.0.2", 2, Some(&b1), true).await;
    match w.node.build_of_claim(&c).await.expect("read") {
        ClaimBuild::Named {
            slot_at_head,
            slot_at_registration,
            ..
        } => assert_eq!(
            (slot_at_head, slot_at_registration),
            (SlotState::Superseded, SlotState::Clear),
            "a supersede after the registration is a later end"
        ),
        other => panic!("{other:?}"),
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_the_build_of_a_claim_and_its_read() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let _g = SERIAL.lock().await;
                    run(|| "sqlite::memory:".to_owned()).await;
                    run_verdict(|| "sqlite::memory:".to_owned()).await;
                    run_gather(|| "sqlite::memory:".to_owned()).await;
                })
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_the_build_of_a_claim_and_its_read() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let Some((first, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    let mut names = vec![name];
                    let mut dsns = vec![first];
                    for _ in 0..19 {
                        let (d, _, n) = fresh_pg::fresh_pg().await.expect("db");
                        dsns.push(d);
                        names.push(n);
                    }
                    let _g = SERIAL.lock().await;
                    let dsns = std::sync::Mutex::new(dsns);
                    run(|| dsns.lock().unwrap().pop().expect("a database")).await;
                    run_verdict(|| dsns.lock().unwrap().pop().expect("a database")).await;
                    run_gather(|| dsns.lock().unwrap().pop().expect("a database")).await;
                    for n in names {
                        fresh_pg::drop_pg(&base, &n).await;
                    }
                })
        })
        .unwrap()
        .join()
        .unwrap();
}
