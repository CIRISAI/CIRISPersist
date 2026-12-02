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
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::GrantRefusal;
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

async fn run(dsn: impl Fn() -> String) {
    let w = world(&dsn(), Case::OwnerAccepts).await;
    assert!(w.stored_answer, "the owner's acceptance is stored");
    confers(&w)
        .await
        .expect("a valid owner acceptance under a live binding confers");
    for case in [
        Case::SignedByGrantee,
        Case::AboutAnotherGrantee,
        Case::GranteeHasNoOwner,
    ] {
        let w = world(&dsn(), case).await;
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
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_acceptance_outside_the_rule_is_admitted_and_concludes_nothing() {
    run(|| "sqlite::memory:".to_owned()).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_acceptance_outside_the_rule_is_admitted_and_concludes_nothing() {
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
