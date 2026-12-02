//! The occurrence planner and the placement of a node's own route (CC 5.4.6,
//! "An occurrence follows its bindings"), witnessed.
//!
//! (a) LEAK: a node's own route states `self` unless a LIVE owner binding of
//!     that node sits at `federation`; withdrawn, it goes back to `self`. Run on
//!     sqlite and (where `CIRIS_PERSIST_TEST_PG_URL` is set) postgres.
//!
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::occurrence_plan::{own_route_scope, self_route};
use ciris_persist::ask::produce::{
    claim_withdraw, owner_binding, BindingScope, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "occ-plan").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("occ-plan-{seed}"),
        Some(Arc::new(mldsa)),
        Some("occ-plan".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// The node's own route, as the node would state it, for `node`.
fn route<'a>(node: &'a Person, at: BindingScope<'a>) -> Occurrence<'a> {
    static HEAD: [u8; 32] = [0xC1; 32];
    Occurrence {
        kind: OccurrenceKind::SelfRoute,
        identity_key_id: &node.pen.iss,
        occurrence_key_id: &node.pen.iss,
        device_class: "server",
        asserted_at_ms: 5_000,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head: &HEAD,
        further_heads: &[],
        cites: &[],
        room_binding_xwing_pubkey: None,
        at,
    }
}

/// The `cohort_scope` a draft's payload states.
fn stated_scope(d: &Draft) -> String {
    let p = ciris_verify_core::cde::decode(&d.payload).expect("payload cbor");
    p.get_text("cohort_scope")
        .and_then(Value::as_text)
        .expect("the row states cohort_scope")
        .to_owned()
}

async fn bind(node: &Person, owner: &Person, at: BindingScope<'_>, ts: u64) -> Vec<u8> {
    let draft = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &at,
        ts,
    )
    .expect("binding draft");
    let signed = owner.engine.sign_draft(&draft).await.expect("owner signs");
    // `submit_owner_binding` is the claim ceremony and takes federation only;
    // a binding at any other scope is the owner's statement and the node's
    // voice over it, put as `submit_owner_binding` would.
    node.engine
        .put_edition2_statement(&signed, None)
        .await
        .expect("owner's voice kept");
    let voice = ciris_persist::ask::produce::further_voice(&signed, &node.pen).expect("voice");
    let voiced = node.engine.sign_draft(&voice).await.expect("node signs");
    let out = node
        .engine
        .put_edition2_statement(&voiced, None)
        .await
        .expect("node's voice kept");
    println!("binding at {:?}: {out:?}", ts);
    signed
}

async fn withdraw(node: &Person, owner: &Person, binding: &[u8], ts: u64) {
    let d = claim_withdraw(&owner.pen, binding, None, ts).expect("withdraw draft");
    let signed = owner.engine.sign_draft(&d).await.expect("owner signs");
    node.engine
        .put_edition2_statement(&signed, None)
        .await
        .expect("withdrawal kept");
    // An ownership row is two-voiced: the bound node voices its end too.
    let voice = ciris_persist::ask::produce::further_voice(&signed, &node.pen).expect("voice");
    let voiced = node.engine.sign_draft(&voice).await.expect("node signs");
    node.engine
        .put_edition2_statement(&voiced, None)
        .await
        .expect("node's voice of the withdrawal kept");
}

async fn scenario(dsn: &str) {
    let node = person(0x41, dsn).await;
    let owner = person(0x42, dsn).await;
    node.engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("node key record");
    node.engine
        .put_edition2_statement(&owner.record, None)
        .await
        .expect("owner key record");
    let d = node.engine.federation_directory();
    let d = d.as_ref();
    let key = node.pen.iss.clone();
    let base = now_ms() + 1_000;

    // No owner binding at all: self; and a caller that WRITES federation is
    // overruled by held state.
    assert!(matches!(
        own_route_scope(d, &key).await.unwrap(),
        BindingScope::SelfScope
    ));
    let o = route(&node, BindingScope::Federation);
    let drafted = self_route(d, &node.pen, &o).await.expect("self route");
    assert_eq!(stated_scope(&drafted), "self", "no binding: self");

    // A binding at self: still self.
    let b_self = bind(&node, &owner, BindingScope::SelfScope, base).await;
    let drafted = self_route(d, &node.pen, &route(&node, BindingScope::Federation))
        .await
        .unwrap();
    assert_eq!(stated_scope(&drafted), "self", "a binding at self: self");

    // Withdrawn, then a live binding at federation: federation.
    withdraw(&node, &owner, &b_self, base + 100).await;
    let b_fed = bind(&node, &owner, BindingScope::Federation, base + 200).await;
    let drafted = self_route(d, &node.pen, &route(&node, BindingScope::SelfScope))
        .await
        .unwrap();
    assert_eq!(
        stated_scope(&drafted),
        "federation",
        "a live binding at federation: federation (whatever the caller wrote)"
    );

    // Withdrawn: back to self.
    withdraw(&node, &owner, &b_fed, base + 300).await;
    let drafted = self_route(d, &node.pen, &route(&node, BindingScope::Federation))
        .await
        .unwrap();
    assert_eq!(stated_scope(&drafted), "self", "withdrawn: back to self");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nodes_own_route_follows_its_live_federation_binding() {
    scenario("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_nodes_own_route_follows_its_live_federation_binding_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    scenario(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
