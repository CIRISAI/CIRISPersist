//! Lane ASK-HELLO: `ask::hello::route_admission_set`, the ordered set a
//! stranger needs to admit a node's route row.
//!
//! The rows the SECOND engine must take through the public door
//! (`Engine::put_edition2_statement(bytes, None)`) are made by the real
//! producers: `Engine::register_self_federation_key` (the key record) and
//! `occurrence::publish_bind` (the route row, whose `destination_hash` is
//! derived by Verify, CC 3.3.6.3). The two tests that do not apply the set
//! to a second engine (over the bound, no route) keep hand-built rows stored
//! at the store level, as `tests/ask_route_read.rs` does.
//!
//! NOT DONE: an owned node from `persons_074_minted.json`. None of its seventeen
//! cases carries a route row (no statement holds `transport_destination`),
//! so none gives a node to ask a set for; the owned shape is built instead
//! (an identity key record, the node's key record, a route row with both
//! voices) WITHOUT the self-roster rows between them, which the test signer
//! cannot make real.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::accord::accord_set;
use ciris_persist::ask::hello::{route_admission_set, HelloError, MAX_HELLO_STATEMENTS};
use ciris_persist::ask::reads::RouteAnswer;
use ciris_persist::ask::route_read::route_of_node;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::rows::rows_about_in_family;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::occurrence::{
    current_roster_heads, publish_bind, BindTerms, BindTransport,
};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{
    identity_ref, identity_ref_thumbprint, row_ref, sign_row_statement,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const OCC: &str = "identity:occurrence";
const NODE_SEED: u8 = 0x61;
const OWNER_SEED: u8 = 0x71;
const AT: i64 = 3_000;

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).expect("clock")
}

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-hello".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("construct engine")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn signing_key(seed: u8) -> ciris_crypto::composite::CompositeSigningKey {
    ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32])
}

fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, payload: &Value) -> Vec<u8> {
    sign_row_statement(
        &signing_key(seed),
        iss,
        sub,
        row_type,
        family,
        payload,
        vec![],
    )
    .expect("sign")
}

fn key_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
        "x",
        "x",
        "scores",
        "device:label",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    identity_ref(&decode_statement(&bytes).unwrap().kid)
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

/// A well formed key record of the key of `seed`: a node's (with an end) or a
/// user's (none).
async fn record(d: &dyn FederationDirectory, seed: u8, at: u64, node: bool) -> RowId {
    let k = key_ref(seed);
    let pubkey = signing_key(seed).public_key().as_bytes().to_vec();
    let mut m = vec![
        (
            "key",
            Value::Map(vec![
                (Value::Uint(1), Value::Uint(7)),
                (Value::Uint(3), Value::Nint(70_099)),
                (Value::Nint(0), Value::Bytes(pubkey)),
            ]),
        ),
        ("author", t(&k)),
        ("asserted_at", Value::Uint(at)),
        (
            "identity_type",
            Value::Array(vec![t(if node { "node" } else { "user" })]),
        ),
    ];
    if node {
        m.push(("valid_until", Value::Uint(5_000)));
    }
    put(d, &sign(seed, &k, &k, "scores", "key:record", &map(m))).await
}

fn td(h: u8) -> Value {
    map(vec![
        ("reticulum_x25519_pubkey", Value::Bytes(vec![h; 32])),
        ("reticulum_ed25519_pubkey", Value::Bytes(vec![h; 32])),
        ("app_name", t("ciris")),
        ("aspects", Value::Array(vec![t("mesh")])),
        ("destination_hash", Value::Bytes(vec![h; 16])),
    ])
}

fn route_payload(author: &str, node: &str, head: RowId) -> Value {
    map(vec![
        ("asserted_at", Value::Uint(2_000)),
        ("author", t(author)),
        ("identity_key_id", t(author)),
        ("occurrence_key_id", t(node)),
        ("device_class", t("server")),
        ("transport_destination", td(7)),
        ("refs", map(vec![("head", row_ref(&head.0))])),
    ])
}

/// An engine whose signer has both halves (the producers need the ML-DSA
/// half), and its identity reference.
struct World {
    eng: Engine,
    signer: Arc<LocalSigner>,
    iref: String,
}

async fn world(seed: u8) -> World {
    let pq_id = format!("hello-mldsa-{seed}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("hello-{seed}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ));
    let eng = Engine::with_signer(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let iref = signer.federation_id().await;
    World { eng, signer, iref }
}

/// The key record of the world's own key, through the producer.
async fn register(w: &World, identity_type: &str) -> RowId {
    w.eng
        .register_self_federation_key(identity_type, None, None)
        .await
        .unwrap_or_else(|e| panic!("register_self_federation_key({identity_type}): {e}"));
    let d = w.eng.federation_directory();
    let ids = rows_about_in_family(d.as_ref(), "key:record", &w.iref)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1, "one key record");
    ids[0]
}

/// The route row of `node` (a world) through `publish_bind`, authored by
/// `author` (a world; the node itself when None), its `refs.head` the
/// identity's current self-roster head. Returns the row id.
async fn bind(node: &World, author: Option<&World>, head: RowId) -> RowId {
    let xw = |m: u32, a: u32| -> Vec<u8> { (0..1216u32).map(|i| (i * m + a) as u8).collect() };
    let identity = author.map_or(&node.iref, |a| &a.iref).clone();
    let terms = BindTerms {
        author: identity.clone(),
        identity_key_id: identity,
        occurrence_key_id: node.iref.clone(),
        device_class: "server".into(),
        asserted_at_ms: now_ms(),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: vec![0x31; 32],
            reticulum_ed25519_pubkey: vec![0x32; 32],
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(xw(7, 1)),
            onion_hop_xwing_pubkey: Some(xw(11, 3)),
        }),
        head: Some(head),
        cohort_scope: Some("federation".into()),
        ..Default::default()
    };
    let d = node.eng.federation_directory();
    let out = publish_bind(
        d.as_ref(),
        Some(&node.signer),
        author.map(|a| &*a.signer),
        &terms,
    )
    .await
    .unwrap_or_else(|e| panic!("publish_bind: {e}"));
    assert!(out.landed, "the bind landed: {out:?}");
    RowId(hex::decode(&out.row_id).unwrap().try_into().unwrap())
}

/// The self pair: the node's record, then its route row signed by the same
/// key (its `refs.head` is the roster head: its own record).
async fn self_pair() -> (World, RowId, RowId) {
    let n = world(NODE_SEED).await;
    let rec = register(&n, "node").await;
    let d = n.eng.federation_directory();
    let (head, _) = current_roster_heads(d.as_ref(), &n.iref)
        .await
        .unwrap()
        .expect("a roster head");
    assert_eq!(head, rec);
    let route = bind(&n, None, head).await;
    (n, rec, route)
}

/// The set applied, in order, to a fresh engine through the public door;
/// a statement the door refuses or does not keep is printed with its row.
async fn apply(s: &ciris_persist::ask::hello::AdmissionSet) -> Engine {
    let e2 = engine().await;
    for item in &s.statements {
        let out = e2.put_edition2_statement(&item.bytes, None).await;
        let d2 = e2.federation_directory();
        let kept = !d2.edition2_voices(&item.row).await.unwrap().is_empty();
        assert!(
            out.is_ok() && kept,
            "row {:?} (family {:?}): outcome {out:?}, kept {kept}",
            item.row,
            decode_statement(&item.bytes).map(|a| a.family)
        );
    }
    e2
}

fn none() -> BTreeSet<RowId> {
    BTreeSet::new()
}

fn rows_of(s: &ciris_persist::ask::hello::AdmissionSet) -> Vec<RowId> {
    s.statements.iter().map(|i| i.row).collect()
}

/// (a) exactly [key record, route row], in that order.
#[tokio::test(flavor = "multi_thread")]
async fn the_self_pair_is_the_record_then_the_route() {
    let (n, rec, route) = self_pair().await;
    let d = n.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let s = route_admission_set(d.as_ref(), &n.iref, at, None, &none())
        .await
        .unwrap();
    assert_eq!(rows_of(&s), vec![rec, route]);
    assert_eq!(s.route, route);
    assert!(s.lacks.is_empty() && s.objects_named.is_empty());
}

/// (b) the set, applied in order to a SECOND fresh engine through the public
/// door, is admitted, and the route is then in force there.
#[tokio::test(flavor = "multi_thread")]
async fn the_set_admits_the_route_on_a_fresh_engine() {
    let (n, _, route) = self_pair().await;
    let d = n.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let s = route_admission_set(d.as_ref(), &n.iref, at, None, &none())
        .await
        .unwrap();
    let e2 = apply(&s).await;
    match route_of_node(e2.federation_directory().as_ref(), &n.iref, at, None)
        .await
        .unwrap()
    {
        RouteAnswer::InForce(row, _) => assert_eq!(row, route),
        other => panic!("expected InForce, got {other:?}"),
    }
}

/// An owned node: the node as the self pair (its route row is ALWAYS its own
/// self-pair occurrence), and a SEPARATE owner binding of it by a `user`
/// identity, made by `Engine::owner_binding_draft` + `submit_owner_binding`.
/// Returns (owner, node, owner's record, node's record, route row).
async fn owned() -> (World, World, RowId, RowId, RowId) {
    let owner = world(OWNER_SEED).await;
    let (node, r_node, route) = self_pair().await;
    let r_owner = register(&owner, "user").await;
    // the node's store holds the owner's record (the binding is checked
    // against the key it holds for the signer)
    let od = owner.eng.federation_directory();
    for st in od.edition2_voices(&r_owner).await.unwrap() {
        node.eng.put_edition2_statement(&st, None).await.unwrap();
    }
    let draft = node
        .eng
        .owner_binding_draft(
            &node.iref,
            &["infra:serve".to_owned()],
            &owner.iref,
            &hex::encode(identity_ref_thumbprint(&owner.iref).expect("an identity-ref")),
            &ciris_persist::ask::produce::BindingScope::Federation,
            None,
            now_ms(),
        )
        .await
        .unwrap_or_else(|e| panic!("owner_binding_draft: {e}"));
    let st = owner.eng.sign_draft(&draft).await.expect("owner signs");
    let out = node
        .eng
        .submit_owner_binding(&st)
        .await
        .unwrap_or_else(|e| panic!("submit_owner_binding: {e}"));
    println!("submit_owner_binding -> {out:?}");
    (owner, node, r_owner, r_node, route)
}

/// (c) an owned node's route set is STILL exactly [its record, its route
/// row]: the closure of the route row by names and signing keys does not
/// reach the owner binding, and nothing in it should. It admits on a fresh
/// engine.
#[tokio::test(flavor = "multi_thread")]
async fn an_owned_nodes_route_set_is_still_the_self_pair() {
    let (_, node, _, r_node, route) = owned().await;
    let nd = node.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let s = route_admission_set(nd.as_ref(), &node.iref, at, None, &none())
        .await
        .unwrap();
    assert_eq!(rows_of(&s), vec![r_node, route]);
    let e2 = apply(&s).await;
    match route_of_node(e2.federation_directory().as_ref(), &node.iref, at, None)
        .await
        .unwrap()
    {
        RouteAnswer::InForce(row, _) => assert_eq!(row, route),
        other => panic!("expected InForce, got {other:?}"),
    }
}

/// The owner binding set: the owner's record and the node's record before
/// the binding, then the binding with both statements. Applied to a fresh
/// engine that already holds the node's record, EVERY statement's outcome is
/// printed (the old door may hold or refuse the binding; that is the
/// information). Only the key records are asserted admitted.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_binding_set_is_the_records_then_the_binding() {
    use ciris_persist::ask::hello::owner_binding_set;
    let (_, node, r_owner, r_node, route) = owned().await;
    let nd = node.eng.federation_directory();
    let ob = owner_binding_set(nd.as_ref(), &node.iref, &none())
        .await
        .unwrap();
    assert_eq!(ob.bindings.len(), 1, "one held owner binding");
    let binding = ob.bindings[0];
    let rows: Vec<RowId> = ob.statements.iter().map(|i| i.row).collect();
    println!("owner binding set rows: {rows:?}");
    assert_eq!(
        rows.len(),
        4,
        "two records and the binding's two statements"
    );
    assert_eq!(&rows[2..], &[binding, binding]);
    assert_eq!(
        rows[..2].iter().copied().collect::<BTreeSet<_>>(),
        [r_owner, r_node].into()
    );
    assert!(ob.lacks.is_empty());
    // a fresh engine that already holds the node's record and route
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let s = route_admission_set(nd.as_ref(), &node.iref, at, None, &none())
        .await
        .unwrap();
    assert_eq!(rows_of(&s), vec![r_node, route]);
    let e3 = apply(&s).await;
    let d3 = e3.federation_directory();
    for item in &ob.statements {
        let out = e3.put_edition2_statement(&item.bytes, None).await;
        let kept = !d3.edition2_voices(&item.row).await.unwrap().is_empty();
        println!(
            "row {:?} family {:?}: outcome {out:?}, kept {kept}",
            item.row,
            decode_statement(&item.bytes).map(|a| a.family)
        );
        if item.row != binding {
            assert!(out.is_ok() && kept, "a key record is admitted");
        }
    }
}

/// The owner has ended the binding: the set has the binding and, after it, the row that ends
/// it, whichever of the two ids is the lesser.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_binding_set_has_an_ended_binding_before_its_end() {
    use ciris_persist::ask::hello::owner_binding_set;
    use ciris_persist::ask::produce::{claim_withdraw, Pen};
    for binding_first in [true, false] {
        let (owner, node, ..) = owned().await;
        let nd = node.eng.federation_directory();
        let set = async || {
            let ob = owner_binding_set(nd.as_ref(), &node.iref, &none()).await;
            ob.unwrap_or_else(|e| panic!("binding first: {binding_first}: {e}"))
        };
        let binding = set().await.bindings[0];
        let voices = nd.edition2_voices(&binding).await.unwrap();
        let by_owner = |st: &&Vec<u8>| decode_statement(st).unwrap().iss == owner.iref;
        let by_owner = voices.iter().find(by_owner).expect("the owner's statement");
        let pen = Pen {
            kid: identity_ref_thumbprint(&owner.iref).expect("an identity-ref"),
            iss: owner.iref.clone(),
        };
        let mut at = now_ms();
        let end = loop {
            let d = claim_withdraw(&pen, by_owner, Some(&binding.0), at).expect("draft");
            let st = owner.eng.sign_draft(&d).await.expect("owner signs");
            if (binding < RowId::of_statement(&st).unwrap()) == binding_first {
                break st;
            }
            at += 1;
        };
        let e = &node.eng;
        e.put_edition2_statement(&end, None).await.expect("kept");
        let rows: Vec<RowId> = set().await.statements.iter().map(|i| i.row).collect();
        let end = RowId::of_statement(&end).unwrap();
        assert_eq!(&rows[2..], &[binding, binding, end], "{binding_first}");
    }
}

/// A node with no owner binding has an empty owner set.
#[tokio::test(flavor = "multi_thread")]
async fn an_unowned_node_has_no_owner_binding_set() {
    use ciris_persist::ask::hello::owner_binding_set;
    let (n, _, _) = self_pair().await;
    let d = n.eng.federation_directory();
    let ob = owner_binding_set(d.as_ref(), &n.iref, &none())
        .await
        .unwrap();
    assert!(ob.bindings.is_empty() && ob.statements.is_empty());
}

/// (d) a route whose head chain is longer than the bound is an error, not a
/// truncated set.
#[tokio::test(flavor = "multi_thread")]
async fn over_the_bound_is_an_error() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(NODE_SEED);
        record(d.as_ref(), NODE_SEED, 1_000, true).await;
        let mut prev: Option<RowId> = None;
        for n in 0..MAX_HELLO_STATEMENTS {
            let mut m = vec![
                ("asserted_at", Value::Uint(1_500 + n as u64)),
                ("author", t(&node)),
            ];
            if let Some(p) = prev {
                m.push(("refs", map(vec![("head", row_ref(&p.0))])));
            }
            prev = Some(
                put(
                    d.as_ref(),
                    &sign(NODE_SEED, &node, &node, "scores", "device:label", &map(m)),
                )
                .await,
            );
        }
        let p = route_payload(&node, &node, prev.unwrap());
        put(
            d.as_ref(),
            &sign(NODE_SEED, &node, &node, "scores", OCC, &p),
        )
        .await;
        match route_admission_set(d.as_ref(), &node, AT, None, &none()).await {
            Err(HelloError::TooLarge { statements, limit }) => {
                assert!(statements > limit);
                assert_eq!(limit, MAX_HELLO_STATEMENTS);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    })
    .await;
}

/// (e) rows the receiver holds are dropped and not followed.
#[tokio::test(flavor = "multi_thread")]
async fn assumed_held_rows_are_dropped() {
    let (n, rec, route) = self_pair().await;
    let d = n.eng.federation_directory();
    let at = i64::try_from(now_ms()).unwrap() + 1_000;
    let held: BTreeSet<RowId> = [rec].into();
    let s = route_admission_set(d.as_ref(), &n.iref, at, None, &held)
        .await
        .unwrap();
    assert_eq!(rows_of(&s), vec![route]);
    // the accord set's ids are the natural input: the genesis rows
    let accord = accord_set(d.as_ref(), usize::MAX, usize::MAX)
        .await
        .unwrap();
    let ids: BTreeSet<RowId> = accord.items.iter().filter_map(|i| i.row).collect();
    assert!(!ids.contains(&route));
}

/// (f) a node with a key record and no route.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_route_has_no_set() {
    let e = engine().await;
    let d = e.federation_directory();
    record(d.as_ref(), NODE_SEED, 1_000, true).await;
    assert!(matches!(
        route_admission_set(d.as_ref(), &key_ref(NODE_SEED), AT, None, &none()).await,
        Err(HelloError::NoRoute)
    ));
}
