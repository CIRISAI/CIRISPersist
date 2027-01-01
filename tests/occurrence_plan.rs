//! The occurrence planner and the placement of a node's own route (CC 5.4.6,
//! "An occurrence follows its bindings"), witnessed.
//!
//! (a) LEAK: a node's own route states `self` unless a LIVE owner binding of
//!     that node sits at `federation`; withdrawn, it goes back to `self`. Run on
//!     sqlite and (where `CIRIS_PERSIST_TEST_PG_URL` is set) postgres.
//! (b) PLAN: the cohort derivation over held state, both backends, then the
//!     planner's decision as a table over the cases of the ruling.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::occurrence_plan::{
    own_route_scope, plan, read_facts, self_route, DeviceFacts, OwedScope, PlanFacts, PlannedDraft,
};
use ciris_persist::ask::produce::{
    claim_withdraw, evict_device, owner_binding, BindingScope, Eviction, Occurrence,
    OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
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
        key,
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
        for_key_id: None,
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
    let dev = "urn:ietf:params:oauth:ckt:sha-256:device".to_owned();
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
    let f = read_facts(d, &owner.pen.iss, &[]).await.unwrap();
    assert!(f.bindings.is_empty(), "no binding places no cohort: {f:?}");

    // A binding at self: still self.
    let b_self = bind(&node, &owner, BindingScope::SelfScope, base).await;
    let drafted = self_route(d, &node.pen, &route(&node, BindingScope::Federation))
        .await
        .unwrap();
    assert_eq!(stated_scope(&drafted), "self", "a binding at self: self");
    let f = read_facts(d, &owner.pen.iss, std::slice::from_ref(&dev))
        .await
        .unwrap();
    assert_eq!(f.bindings, BTreeSet::from([OwedScope::SelfScope]), "{f:?}");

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
    let f = read_facts(d, &owner.pen.iss, std::slice::from_ref(&dev))
        .await
        .unwrap();
    assert_eq!(f.bindings, BTreeSet::from([OwedScope::Federation]), "{f:?}");
    let p = plan(&f);
    assert_eq!(
        p.owed.iter().map(|o| o.scope.clone()).collect::<Vec<_>>(),
        vec![OwedScope::SelfScope],
        "a new device is owed its self add alone while the add is held: {p:?}"
    );

    // Withdrawn: back to self.
    withdraw(&node, &owner, &b_fed, base + 300).await;
    let drafted = self_route(d, &node.pen, &route(&node, BindingScope::Federation))
        .await
        .unwrap();
    assert_eq!(stated_scope(&drafted), "self", "withdrawn: back to self");
    let f = read_facts(d, &owner.pen.iss, &[]).await.unwrap();
    assert!(f.bindings.is_empty(), "{f:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nodes_own_route_follows_its_live_federation_binding_and_the_cohorts_are_read() {
    scenario("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_nodes_own_route_follows_its_live_federation_binding_and_the_cohorts_are_read_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    scenario(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// A withdrawn owner binding is not live through the seat lane
/// (`seats::owner_reading`), the Kernel's `withdrawn_held` reading of it.
async fn withdrawn_binding_is_not_live(dsn: &str) {
    use ciris_persist::ask::seats::owner_reading;
    let node = person(0x43, dsn).await;
    let owner = person(0x44, dsn).await;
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
    let b = bind(&node, &owner, BindingScope::Federation, base).await;
    let ids = || async {
        ciris_persist::ask::rows::rows_about_in_family(
            d,
            &ciris_verify_core::namespace_match::family_id(
                "ownership:{relation}:{target_kind}:{version}",
            ),
            &key,
        )
        .await
        .unwrap()
    };
    let r = owner_reading(
        d,
        &key,
        &ids().await,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    assert_eq!(r.live.len(), 1, "a held binding is live: {r:?}");
    assert_eq!(r.owner.as_deref(), Some(owner.pen.iss.as_str()));
    withdraw(&node, &owner, &b, base + 100).await;
    let r = owner_reading(
        d,
        &key,
        &ids().await,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    println!("AFTER WITHDRAWAL: {r:?}");
    assert!(r.live.is_empty(), "a withdrawn binding is not live: {r:?}");
    // Re-bound by the same owner after the withdrawal: only the new one is live.
    let b2 = bind(&node, &owner, BindingScope::SelfScope, base + 200).await;
    let r = owner_reading(
        d,
        &key,
        &ids().await,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    println!(
        "AFTER REBIND: {r:?} b={:?} b2={:?}",
        ciris_persist::federation::edition2::names::RowId::of_statement(&b),
        ciris_persist::federation::edition2::names::RowId::of_statement(&b2)
    );
    assert_eq!(r.live.len(), 1, "only the re-binding is live: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawn_owner_binding_is_not_live_through_the_seat_lane() {
    withdrawn_binding_is_not_live("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawn_owner_binding_is_not_live_through_the_seat_lane_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    withdrawn_binding_is_not_live(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// A device add concludes when the fixture is the persons vectors' shape: the
/// person's key record, the DEVICE's key record issued under the person
/// (`KeyRecord::issuer`, the device add), then the occurrence in the person's
/// voice and the device's. Then `devices_of` and `row_concluded` read it, and
/// the planner reads its held scope.
async fn device_scope_reading(dsn: &str) {
    use ciris_persist::ask::produce::{further_voice, key_record, occurrence, KeyRecord};
    use ciris_persist::ask::seats::{devices_of, occurrence_concluded, row_concluded};
    let p = person(0x61, dsn).await;
    let dev = person(0x62, "sqlite::memory:").await;
    let store = &p.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("person record");
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    store
        .put_edition2_statement(&dev_record, None)
        .await
        .expect("device record");
    let head = ciris_persist::federation::edition2::names::RowId::of_statement(&p.record).unwrap();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).unwrap())
        .await
        .expect("device signs");
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("occurrence voice");
    }
    let d = store.federation_directory();
    let d = d.as_ref();
    let row = ciris_persist::federation::edition2::names::RowId::of_statement(&by_p).unwrap();
    assert!(
        occurrence_concluded(d, &row).await.unwrap(),
        "the device add concludes over this fixture"
    );
    assert!(row_concluded(d, &row).await.unwrap());
    let devs = devices_of(
        d,
        &p.pen.iss,
        true,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    assert!(
        devs.iter()
            .any(|x| x.key == dev.pen.iss && x.live && x.occurrence_row == Some(row)),
        "the device is live with its row: {devs:?}"
    );
    let f = read_facts(d, &p.pen.iss, &[]).await.unwrap();
    println!("FACTS {f:?}");
    let held = f
        .devices
        .iter()
        .find(|x| x.device == dev.pen.iss)
        .expect("the device is read");
    assert_eq!(held.held, BTreeSet::from([OwedScope::SelfScope]), "{f:?}");
    assert!(plan(&f).owed.is_empty(), "nothing is owed at self: {f:?}");

    // The earlier harness's shape: a device whose record is its OWN (self
    // issued, not the person's device add) never concludes. That is the
    // fixture gap, not a defect: the lane wants the person to issue the record.
    let dev2 = person(0x63, "sqlite::memory:").await;
    store
        .put_edition2_statement(&dev2.record, None)
        .await
        .expect("self-issued device record");
    let occ2 = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let by_p2 = p.engine.sign_draft(&occ2).await.expect("person signs");
    let by_d2 = dev2
        .engine
        .sign_draft(&further_voice(&by_p2, &dev2.pen).unwrap())
        .await
        .expect("device signs");
    for st in [&by_p2, &by_d2] {
        store.put_edition2_statement(st, None).await.expect("voice");
    }
    let row2 = ciris_persist::federation::edition2::names::RowId::of_statement(&by_p2).unwrap();
    assert!(
        !occurrence_concluded(d, &row2).await.unwrap(),
        "a device whose record is self-issued does not conclude"
    );

    // The order is a rule: the roster's landed head is the tips of the
    // concluded self adds (this fixture's two adds both name the person's
    // record, so both are tips), and a seated key is owed no self row. (The
    // fixture cannot hold an add open under the seat lane; the open / re-draft
    // decisions are witnessed over the facts in the plan tests.)
    let f = read_facts(d, &p.pen.iss, &[]).await.unwrap();
    assert!(
        f.landed.contains(&row.0),
        "the landed head holds the add: {f:?}"
    );
    assert!(f.devices.iter().all(|x| x.open_add.is_none()), "{f:?}");
    assert!(plan(&f).owed.is_empty(), "{f:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_add_concludes_and_its_held_scope_is_read() {
    device_scope_reading("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_device_add_concludes_and_its_held_scope_is_read_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    device_scope_reading(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// `submit_owner_binding` admits an owner binding at every scope the ownership
/// family lists (`manifests/family_placement.tsv`: self_collective,
/// targeted_family, targeted_room, commons) and refuses the rest.
async fn the_door_takes_every_listed_scope(dsn: &str) {
    // Each scope the Kernel's placement maps onto a listed class, with the id
    // member CC 2.1 gives it. A fresh node per scope (one live owner each).
    let listed: [(&str, Option<(&str, &str)>); 7] = [
        ("self", None),
        (
            "family",
            Some((
                "family_id",
                "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )),
        ),
        (
            "community",
            Some((
                "community_id",
                "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )),
        ),
        (
            "affiliations",
            Some((
                "community_id",
                "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )),
        ),
        ("species", None),
        ("biosphere", None),
        ("federation", None),
    ];
    let owner = person(0x71, dsn).await;
    for (i, (word, id)) in listed.iter().enumerate() {
        let node = person(0x80 + u8::try_from(i).unwrap(), dsn).await;
        node.engine
            .register_self_federation_key("node", None, None)
            .await
            .expect("node key");
        node.engine
            .put_edition2_statement(&owner.record, None)
            .await
            .expect("owner record");
        let at = match (*word, id) {
            ("self", _) => BindingScope::SelfScope,
            ("family", Some((_, g))) => BindingScope::Family(g),
            ("community", Some((_, g))) => BindingScope::Community(g),
            ("affiliations", Some((_, g))) => BindingScope::Affiliations(g),
            ("species", _) => BindingScope::Species,
            ("biosphere", _) => BindingScope::Biosphere,
            _ => BindingScope::Federation,
        };
        let draft = owner_binding(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &at,
            now_ms() + 1_000,
        )
        .expect("draft");
        let signed = owner.engine.sign_draft(&draft).await.expect("signs");
        let out = node
            .engine
            .submit_owner_binding(&signed)
            .await
            .unwrap_or_else(|e| panic!("{word} is listed and must be admitted: {e}"));
        assert!(out.is_seated(), "{word}: {out:?}");
    }
    // An unlisted scope is refused by name, nothing kept.
    let node = person(0x90, dsn).await;
    node.engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("node key");
    node.engine
        .put_edition2_statement(&owner.record, None)
        .await
        .expect("owner record");
    let draft = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        now_ms() + 1_000,
    )
    .expect("draft");
    let mut m = match ciris_verify_core::cde::decode(&draft.payload).unwrap() {
        Value::Map(m) => m,
        _ => panic!("payload"),
    };
    for (k, v) in &mut m {
        if k.as_text() == Some("cohort_scope") {
            *v = Value::Text("addressed".into());
        }
    }
    m.sort_by_key(|(k, _)| ciris_verify_core::cde::encode(k));
    let protected = ciris_verify_core::cde::decode(&draft.protected).unwrap();
    let text = |v: Option<&Value>| v.and_then(Value::as_text).unwrap().to_owned();
    let claims = protected.get_int(15).unwrap();
    let bad = ciris_persist::federation::edition2::emit::draft_row(
        &owner.pen.kid,
        &owner.pen.iss,
        &text(claims.get_int(2)),
        &text(protected.get_int(-70001)),
        &text(protected.get_int(-70002)),
        &Value::Map(m),
    )
    .unwrap();
    let signed = owner.engine.sign_draft(&bad).await.expect("signs");
    let e = node
        .engine
        .submit_owner_binding(&signed)
        .await
        .expect_err("an unlisted scope is refused")
        .to_string();
    assert!(e.contains("owner_binding_scope_not_listed"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_owner_binding_admits_every_listed_scope_and_refuses_an_unlisted_one() {
    the_door_takes_every_listed_scope("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn submit_owner_binding_admits_every_listed_scope_and_refuses_an_unlisted_one_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    the_door_takes_every_listed_scope(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// Every scope an occurrence may sit at, the occurrence and its revocation
/// state it (`manifests/family_placement.tsv`: both rows list every class).
#[tokio::test(flavor = "multi_thread")]
async fn an_occurrence_and_its_revocation_state_every_listed_scope() {
    let p = person(0x55, "sqlite::memory:").await;
    let dev = person(0x56, "sqlite::memory:").await;
    let head = [0xD2u8; 32];
    let g = "group-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let scopes = [
        (OwedScope::SelfScope, "self", None),
        (OwedScope::Federation, "federation", None),
        (
            OwedScope::Family(g.into()),
            "family",
            Some(("family_id", g)),
        ),
        (
            OwedScope::Community(g.into()),
            "community",
            Some(("community_id", g)),
        ),
        (
            OwedScope::Affiliations(g.into()),
            "affiliations",
            Some(("community_id", g)),
        ),
        (OwedScope::Species, "species", None),
        (OwedScope::Biosphere, "biosphere", None),
    ];
    for (scope, word, id) in scopes {
        let o = ciris_persist::ask::occurrence_plan::OwedOccurrence {
            device: dev.pen.iss.clone(),
            scope: scope.clone(),
            heads: Vec::new(),
            answers: Vec::new(),
        };
        let w = ciris_persist::ask::occurrence_plan::OwedWithdrawal {
            device: dev.pen.iss.clone(),
            scope: scope.clone(),
            heads: Vec::new(),
            answers: Vec::new(),
        };
        let tmpl = Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 6_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head,
            further_heads: &[],
            cites: &[head],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        };
        let ev = Eviction {
            placement: ciris_persist::ask::produce::GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 7_000,
            effective_at_ms: 7_000,
            head: &head,
            further_heads: &[],
            cites: &[head],
            trusted_through: &[],
            asserted_at_ms: 7_000,
        };
        for d in [
            o.draft(&p.pen, &tmpl).unwrap(),
            w.draft(&p.pen, &ev).unwrap(),
        ] {
            let PlannedDraft::Row(d) = d else {
                panic!("a row for {word}")
            };
            let pl = ciris_verify_core::cde::decode(&d.payload).unwrap();
            assert_eq!(stated_scope(&d), word);
            let stated_id = id
                .map(|(m, _)| m)
                .and_then(|m| pl.get_text(m).and_then(Value::as_text).map(str::to_owned));
            assert_eq!(
                stated_id.as_deref(),
                id.map(|(_, v)| v),
                "{word}'s id member"
            );
        }
    }
}

/// The owner read is by index on both backends: the statement
/// `rows_authored_*` runs is planned through `ceg_statements_family_author`
/// (V303), a covering index, not a scan of the family.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "it asks SQLite itself, its tables or its plans (#1389)"
)]
async fn the_owner_read_uses_the_author_index_on_sqlite() {
    use ciris_persist::federation::edition2::store::ROWS_AUTHORED_SQLITE;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("plan.db");
    let dsn = format!("sqlite:///{}", path.display());
    let _owner = person(0x57, &dsn).await;
    let conn = rusqlite::Connection::open(&path).expect("open the file");
    let mut st = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {ROWS_AUTHORED_SQLITE}"))
        .expect("explain");
    let plan: Vec<String> = st
        .query_map(rusqlite::params!["f", "a"], |r| r.get::<_, String>(3))
        .expect("plan")
        .map(Result::unwrap)
        .collect();
    println!("SQLITE PLAN {plan:?}");
    assert!(
        plan.iter()
            .any(|d| d.contains("ceg_statements_family_author")
                && d.contains("COVERING INDEX")
                && d.contains("(family=? AND author=?)")),
        "the owner read is a covering index search: {plan:?}"
    );
    assert!(
        !plan.iter().any(|d| d.starts_with("SCAN")),
        "and no table scan: {plan:?}"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_read_uses_the_author_index_on_postgres() {
    use ciris_persist::federation::edition2::store::ROWS_AUTHORED_POSTGRES;
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let _store = person(0x58, &dsn).await; // runs the migrations
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    // A table this small is read by a seq scan whatever the indexes are; the
    // question is whether the index CAN answer it, so seq scans are off.
    client
        .batch_execute("SET enable_seqscan = off")
        .await
        .expect("set");
    // V304 adds `(author, row_id)` beside `(family, author, row_id)`: on an
    // EMPTY table the planner picks either at random, so the table is given
    // the shape the read is for (20 families, 5 authors) and analyzed, and
    // the question stays "does the composite index answer THIS read".
    client
        .batch_execute(
            "INSERT INTO cirislens.ceg_statements (statement_id, row_id, typ, row_type, family, \
                 kid, iss, sub, author, asserted_at_ms, bytes, admitted_us, first_held_us) \
             SELECT decode(md5(i::text) || md5(i::text || 'x'), 'hex'), \
                    decode(md5(i::text) || md5(i::text || 'y'), 'hex'), \
                    'ceg-row/2', 'scores', 'f' || (i % 20), \
                    decode(md5(i::text) || md5(i::text || 'k'), 'hex'), 'iss', 's' || i, \
                    'a' || (i % 5), 1, '\\x00'::bytea, i, i \
             FROM generate_series(1, 4000) AS i; \
             ANALYZE cirislens.ceg_statements",
        )
        .await
        .expect("fill and analyze");
    let rows = client
        .query(
            &format!(
                "EXPLAIN {}",
                ROWS_AUTHORED_POSTGRES
                    .replace("$1", "'f0'")
                    .replace("$2", "'a0'")
            ),
            &[],
        )
        .await
        .expect("explain");
    let plan: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    println!("PG PLAN {plan:?}");
    assert!(
        plan.iter()
            .any(|l| l.contains("ceg_statements_family_author")),
        "the owner read goes through the author index: {plan:?}"
    );
    drop(client);
    fresh_pg::drop_pg(&base, &name).await;
}

/// CC 5.4.6, 6.1.9: an addressed row (`self` plus a signed `for_key_id`) is held
/// by the signer's self and the contact, and refused by any other node.
/// Three readers over three stores: the owner's other node (B), the contact (C)
/// and a third node (T); then the Kernel's audience over B's copy.
async fn an_addressed_binding_reaches_the_owner_and_the_contact_only(dsns: [&str; 3]) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let owner = person(0xA1, "sqlite::memory:").await;
    let a_node = person(0xA2, "sqlite::memory:").await; // the bound node's key only
    let b = person(0xB1, dsns[0]).await; // the owner's other node
    let c = person(0xC1, dsns[1]).await; // the contact
    let t = person(0xD1, dsns[2]).await; // a third node
    for n in [&b, &c, &t] {
        n.engine
            .register_self_federation_key("node", None, None)
            .await
            .expect("node key");
        n.engine
            .put_edition2_statement(&owner.record, None)
            .await
            .expect("owner record");
    }
    // B is the owner's node: its own binding, at federation, held at B.
    bind(&b, &owner, BindingScope::Federation, now_ms() + 1_000).await;
    // The addressed binding: node A at `self`, for the contact C.
    let draft = ciris_persist::ask::produce::owner_binding_for(
        &owner.pen,
        &a_node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        now_ms() + 2_000,
    )
    .expect("addressed binding draft");
    let signed = owner.engine.sign_draft(&draft).await.expect("owner signs");
    let row = ciris_persist::federation::edition2::names::RowId::of_statement(&signed).unwrap();
    let voice = ciris_persist::ask::produce::further_voice(&signed, &a_node.pen).expect("voice");
    let voiced = a_node.engine.sign_draft(&voice).await.expect("node signs");
    for (name, n) in [("the owner's other node", &b), ("the contact", &c)] {
        n.engine
            .put_edition2_statement(&signed, None)
            .await
            .unwrap_or_else(|e| panic!("{name} holds it: {e}"));
        n.engine
            .put_edition2_statement(&a_node.record, None)
            .await
            .unwrap_or_else(|e| panic!("{name} holds the node's record: {e}"));
        n.engine
            .put_edition2_statement(&voiced, None)
            .await
            .unwrap_or_else(|e| panic!("{name} holds the node's voice: {e}"));
        assert!(
            !n.engine
                .federation_directory()
                .edition2_voices(&row)
                .await
                .unwrap()
                .is_empty(),
            "{name} holds the row"
        );
    }
    let e = t
        .engine
        .put_edition2_statement(&signed, None)
        .await
        .expect_err("a third node refuses it");
    assert!(
        matches!(
            &e,
            ciris_persist::federation::Error::MalformedRow { reason, .. }
                if *reason == "federation_addressed_not_recipient"
        ),
        "{e:?}"
    );
    assert!(
        t.engine
            .federation_directory()
            .edition2_voices(&row)
            .await
            .unwrap()
            .is_empty(),
        "and keeps nothing"
    );
    #[cfg(feature = "test-anchor")]
    {
        // A directory that cannot say who it is is no recipient: it refuses too.
        let anon = ciris_persist::federation::directory_double::FaultInjectingDirectory::new(
            t.engine.federation_directory(),
        );
        assert!(
            ciris_persist::federation::FederationDirectory::node_key_id(&anon).is_none(),
            "the double names no node"
        );
        let e =
            ciris_persist::federation::edition2::ingest::put_statement(&anon, &signed, None, "t")
                .await
                .expect_err("an anonymous directory refuses an addressed row");
        assert!(
            matches!(
                &e,
                ciris_persist::federation::Error::MalformedRow { reason, .. }
                    if *reason == "federation_addressed_not_recipient"
            ),
            "{e:?}"
        );
    }
    // The Kernel's audience over B's copy: the owner's self and the contact,
    // not the third node.
    let d = b.engine.federation_directory();
    let d = d.as_ref();
    assert_eq!(
        may_receive(d, &row, &c.pen.iss).await.unwrap(),
        MayReceive::Yes,
        "the contact is in the audience"
    );
    assert_eq!(
        may_receive(d, &row, &t.pen.iss).await.unwrap(),
        MayReceive::No,
        "a third node is not"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_addressed_row_reaches_the_owners_self_and_the_contact_and_no_other_node() {
    an_addressed_binding_reaches_the_owner_and_the_contact_only([
        "sqlite::memory:",
        "sqlite::memory:",
        "sqlite::memory:",
    ])
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn an_addressed_row_reaches_the_owners_self_and_the_contact_and_no_other_node_postgres() {
    let (Some(x), Some(y), Some(z)) = (
        fresh_pg::fresh_pg().await,
        fresh_pg::fresh_pg().await,
        fresh_pg::fresh_pg().await,
    ) else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    an_addressed_binding_reaches_the_owner_and_the_contact_only([&x.0, &y.0, &z.0]).await;
    for (_, base, name) in [x, y, z] {
        fresh_pg::drop_pg(&base, &name).await;
    }
}

/// `Engine::owner_binding_draft` takes the scope and the addressed form and is
/// the one producer's draft (`owner_binding_for`), not a second one.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_owner_binding_draft_states_any_scope_and_the_addressed_form() {
    let owner = person(0x61, "sqlite::memory:").await;
    let node = person(0x62, "sqlite::memory:").await;
    let contact = person(0x63, "sqlite::memory:").await;
    let kid = hex::encode(owner.pen.kid);
    let scopes = ["infra:serve".to_owned()];
    let g = format!("group-{}", "A".repeat(43));
    use ciris_persist::ask::produce::Addressed;
    // v62.3.0 (CC rc23 2.6.8): the addressed form carries the code it was
    // added from.
    let cases: Vec<(BindingScope<'_>, Option<Addressed<'_>>)> = vec![
        (BindingScope::Federation, None),
        (BindingScope::Community(&g), None),
        (
            BindingScope::SelfScope,
            Some(Addressed {
                contact: contact.pen.iss.as_str(),
                contact_code: Some("CIRIS-V4-TESTCODE"),
            }),
        ),
    ];
    for (at, fk) in cases {
        let via_engine = node
            .engine
            .owner_binding_draft(
                &node.pen.iss,
                &scopes,
                &owner.pen.iss,
                &kid,
                &at,
                fk.as_ref(),
                9_000,
            )
            .await
            .expect("the engine draft");
        let direct = ciris_persist::ask::produce::owner_binding_for(
            &owner.pen,
            &node.pen.iss,
            &scopes,
            &at,
            fk.as_ref(),
            9_000,
        )
        .expect("the producer");
        assert_eq!(via_engine.payload, direct.payload, "one producer: {at:?}");
        let p = ciris_verify_core::cde::decode(&via_engine.payload).unwrap();
        assert_eq!(
            p.get_text("for_key_id").and_then(Value::as_text),
            fk.map(|a| a.contact),
            "{at:?}"
        );
        assert_eq!(
            p.get_text("contact_code").and_then(Value::as_text),
            fk.and_then(|a| a.contact_code),
            "the code rides the addressed form: {at:?}"
        );
        if fk.is_some() {
            assert_eq!(stated_scope(&via_engine), "self");
        }
    }
    // An addressed binding is at self only.
    assert!(node
        .engine
        .owner_binding_draft(
            &node.pen.iss,
            &scopes,
            &owner.pen.iss,
            &kid,
            &BindingScope::Federation,
            Some(&ciris_persist::ask::produce::Addressed {
                contact: &contact.pen.iss,
                contact_code: None,
            }),
            9_000
        )
        .await
        .is_err());
}

/// The same three readers for an ADDRESSED OCCURRENCE (a device add at `self`
/// plus a signed `for_key_id`) and its REVOCATION (the same pair): the owner's
/// other node and the contact hold both, a third node refuses each with
/// `federation_addressed_not_recipient` and keeps nothing.
async fn an_addressed_occurrence_and_its_revocation_reach_two_readers(dsns: [&str; 3]) {
    use ciris_persist::ask::produce::{
        evict_device, further_voice, key_record, occurrence, Eviction, GrantPlacement, KeyRecord,
    };
    use ciris_persist::federation::edition2::names::RowId;
    let p = person(0x71, "sqlite::memory:").await; // the person (owner)
    let dev = person(0x72, "sqlite::memory:").await; // the device
    let b = person(0x73, dsns[0]).await; // the person's other node
    let c = person(0x74, dsns[1]).await; // the contact
    let t = person(0x75, dsns[2]).await; // a third node
    let dev_rec = dev
        .engine
        .sign_draft(
            &key_record(&KeyRecord {
                key: &dev.key,
                identity_types: &["user"],
                asserted_at_ms: 1_000,
                valid_until_ms: None,
                evidence: None,
                room: None,
                issuer: Some(&p.pen.iss),
            })
            .expect("device record draft"),
        )
        .await
        .expect("device signs");
    for n in [&b, &c] {
        n.engine
            .register_self_federation_key("node", None, None)
            .await
            .expect("node key");
        n.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("person record");
        n.engine
            .put_edition2_statement(&dev_rec, None)
            .await
            .expect("device record");
    }
    t.engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("node key");
    // B is the person's node: a live owner binding of B at federation.
    bind(&b, &p, BindingScope::Federation, now_ms() + 1_000).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: Some(&c.pen.iss),
            at: BindingScope::SelfScope,
        },
    )
    .expect("addressed occurrence");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).unwrap())
        .await
        .expect("device signs");
    let occ_row = RowId::of_statement(&by_p).unwrap();
    let rev = evict_device(
        &p.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            author: None,
            for_key_id: Some(&c.pen.iss),
            revoked_at_ms: 3_000,
            effective_at_ms: 3_000,
            head: &head.0,
            further_heads: &[],
            cites: &[head.0, occ_row.0],
            trusted_through: &[],
            asserted_at_ms: 3_000,
        },
    )
    .expect("addressed revocation");
    let rev_signed = p.engine.sign_draft(&rev).await.expect("person signs");
    let rev_row = RowId::of_statement(&rev_signed).unwrap();
    for (name, n) in [("the person's other node", &b), ("the contact", &c)] {
        for st in [&by_p, &by_d, &rev_signed] {
            n.engine
                .put_edition2_statement(st, None)
                .await
                .unwrap_or_else(|e| panic!("{name} holds it: {e}"));
        }
        for r in [&occ_row, &rev_row] {
            assert!(
                !n.engine
                    .federation_directory()
                    .edition2_voices(r)
                    .await
                    .unwrap()
                    .is_empty(),
                "{name} holds {r:?}"
            );
        }
    }
    for st in [&by_p, &by_d, &rev_signed] {
        let e = t
            .engine
            .put_edition2_statement(st, None)
            .await
            .expect_err("a third node refuses it");
        assert!(
            matches!(
                &e,
                ciris_persist::federation::Error::MalformedRow { reason, .. }
                    if *reason == "federation_addressed_not_recipient"
            ),
            "{e:?}"
        );
    }
    for r in [&occ_row, &rev_row] {
        assert!(
            t.engine
                .federation_directory()
                .edition2_voices(r)
                .await
                .unwrap()
                .is_empty(),
            "the third node keeps nothing of {r:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_addressed_occurrence_and_revocation_reach_two_readers_and_a_third_refuses() {
    an_addressed_occurrence_and_its_revocation_reach_two_readers([
        "sqlite::memory:",
        "sqlite::memory:",
        "sqlite::memory:",
    ])
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn an_addressed_occurrence_and_revocation_reach_two_readers_and_a_third_refuses_postgres() {
    let (Some(x), Some(y), Some(z)) = (
        fresh_pg::fresh_pg().await,
        fresh_pg::fresh_pg().await,
        fresh_pg::fresh_pg().await,
    ) else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    an_addressed_occurrence_and_its_revocation_reach_two_readers([&x.0, &y.0, &z.0]).await;
    for (_, base, name) in [x, y, z] {
        fresh_pg::drop_pg(&base, &name).await;
    }
}

// ---- the planner's decision ---------------------------------------------------

fn fam(g: &str) -> OwedScope {
    OwedScope::Family(g.into())
}

fn facts(bindings: &[OwedScope], devices: &[(&str, &[OwedScope])]) -> PlanFacts {
    PlanFacts {
        bindings: bindings.iter().cloned().collect(),
        devices: devices
            .iter()
            .map(|(d, h)| DeviceFacts {
                device: (*d).into(),
                held: h.iter().cloned().collect(),
                ..DeviceFacts::default()
            })
            .collect(),
        landed: Vec::new(),
        answers: Vec::new(),
    }
}

fn owed(f: &PlanFacts) -> Vec<(String, OwedScope)> {
    plan(f)
        .owed
        .into_iter()
        .map(|o| (o.device, o.scope))
        .collect()
}

fn ended(f: &PlanFacts) -> Vec<(String, OwedScope)> {
    plan(f)
        .withdrawals
        .into_iter()
        .map(|o| (o.device, o.scope))
        .collect()
}

fn pairs(v: &[(&str, OwedScope)]) -> Vec<(String, OwedScope)> {
    v.iter().map(|(d, s)| ((*d).into(), s.clone())).collect()
}

use OwedScope::{Addressed, Federation, SelfScope};

#[test]
fn the_plan_owes_one_row_per_device_per_cohort_and_self_always() {
    // (name, facts, owed, ended)
    type Case = (
        &'static str,
        PlanFacts,
        Vec<(&'static str, OwedScope)>,
        Vec<(&'static str, OwedScope)>,
    );
    let cases: Vec<Case> = vec![
        (
            "no binding: self alone, always",
            facts(&[], &[("d1", &[])]),
            vec![("d1", SelfScope)],
            vec![],
        ),
        (
            "self held, nothing else owed",
            facts(&[], &[("d1", &[SelfScope])]),
            vec![],
            vec![],
        ),
        (
            "a binding at federation: a row there too",
            facts(&[Federation], &[("d1", &[SelfScope])]),
            vec![("d1", Federation)],
            vec![],
        ),
        (
            "a NEW BINDING yields a draft per device",
            facts(
                &[Federation, fam("F")],
                &[
                    ("d1", &[SelfScope, Federation]),
                    ("d2", &[SelfScope, Federation]),
                ],
            ),
            vec![("d1", fam("F")), ("d2", fam("F"))],
            vec![],
        ),
        (
            "a NEW DEVICE yields its self add ONLY (the rest wait for it to land)",
            facts(
                &[Federation, fam("F")],
                &[("d1", &[SelfScope, Federation, fam("F")]), ("d2", &[])],
            ),
            vec![("d2", SelfScope)],
            vec![],
        ),
        (
            "a binding addressed to a contact yields an addressed occurrence",
            facts(&[Addressed("c1".into())], &[("d1", &[SelfScope])]),
            vec![("d1", Addressed("c1".into()))],
            vec![],
        ),
        (
            "a binding withdrawn: the occurrence at its scope ends",
            facts(&[], &[("d1", &[SelfScope, Federation])]),
            vec![],
            vec![("d1", Federation)],
        ),
        (
            "an announcement ends: federation ends, the group stays",
            facts(&[fam("F")], &[("d1", &[SelfScope, Federation, fam("F")])]),
            vec![],
            vec![("d1", Federation)],
        ),
        (
            "a contact binding withdrawn: the addressed occurrence ends",
            facts(&[], &[("d1", &[SelfScope, Addressed("c1".into())])]),
            vec![],
            vec![("d1", Addressed("c1".into()))],
        ),
        (
            "a room seat is not a binding: it places nothing (no cohort from it)",
            facts(&[], &[("d1", &[SelfScope])]),
            vec![],
            vec![],
        ),
        (
            "self is never withdrawn even with no binding anywhere",
            facts(&[], &[("d1", &[SelfScope])]),
            vec![],
            vec![],
        ),
    ];
    for (name, f, want_owed, want_ended) in cases {
        assert_eq!(owed(&f), pairs(&want_owed), "owed: {name}");
        assert_eq!(ended(&f), pairs(&want_ended), "ended: {name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_drafts_state_the_scope_they_place_and_end_and_an_addressed_one_is_a_distinct_kind() {
    let p = person(0x51, "sqlite::memory:").await;
    let dev = person(0x52, "sqlite::memory:").await;
    let head = [0xD1u8; 32];
    let tmpl = Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        device_class: "phone",
        asserted_at_ms: 6_000,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head: &head,
        further_heads: &[],
        cites: &[head],
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    };
    let ev = Eviction {
        placement: ciris_persist::ask::produce::GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 7_000,
        effective_at_ms: 7_000,
        head: &head,
        further_heads: &[],
        cites: &[head],
        trusted_through: &[],
        asserted_at_ms: 7_000,
    };
    let f = facts(
        &[Federation, Addressed(dev.pen.iss.clone())],
        &[("PLACEHOLDER", &[SelfScope, fam("G")])],
    );
    let mut f = f;
    f.devices[0].device = dev.pen.iss.clone();
    let plan = plan(&f);
    let row = |d: PlannedDraft| match d {
        PlannedDraft::Row(r) => r,
        other => panic!("a row was owed: {other:?}"),
    };
    for o in &plan.owed {
        match &o.scope {
            Addressed(c) => match o.draft(&p.pen, &tmpl).unwrap() {
                PlannedDraft::Addressed {
                    contact,
                    withdrawal: false,
                    draft,
                    ..
                } => {
                    assert_eq!(&contact, c);
                    assert_eq!(stated_scope(&draft), "self", "an addressed row is at self");
                }
                other => panic!("an addressed occurrence was owed: {other:?}"),
            },
            s => {
                let d = row(o.draft(&p.pen, &tmpl).unwrap());
                assert_eq!(s, &Federation);
                assert_eq!(stated_scope(&d), "federation");
            }
        }
    }
    // The withdrawal states the scope it ends.
    assert_eq!(plan.withdrawals.len(), 1);
    let w = &plan.withdrawals[0];
    assert_eq!(w.scope, fam("G"));
    let d = row(w.draft(&p.pen, &ev).unwrap());
    assert_eq!(stated_scope(&d), "family");
    // And the federation placement exists on the producer.
    let mut fed = ev;
    fed.placement = ciris_persist::ask::produce::GrantPlacement::Federation;
    assert_eq!(
        stated_scope(&evict_device(&p.pen, &fed).unwrap()),
        "federation"
    );
}

// ---- v62.0.3: the person reads (`person_rows` audience, `person_directory`) ---

mod person_reads {
    use super::*;
    use ciris_persist::ask::produce::{
        further_voice, key_record, occurrence, KeyRecord, OccurrenceTransport,
    };
    use ciris_persist::federation::edition2::names::RowId;

    /// Add `dev` under `p` at `scope` (the person issues the device's record,
    /// the person and the device voice the occurrence), into `store`.
    async fn add_device(
        store: &Engine,
        p: &Person,
        dev: &Person,
        at_ms: u64,
        scope: BindingScope<'_>,
        for_key_id: Option<&str>,
        transport: bool,
    ) -> RowId {
        add_device_ex(store, p, dev, at_ms, scope, for_key_id, transport, true).await
    }

    /// [`add_device`]; `with_record` false holds the occurrence only, not the
    /// device's key record (which is a federation row naming its issuer).
    #[allow(clippy::too_many_arguments)]
    async fn add_device_ex(
        store: &Engine,
        p: &Person,
        dev: &Person,
        at_ms: u64,
        scope: BindingScope<'_>,
        for_key_id: Option<&str>,
        transport: bool,
        with_record: bool,
    ) -> RowId {
        let rec = key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("device record draft");
        let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
        if with_record {
            store
                .put_edition2_statement(&dev_record, None)
                .await
                .expect("device record");
        }
        let head = RowId::of_statement(&p.record).unwrap();
        let aspects = ["mesh".to_owned()];
        let tr = OccurrenceTransport {
            reticulum_x25519_pubkey: &[1; 32],
            reticulum_ed25519_pubkey: &[2; 32],
            app_name: "ciris",
            aspects: &aspects,
            transit_xwing_pubkey: None,
            onion_hop_xwing_pubkey: None,
        };
        let occ = occurrence(
            &p.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &dev.pen.iss,
                device_class: "phone",
                asserted_at_ms: at_ms,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: transport.then_some(tr),
                dial_hints: &[],
                head: &head.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id,
                at: scope,
            },
        )
        .expect("device add");
        let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
        let by_d = dev
            .engine
            .sign_draft(&further_voice(&by_p, &dev.pen).unwrap())
            .await
            .expect("device signs");
        for st in [&by_p, &by_d] {
            store
                .put_edition2_statement(st, None)
                .await
                .expect("occurrence voice");
        }
        RowId::of_statement(&by_p).unwrap()
    }

    async fn audience(dsn: &str) {
        let p = person(0x91, dsn).await;
        let store = &p.engine;
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("person record");
        let fed_dev = person(0x92, "sqlite::memory:").await;
        let room_dev = person(0x93, "sqlite::memory:").await;
        let addr_dev = person(0x94, "sqlite::memory:").await;
        let contact = person(0x95, "sqlite::memory:").await;
        let stranger = person(0x96, "sqlite::memory:").await;
        let fed = add_device(
            store,
            &p,
            &fed_dev,
            2_000,
            BindingScope::Federation,
            None,
            false,
        )
        .await;
        let room = add_device(
            store,
            &p,
            &room_dev,
            2_001,
            BindingScope::Community("group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI"),
            None,
            false,
        )
        .await;
        let addr = add_device(
            store,
            &p,
            &addr_dev,
            2_002,
            BindingScope::SelfScope,
            Some(&contact.pen.iss),
            false,
        )
        .await;
        let page = |peer: String| {
            let who = p.pen.iss.clone();
            async move {
                store
                    .person_rows(&who, &peer, 256, None)
                    .await
                    .expect("a page")
                    .rows
                    .into_iter()
                    .map(|r| r.row)
                    .collect::<Vec<_>>()
            }
        };
        let to_contact = page(contact.pen.iss.clone()).await;
        assert!(to_contact.contains(&fed), "a federation row is included");
        assert!(
            !to_contact.contains(&room),
            "a community the peer is not in is excluded"
        );
        assert!(
            to_contact.contains(&addr),
            "an addressed row reaches the named contact"
        );
        let to_stranger = page(stranger.pen.iss.clone()).await;
        assert!(to_stranger.contains(&fed), "a federation row is included");
        assert!(!to_stranger.contains(&room));
        assert!(
            !to_stranger.contains(&addr),
            "an addressed row is included only for the named contact"
        );
        // The key record and every occurrence are held about the person; the
        // key record is federation-placed.
        let rec = RowId::of_statement(&p.record).unwrap();
        assert!(
            to_stranger.contains(&rec),
            "the key record: {to_stranger:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_are_filtered_by_the_one_audience_sqlite() {
        audience("sqlite::memory:").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_are_filtered_by_the_one_audience_postgres() {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        audience(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    }

    /// Bind `node` to `owner` at federation, both voices, into `store`.
    async fn bind_in(store: &Engine, node: &Person, owner: &Person, ts: u64) -> Vec<u8> {
        let draft = owner_binding(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            ts,
        )
        .expect("binding draft");
        let signed = owner.engine.sign_draft(&draft).await.expect("owner signs");
        store.put_edition2_statement(&signed, None).await.unwrap();
        let voice = further_voice(&signed, &node.pen).expect("voice");
        let voiced = node.engine.sign_draft(&voice).await.expect("node signs");
        store.put_edition2_statement(&voiced, None).await.unwrap();
        signed
    }

    async fn directory(dsn: &str) {
        let p = person(0xA1, dsn).await;
        let store = &p.engine;
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("person record");
        let d1 = person(0xA2, "sqlite::memory:").await;
        let d2 = person(0xA3, "sqlite::memory:").await;
        let n1 = person(0xA4, "sqlite::memory:").await;
        let n2 = person(0xA5, "sqlite::memory:").await;
        let _occ1 = add_device(store, &p, &d1, 2_000, BindingScope::Federation, None, false).await;
        let _occ2 = add_device(store, &p, &d2, 2_001, BindingScope::Federation, None, false).await;
        for n in [&n1, &n2] {
            // A node record ends a year after it begins: it begins before the
            // bindings it speaks inside (stamped at `now_ms() + 1_000`).
            let rec = key_record_draft(&n.key, &["node"], now_ms() - 10_000, None, None)
                .expect("node record");
            let signed = n.engine.sign_draft(&rec).await.expect("node signs");
            store.put_edition2_statement(&signed, None).await.unwrap();
        }
        let base = now_ms() + 1_000;
        bind_in(store, &n1, &p, base).await;
        let b2 = bind_in(store, &n2, &p, base + 1).await;
        let who = p.pen.iss.clone();

        let before = store.person_directory(&who).await.expect("directory");
        println!("DIRECTORY BEFORE {before:#?}");
        let devs: BTreeSet<&String> = before.devices.iter().map(|d| &d.device.key).collect();
        assert!(
            devs.contains(&d1.pen.iss) && devs.contains(&d2.pen.iss),
            "{devs:?}"
        );
        assert!(before.key_record.is_some_and(|k| !k.revoked));
        let nodes: BTreeSet<&String> = before.owned_nodes.iter().map(|n| &n.node).collect();
        assert_eq!(nodes, BTreeSet::from([&n1.pen.iss, &n2.pen.iss]));
        let d1e = before
            .devices
            .iter()
            .find(|d| d.device.key == d1.pen.iss)
            .unwrap();
        assert_eq!(d1e.scope.as_deref(), Some("federation"));

        // A withdrawn owner binding is absent.
        let w = claim_withdraw(&p.pen, &b2, None, base + 100).expect("withdraw draft");
        let ws = p.engine.sign_draft(&w).await.expect("owner signs");
        store.put_edition2_statement(&ws, None).await.unwrap();
        let wv = further_voice(&ws, &n2.pen).expect("voice");
        let wvs = n2.engine.sign_draft(&wv).await.expect("node signs");
        store.put_edition2_statement(&wvs, None).await.unwrap();
        // An evicted device is absent: the device revokes its own key (the
        // key lane ends it; the self roster's counted eviction needs a window
        // this fixture does not open).
        let t = |s: &str| Value::Text(s.to_owned());
        let payload = Value::Map(vec![
            (t("asserted_at"), Value::Uint(base + 200)),
            (t("author"), t(&d2.pen.iss)),
            (t("cohort_scope"), t("federation")),
        ]);
        let rev = ciris_persist::federation::edition2::emit::draft_row(
            &d2.pen.kid,
            &d2.pen.iss,
            &d2.pen.iss,
            "scores",
            "key:revocation",
            &payload,
        )
        .expect("revocation draft");
        let rs = d2.engine.sign_draft(&rev).await.expect("device signs");
        store.put_edition2_statement(&rs, None).await.unwrap();
        let after = store.person_directory(&who).await.expect("directory");
        println!("DIRECTORY AFTER {after:#?}");
        let nodes: BTreeSet<&String> = after.owned_nodes.iter().map(|n| &n.node).collect();
        assert_eq!(
            nodes,
            BTreeSet::from([&n1.pen.iss]),
            "a withdrawn owner binding is absent"
        );
        let devs: BTreeSet<&String> = after.devices.iter().map(|d| &d.device.key).collect();
        assert!(devs.contains(&d1.pen.iss), "{devs:?}");
        assert!(
            !devs.contains(&d2.pen.iss),
            "an evicted device is absent: {devs:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_directory_omits_a_withdrawn_binding_and_an_evicted_device_sqlite() {
        directory("sqlite::memory:").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_directory_omits_a_withdrawn_binding_and_an_evicted_device_postgres() {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        directory(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    }

    // ---- constant work: a stranger cannot tell an unknown identity from one
    // holding only self-placed rows (CC 5.4.6) -------------------------------

    /// `b`'s self-placed owner binding of `node` (both voices), into `store`,
    /// addressed to `for_key` when given.
    async fn bind_self(
        store: &Engine,
        node: &Person,
        owner: &Person,
        ts: u64,
        for_key: Option<&str>,
    ) -> RowId {
        let draft = ciris_persist::ask::produce::owner_binding_for(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::SelfScope,
            for_key
                .map(|c| ciris_persist::ask::produce::Addressed {
                    contact: c,
                    contact_code: None,
                })
                .as_ref(),
            ts,
        )
        .expect("binding draft");
        let signed = owner.engine.sign_draft(&draft).await.expect("owner signs");
        store.put_edition2_statement(&signed, None).await.unwrap();
        let voice = further_voice(&signed, &node.pen).expect("voice");
        let voiced = node.engine.sign_draft(&voice).await.expect("node signs");
        store.put_edition2_statement(&voiced, None).await.unwrap();
        RowId::of_statement(&signed).unwrap()
    }

    async fn page_of(
        store: &Engine,
        who: &str,
        peer: &str,
    ) -> ciris_persist::ask::person::PersonPage {
        store
            .person_rows(&who.to_owned(), &peer.to_owned(), 256, None)
            .await
            .expect("a page")
    }

    fn ids(p: &ciris_persist::ask::person::PersonPage) -> Vec<RowId> {
        p.rows.iter().map(|r| r.row).collect()
    }

    async fn equal_work(dsn: &str) {
        let b = person(0xB1, dsn).await;
        let store = &b.engine;
        let u = person(0xB2, "sqlite::memory:").await; // never held
        let c = person(0xB3, "sqlite::memory:").await; // a stranger
        let a = person(0xB4, "sqlite::memory:").await; // a contact
        let d1 = person(0xB5, "sqlite::memory:").await;
        let d2 = person(0xB6, "sqlite::memory:").await;
        let n = person(0xB7, "sqlite::memory:").await;
        let d3 = person(0xB8, "sqlite::memory:").await;
        // The serving node holds the key record of every signer whose rows it
        // serves (CC 5.4.6, serve-side dependency closure: a row whose
        // attester the receiver can never verify is withheld, not served to be
        // refused; a key speaks only from its own record). B's record is
        // placed at `self`: a federation record would announce B and change
        // the stranger's work, which is what this test measures.
        {
            use ciris_persist::federation::edition2::emit::{
                key_record_statement_draft, self_key_record_payload, with_member,
            };
            let payload =
                self_key_record_payload(&b.key, &["user"], 0, None, None).expect("payload");
            let payload = with_member(payload, "cohort_scope", Value::Text("self".to_owned()))
                .expect("placement");
            let draft = key_record_statement_draft(&b.key, &payload).expect("draft");
            let rec = b.engine.sign_draft(&draft).await.expect("B signs");
            store
                .put_edition2_statement(&rec, None)
                .await
                .expect("B's key record at self");
        }
        for who in [&d1, &d2, &d3, &n] {
            store
                .put_edition2_statement(&who.record, None)
                .await
                .expect("the signer's own record");
        }
        // B is NOT announced: no key record of B at federation is held. B's
        // devices are added at self, and an owner binding sits at self.
        let o1 = add_device_ex(
            store,
            &b,
            &d1,
            2_000,
            BindingScope::SelfScope,
            None,
            false,
            false,
        )
        .await;
        let o2 = add_device_ex(
            store,
            &b,
            &d2,
            2_001,
            BindingScope::SelfScope,
            None,
            false,
            false,
        )
        .await;
        let own_bind = bind_self(store, &n, &b, 2_002, None).await;

        let for_u = page_of(store, &u.pen.iss, &c.pen.iss).await;
        let for_b = page_of(store, &b.pen.iss, &c.pen.iss).await;
        println!("WORK u={:?} b={:?}", for_u.work, for_b.work);
        assert!(ids(&for_u).is_empty() && ids(&for_b).is_empty());
        assert_eq!(
            for_u.work, for_b.work,
            "a stranger pays the same for an unknown identity and one holding only self rows"
        );
        assert_eq!(for_u.next, None);
        assert_eq!(for_b.next, None);
        for r in [o1, o2, own_bind] {
            assert!(
                !ids(&for_b).contains(&r),
                "a self row never reaches a stranger"
            );
        }

        // The same, with rows ADDRESSED TO SOMEONE ELSE (a): the stranger's
        // work is unchanged.
        let to_a_occ = add_device_ex(
            store,
            &b,
            &d3,
            2_003,
            BindingScope::SelfScope,
            Some(&a.pen.iss),
            false,
            false,
        )
        .await;
        let to_a_bind = bind_self(store, &n, &b, 2_004, Some(&a.pen.iss)).await;
        let for_u2 = page_of(store, &u.pen.iss, &c.pen.iss).await;
        let for_b2 = page_of(store, &b.pen.iss, &c.pen.iss).await;
        assert!(ids(&for_u2).is_empty() && ids(&for_b2).is_empty());
        assert_eq!(for_u2.work, for_b2.work);
        assert_eq!(
            for_b2.work, for_b.work,
            "rows addressed to someone else add no work for a stranger"
        );

        // The addressed rows still arrive: A receives them, C does not.
        let to_a = page_of(store, &b.pen.iss, &a.pen.iss).await;
        for r in [to_a_occ, to_a_bind] {
            assert!(
                ids(&to_a).contains(&r),
                "A receives what is addressed to it"
            );
            assert!(!ids(&for_b2).contains(&r));
        }
        assert!(
            !ids(&to_a).contains(&o1),
            "A does not receive B's other self rows"
        );
        for row in &to_a.rows {
            assert!(!row.statements.is_empty(), "a row names its statements");
            let mut sorted = row.statements.clone();
            sorted.sort_unstable();
            assert_eq!(row.statements, sorted, "statement ids ascend");
        }
        // The limit counts STATEMENT ids, cut on row boundaries: the binding
        // has two voices, so with a limit of 1 it comes back ALONE (never
        // dropped, never split), and paging by the row cursor skips nothing.
        assert!(
            to_a.rows.iter().any(|r| r.statements.len() >= 2),
            "the addressed binding holds both voices"
        );
        let mut paged: Vec<RowId> = Vec::new();
        let mut cursor: Option<RowId> = None;
        for _ in 0..64 {
            let p = store
                .person_rows(&b.pen.iss, &a.pen.iss, 1, cursor.as_ref())
                .await
                .expect("a page");
            assert!(p.rows.len() <= 1, "one row per page at a limit of one id");
            paged.extend(ids(&p));
            match p.next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        assert_eq!(paged, ids(&to_a), "paging by statement ids skips nothing");
        // two ids fit a limit of two only on a row boundary
        let two = store
            .person_rows(&b.pen.iss, &a.pen.iss, 2, None)
            .await
            .expect("a page");
        let n: usize = two.rows.iter().map(|r| r.statements.len()).sum();
        assert!(
            n <= 2 || two.rows.len() == 1,
            "the page holds at most the limit"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_does_equal_work_for_unknown_and_self_only_sqlite() {
        equal_work("sqlite::memory:").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_does_equal_work_for_unknown_and_self_only_postgres() {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        equal_work(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    }

    /// The person's OWN node and device are served everything, self rows
    /// included; an announced person (a federation owner binding) is served to
    /// a stranger, devices and all.
    async fn own_and_announced(dsn: &str) {
        let b = person(0xC1, dsn).await;
        let store = &b.engine;
        store
            .put_edition2_statement(&b.record, None)
            .await
            .expect("B's record");
        let d1 = person(0xC2, "sqlite::memory:").await;
        let n = person(0xC3, "sqlite::memory:").await;
        let c = person(0xC4, "sqlite::memory:").await;
        // The node speaks inside its own record (CC 5.4.6).
        store
            .put_edition2_statement(&n.record, None)
            .await
            .expect("the node's own record");
        let o1 = add_device(store, &b, &d1, 2_000, BindingScope::SelfScope, None, false).await;
        let own_self = bind_self(store, &n, &b, 2_001, None).await;
        // announce B: its owner binding of `n` at federation
        let fed = RowId::of_statement(&bind_in(store, &n, &b, 2_002).await).unwrap();

        let to_node = page_of(store, &b.pen.iss, &n.pen.iss).await;
        for r in [o1, own_self, fed] {
            assert!(
                ids(&to_node).contains(&r),
                "B's own node gets everything: {r:?} of {:?}",
                (o1, own_self, fed)
            );
        }
        let to_dev = page_of(store, &b.pen.iss, &d1.pen.iss).await;
        assert!(ids(&to_dev).contains(&o1), "B's own device gets everything");
        let to_self = page_of(store, &b.pen.iss, &b.pen.iss).await;
        assert!(ids(&to_self).contains(&o1));

        let to_stranger = page_of(store, &b.pen.iss, &c.pen.iss).await;
        assert!(ids(&to_stranger).contains(&fed), "an announced B is served");
        for r in [o1, own_self] {
            assert!(!ids(&to_stranger).contains(&r), "but never its self rows");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_own_path_and_announced_identity_sqlite() {
        own_and_announced("sqlite::memory:").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn person_rows_own_path_and_announced_identity_postgres() {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        own_and_announced(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    }
}

// ---- the order is a rule (CC 3.3.6.4): self add first, one change at a time ----

fn dev(d: &str, held: &[OwedScope]) -> DeviceFacts {
    DeviceFacts {
        device: d.into(),
        held: held.iter().cloned().collect(),
        ..DeviceFacts::default()
    }
}

fn h(n: u8) -> [u8; 32] {
    [n; 32]
}

#[test]
fn a_new_device_is_one_self_draft_first_and_its_other_cohorts_name_the_landed_head() {
    let bindings: BTreeSet<OwedScope> = [Federation, fam("F")].into();
    // The add is HELD (an open self row at the landed head): nothing more is
    // planned, not the other cohorts and not a second add.
    let mut held = dev("d2", &[]);
    held.open_add = Some(vec![h(1)]);
    let f = PlanFacts {
        bindings: bindings.clone(),
        devices: vec![dev("d1", &[SelfScope, Federation, fam("F")]), held],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    assert!(plan(&f).owed.is_empty(), "the add is open: {:?}", plan(&f));
    // It lands: the other cohorts are owed, naming the landed head.
    let f = PlanFacts {
        bindings: bindings.clone(),
        devices: vec![
            dev("d1", &[SelfScope, Federation, fam("F")]),
            dev("d2", &[SelfScope]),
        ],
        landed: vec![h(2)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.owed
            .iter()
            .map(|o| (o.device.as_str(), o.scope.clone(), o.heads.clone()))
            .collect::<Vec<_>>(),
        vec![("d2", Federation, vec![h(2)]), ("d2", fam("F"), vec![h(2)])],
        "{p:?}"
    );
}

#[test]
fn two_new_devices_are_one_self_draft_and_the_second_waits_for_the_first_to_land() {
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![dev("d2", &[]), dev("d3", &[])],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.owed.iter().map(|o| o.device.as_str()).collect::<Vec<_>>(),
        vec!["d2"],
        "ONE self draft: {p:?}"
    );
    assert_eq!(p.owed[0].heads, vec![h(1)]);
    // d2's add is held at the landed head: d3 is not drafted.
    let mut d2 = dev("d2", &[]);
    d2.open_add = Some(vec![h(1)]);
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![d2, dev("d3", &[])],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    assert!(plan(&f).owed.is_empty(), "{:?}", plan(&f));
    // d2 lands (the head moves): d3 is drafted on the NEW landed head.
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![dev("d2", &[SelfScope]), dev("d3", &[])],
        landed: vec![h(2)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.owed
            .iter()
            .map(|o| (o.device.as_str(), o.heads.clone()))
            .collect::<Vec<_>>(),
        vec![("d3", vec![h(2)])]
    );
    // An open add held when ANOTHER lands is re-drafted on the new head.
    let mut d3 = dev("d3", &[]);
    d3.open_add = Some(vec![h(1)]);
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![dev("d2", &[SelfScope]), d3],
        landed: vec![h(2)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.owed
            .iter()
            .map(|o| (o.device.as_str(), o.scope.clone(), o.heads.clone()))
            .collect::<Vec<_>>(),
        vec![("d3", SelfScope, vec![h(2)])],
        "{p:?}"
    );
}

#[test]
fn an_eviction_is_the_self_revocation_first_and_the_other_cohort_withdrawals_after_it_lands() {
    let bindings: BTreeSet<OwedScope> = [Federation].into();
    let mut d2 = dev("d2", &[SelfScope, Federation]);
    d2.evict_requested = true;
    let f = PlanFacts {
        bindings: bindings.clone(),
        devices: vec![dev("d1", &[SelfScope, Federation]), d2],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.withdrawals
            .iter()
            .map(|w| (w.device.as_str(), w.scope.clone(), w.heads.clone()))
            .collect::<Vec<_>>(),
        vec![("d2", SelfScope, vec![h(1)])],
        "the revocation at self alone: {p:?}"
    );
    // The revocation is held: nothing more.
    let mut d2 = dev("d2", &[SelfScope, Federation]);
    d2.open_evict = Some(vec![h(1)]);
    let f = PlanFacts {
        bindings: bindings.clone(),
        devices: vec![dev("d1", &[SelfScope, Federation]), d2],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    assert!(plan(&f).withdrawals.is_empty(), "{:?}", plan(&f));
    // It lands: the key's other-cohort rows end, naming the landed head.
    let mut d2 = dev("d2", &[SelfScope, Federation]);
    d2.evicted = true;
    let f = PlanFacts {
        bindings,
        devices: vec![dev("d1", &[SelfScope, Federation]), d2],
        landed: vec![h(2)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert_eq!(
        p.withdrawals
            .iter()
            .map(|w| (w.device.as_str(), w.scope.clone(), w.heads.clone()))
            .collect::<Vec<_>>(),
        vec![("d2", Federation, vec![h(2)])],
        "{p:?}"
    );
    // One change at a time: an open add blocks a requested eviction.
    let mut d3 = dev("d3", &[]);
    d3.open_add = Some(vec![h(1)]);
    let mut d2 = dev("d2", &[SelfScope]);
    d2.evict_requested = true;
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![d2, d3],
        landed: vec![h(1)],
        answers: Vec::new(),
    };
    let p = plan(&f);
    assert!(p.owed.is_empty() && p.withdrawals.is_empty(), "{p:?}");
}

/// Two heads in force: a proposal names both; a template head that is not one
/// of them is refused with the heads in force named.
#[tokio::test(flavor = "multi_thread")]
async fn a_proposal_names_every_head_in_force_and_refuses_an_outdated_one() {
    let p = person(0x58, "sqlite::memory:").await;
    let d2 = person(0x59, "sqlite::memory:").await;
    let f = PlanFacts {
        bindings: BTreeSet::new(),
        devices: vec![dev(&d2.pen.iss, &[])],
        landed: vec![h(1), h(2)],
        answers: Vec::new(),
    };
    let pl = plan(&f);
    let o = pl.owed.first().expect("an add is owed");
    assert_eq!(o.heads, vec![h(1), h(2)], "both heads are named");
    let make = |head: &'static [u8; 32]| Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d2.pen.iss,
        device_class: "phone",
        asserted_at_ms: 6_000,
        valid_until_ms: None,
        hardware_attestation: None,
        encryption_pubkeys: None,
        transport: None,
        dial_hints: &[],
        head,
        further_heads: &[],
        cites: &[],
        room_binding_xwing_pubkey: None,
        for_key_id: None,
        at: BindingScope::SelfScope,
    };
    static IN_FORCE: [u8; 32] = [1; 32];
    static OLD: [u8; 32] = [9; 32];
    o.draft(&p.pen, &make(&IN_FORCE)).expect("a head in force");
    let err = o.draft(&p.pen, &make(&OLD)).expect_err("outdated");
    let text = err.to_string();
    assert!(text.contains("outdated"), "{text}");
    assert!(text.contains(&hex::encode([1u8; 32])), "{text}");
    assert!(text.contains(&hex::encode([2u8; 32])), "{text}");
}
