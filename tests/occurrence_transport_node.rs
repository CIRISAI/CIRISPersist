//! Only a node carries a transport binding (CC 3.3.6.2).
//!
//! The transport members are `transport_destination`, `transit_xwing_pubkey`,
//! `onion_hop_xwing_pubkey`, `onion_relay` and `dial_hints`. An
//! `identity:occurrence` carries any of them only where the `identity_type` set
//! of its `identity_key_id` contains `node`; any other occurrence that carries
//! one is refused at admission, `occurrence_transport_not_node`. A row whose
//! identity record is not held yet waits. A statement already stored is read
//! again without this check and stays the voice it was.
//!
//! Every case goes through the public statement door
//! (`Engine::put_edition2_statement`) and, for the late arrival,
//! `ask::admit::recheck`. Both backends; postgres runs on a database of its
//! own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{ids_of, recheck, Admitted, NothingConcluded};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    OccurrenceTransport, Pen,
};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::fedcode::Hint;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const REASON: &str = "occurrence_transport_not_node";
const NOW_MS: u64 = 4_000_000_000_000;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, types: &[&str]) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "occ-transport").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("occ-transport-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("occ-transport".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, types, 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put_ok(store: &Engine, st: &[u8]) {
    store
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("the door kept it: {e:?}"));
}

fn is_refusal(e: &Error) -> bool {
    matches!(e, Error::MalformedRow { reason, .. } if *reason == REASON)
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(m: Vec<(&str, Value)>) -> Value {
    Value::Map(m.into_iter().map(|(k, v)| (text(k), v)).collect())
}

/// The value of each transport member, well formed.
fn member(name: &str) -> Value {
    match name {
        "transport_destination" => {
            let aspects = vec!["node".to_owned()];
            let dest = ciris_verify_core::transport_binding::compute_destination_hash(
                "ciris", &aspects, &[1; 32], &[2; 32],
            )
            .expect("a destination hash");
            map(vec![
                ("reticulum_x25519_pubkey", Value::Bytes(vec![1; 32])),
                ("reticulum_ed25519_pubkey", Value::Bytes(vec![2; 32])),
                ("app_name", text("ciris")),
                ("aspects", Value::Array(vec![text("node")])),
                ("destination_hash", Value::Bytes(dest.to_vec())),
            ])
        }
        "transit_xwing_pubkey" => Value::Bytes(vec![3; 1216]),
        "onion_hop_xwing_pubkey" => Value::Bytes(vec![4; 1216]),
        "onion_relay" => map(vec![("opt_out", Value::Bool(true))]),
        "dial_hints" => ciris_verify_core::edition2::dial_hints_value(&[Hint::Tcp {
            host: "10.0.0.1".to_owned(),
            port: 4242,
        }])
        .expect("dial hints"),
        other => panic!("not a transport member: {other}"),
    }
}

const MEMBERS: [&str; 5] = [
    "transport_destination",
    "transit_xwing_pubkey",
    "onion_hop_xwing_pubkey",
    "onion_relay",
    "dial_hints",
];

/// A device add under `p` for `dev`: the person's own statement carrying the
/// transport member `name`, which the producer will not draft.
fn device_row_with(p: &Person, dev: &Person, head: &RowId, name: &str) -> Draft {
    let plain = occurrence(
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
    .expect("a device add without an address");
    let mut payload = cde::decode(&plain.payload).expect("payload");
    let Value::Map(m) = &mut payload else {
        panic!("a payload is a map")
    };
    m.push((text(name), member(name)));
    draft_row(
        &p.pen.kid,
        &p.pen.iss,
        &dev.pen.iss,
        "scores",
        "identity:occurrence",
        &payload,
    )
    .expect("draft")
}

/// The node's own route: the self pair, carrying every member the producer
/// writes.
fn node_route(node: &Person, head: &RowId) -> Draft {
    let aspects = ["node".to_owned()];
    let hints = [Hint::Tcp {
        host: "10.0.0.1".to_owned(),
        port: 4242,
    }];
    occurrence(
        &node.pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &node.pen.iss,
            occurrence_key_id: &node.pen.iss,
            device_class: "server",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: Some(OccurrenceTransport {
                reticulum_x25519_pubkey: &[1; 32],
                reticulum_ed25519_pubkey: &[2; 32],
                app_name: "ciris",
                aspects: &aspects,
                transit_xwing_pubkey: Some(&[3; 1216]),
                onion_hop_xwing_pubkey: Some(&[4; 1216]),
            }),
            dial_hints: &hints,
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Federation,
        },
    )
    .expect("a node's own route")
}

async fn device_record(dev: &Person, issuer: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&issuer.pen.iss),
    })
    .expect("device record draft");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// A device row with `name`, signed by the person and by the device.
async fn signed_device_row(p: &Person, dev: &Person, name: &str) -> (Vec<u8>, Vec<u8>) {
    let head = RowId::of_statement(&p.record).expect("head");
    let by_p = p
        .engine
        .sign_draft(&device_row_with(p, dev, &head, name))
        .await
        .expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    (by_p, by_d)
}

async fn a_device_row_with_any_transport_member_is_refused(dsn: &str) {
    for name in MEMBERS {
        let p = person(dsn, &["user"]).await;
        let d = person(dsn, &["user"]).await;
        let store = p.engine.clone();
        put_ok(&store, &p.record).await;
        put_ok(&store, &device_record(&d, &p).await).await;
        let (by_p, by_d) = signed_device_row(&p, &d, name).await;
        let e = store
            .put_edition2_statement(&by_p, None)
            .await
            .expect_err(&format!("`{name}` on a device row is refused"));
        assert!(is_refusal(&e), "{name}: {e:?}");
        let e = store
            .put_edition2_statement(&by_d, None)
            .await
            .expect_err(&format!("`{name}`: the device's own voice is refused too"));
        assert!(is_refusal(&e), "{name} (device voice): {e:?}");
        let row = RowId::of_statement(&by_p).unwrap();
        assert!(
            store
                .federation_directory()
                .edition2_voices(&row)
                .await
                .unwrap()
                .is_empty(),
            "{name}: a refused row keeps nothing"
        );
    }
}

async fn a_device_row_without_an_address_is_kept(dsn: &str) {
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let store = p.engine.clone();
    put_ok(&store, &p.record).await;
    put_ok(&store, &device_record(&d, &p).await).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let plain = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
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
    .expect("draft");
    let st = p.engine.sign_draft(&plain).await.expect("sign");
    put_ok(&store, &st).await;
}

async fn the_producer_drafts_no_address_on_a_device_row(dsn: &str) {
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let aspects = ["node".to_owned()];
    let hints = [Hint::Tcp {
        host: "10.0.0.1".to_owned(),
        port: 4242,
    }];
    for (transport, dial_hints) in [(true, false), (false, true)] {
        let tr = OccurrenceTransport {
            reticulum_x25519_pubkey: &[1; 32],
            reticulum_ed25519_pubkey: &[2; 32],
            app_name: "ciris",
            aspects: &aspects,
            transit_xwing_pubkey: None,
            onion_hop_xwing_pubkey: None,
        };
        let e = occurrence(
            &p.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &d.pen.iss,
                device_class: "phone",
                asserted_at_ms: 2_000,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: transport.then_some(tr),
                dial_hints: if dial_hints { &hints } else { &[] },
                head: &head.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect_err("a device add states no address");
        assert!(format!("{e:?}").contains(REASON), "{e:?}");
    }
}

async fn a_nodes_own_route_with_every_member_is_kept(dsn: &str) {
    let n = person(dsn, &["node"]).await;
    let store = n.engine.clone();
    put_ok(&store, &n.record).await;
    let head = RowId::of_statement(&n.record).unwrap();
    let st = n
        .engine
        .sign_draft(&node_route(&n, &head))
        .await
        .expect("node signs");
    let out = store
        .put_edition2_statement(&st, None)
        .await
        .expect("a node's own route is kept");
    println!("NODE ROUTE {out:?}");
    let (sid, row) = ids_of(&st).unwrap();
    let dir = store.federation_directory();
    assert!(
        !dir.edition2_voices(&row).await.unwrap().is_empty(),
        "the route is held"
    );
    let read = recheck(dir.as_ref(), &sid, &NothingConcluded, NOW_MS)
        .await
        .expect("the held route reads");
    assert!(matches!(read, Admitted::Kept { .. }), "{read:?}");
}

/// A node's route that arrives before its key record waits, then reads Kept
/// once the record lands: the same state as the record first.
async fn a_route_whose_identity_record_arrives_later_ends_as_if_it_came_first(dsn: &str) {
    // The record first.
    let n1 = person(dsn, &["node"]).await;
    put_ok(&n1.engine, &n1.record).await;
    let h1 = RowId::of_statement(&n1.record).unwrap();
    let r1 = n1.engine.sign_draft(&node_route(&n1, &h1)).await.unwrap();
    put_ok(&n1.engine, &r1).await;
    let (sid1, _) = ids_of(&r1).unwrap();
    let first = recheck(
        n1.engine.federation_directory().as_ref(),
        &sid1,
        &NothingConcluded,
        NOW_MS,
    )
    .await
    .expect("reads");

    // The route first, the record after.
    let n2 = person(dsn, &["node"]).await;
    let h2 = RowId::of_statement(&n2.record).unwrap();
    let r2 = n2.engine.sign_draft(&node_route(&n2, &h2)).await.unwrap();
    put_ok(&n2.engine, &r2).await;
    let (sid2, _) = ids_of(&r2).unwrap();
    let waiting = recheck(
        n2.engine.federation_directory().as_ref(),
        &sid2,
        &NothingConcluded,
        NOW_MS,
    )
    .await
    .expect("reads");
    assert!(
        matches!(waiting, Admitted::Held { .. }),
        "the route waits for its record: {waiting:?}"
    );
    put_ok(&n2.engine, &n2.record).await;
    let second = recheck(
        n2.engine.federation_directory().as_ref(),
        &sid2,
        &NothingConcluded,
        NOW_MS,
    )
    .await
    .expect("reads");
    assert!(
        matches!(first, Admitted::Kept { .. }) && matches!(second, Admitted::Kept { .. }),
        "record first {first:?}; record after {second:?}"
    );
}

/// A device row with an address whose person's record arrives later: the
/// door held it while the record was missing, and a stored statement is read
/// again without the door's check, so it stays the voice it was.
async fn a_device_row_held_before_its_record_stays_a_voice(dsn: &str) {
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    put_ok(&p.engine, &device_record(&d, &p).await).await;
    let (a, _) = signed_device_row(&p, &d, "transport_destination").await;
    let waits = p.engine.put_edition2_statement(&a, None).await;
    assert!(
        waits.is_ok(),
        "the row waits for its identity record: {waits:?}"
    );
    put_ok(&p.engine, &p.record).await;
    let (sid, _) = ids_of(&a).unwrap();
    let read = recheck(
        p.engine.federation_directory().as_ref(),
        &sid,
        &NothingConcluded,
        NOW_MS,
    )
    .await;
    assert!(
        read.is_ok(),
        "a stored statement is not refused again: {read:?}"
    );
}

/// A device row that carries an address and is stored without the door (as a
/// store written before the rule holds it) is still listed as the person's
/// device, and states no route.
async fn a_stored_device_row_with_an_address_is_still_listed(dsn: &str) {
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::federation::FederationDirectory;
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let store = p.engine.clone();
    put_ok(&store, &p.record).await;
    put_ok(&store, &device_record(&d, &p).await).await;
    let (by_p, by_d) = signed_device_row(&p, &d, "transport_destination").await;
    let dir = store.federation_directory();
    for st in [&by_p, &by_d] {
        let a = decode_statement(st).expect("decode");
        FederationDirectory::put_edition2_statement(dir.as_ref(), &a)
            .await
            .expect("stored below the door");
    }
    let live = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices_of");
    assert!(
        live.iter().any(|x| x.key == d.pen.iss),
        "the stored device is listed: {live:?}"
    );
    let directory = store
        .person_directory(&p.pen.iss)
        .await
        .expect("person_directory");
    assert!(
        directory.devices.iter().any(|x| x.device.key == d.pen.iss),
        "the stored device is in the directory: {:?}",
        directory.devices
    );
}

// ---- the list a contact is owed, and what of it still waits ------------------

struct Panics;
impl ciris_persist::ask::list_owed::OwedRule for Panics {
    fn owed(
        &self,
        _: &ciris_persist::ask::list_owed::OwedInput,
    ) -> ciris_persist::ask::list_owed::OwedAnswer {
        panic!("the rule is not asked");
    }
}

/// With no rule connected nothing is owed; and a peer that may receive none of
/// the person's rows never reaches the rule.
async fn no_rule_serves_nothing(dsn: &str) {
    use ciris_persist::ask::list_owed::{list_owed, NoRule};
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let c = person(dsn, &["user"]).await;
    let store = p.engine.clone();
    put_ok(&store, &p.record).await;
    put_ok(&store, &device_record(&d, &p).await).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let draft = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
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
    .expect("draft");
    let by_p = p.engine.sign_draft(&draft).await.expect("sign");
    let by_d = d
        .engine
        .sign_draft(&further_voice(&by_p, &d.pen).expect("voice"))
        .await
        .expect("sign");
    put_ok(&store, &by_p).await;
    put_ok(&store, &by_d).await;
    let dir = store.federation_directory();
    let none = list_owed(dir.as_ref(), &p.pen.iss, &c.pen.iss, &p.pen.iss, &NoRule)
        .await
        .expect("list_owed");
    assert!(none.owed.is_empty() && none.not_giveable.is_empty());
    // A row at `self` is no one's claim: the stranger reaches no rule.
    let none = list_owed(dir.as_ref(), &p.pen.iss, &c.pen.iss, &p.pen.iss, &Panics)
        .await
        .expect("list_owed");
    assert!(none.owed.is_empty());
    // A server that is not the person's own owes nothing.
    let none = list_owed(dir.as_ref(), &p.pen.iss, &c.pen.iss, &c.pen.iss, &Panics)
        .await
        .expect("list_owed");
    assert!(none.owed.is_empty());
}

/// A device row naming a record this node does not hold waits and lacks it;
/// an id the rule lists as never giveable is not reported as lacking.
async fn a_waiting_list_row_is_reported(dsn: &str) {
    use ciris_persist::ask::list_owed::list_waiting;
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let store = p.engine.clone();
    put_ok(&store, &p.record).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let missing = RowId([9; 32]);
    let draft = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[missing.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("draft");
    let by_p = p.engine.sign_draft(&draft).await.expect("sign");
    put_ok(&store, &by_p).await;
    let row = RowId::of_statement(&by_p).unwrap();
    let dir = store.federation_directory();
    let w = list_waiting(dir.as_ref(), &p.pen.iss, &[])
        .await
        .expect("list_waiting");
    assert!(w.waiting.contains(&row), "{w:?}");
    assert!(w.lacks.contains(&missing), "{w:?}");
    assert!(!w.is_complete());
    let w = list_waiting(dir.as_ref(), &p.pen.iss, &[missing])
        .await
        .expect("list_waiting");
    assert!(!w.lacks.contains(&missing), "{w:?}");
    assert_eq!(w.not_giveable, vec![missing]);
}

// ---- an agent's own route ----------------------------------------------------

/// A self route of an agent's key (the mesh once ran under the agent's key):
/// stored as it was, it is never given as a route; a node's identical row
/// is.
async fn a_stored_agent_route_is_never_given_as_a_route(dsn: &str) {
    use ciris_persist::ask::reads::{node_routes, node_routes_changed_since};
    use ciris_persist::ask::route_read::nodes_at;
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::federation::FederationDirectory;
    let agent = person(dsn, &["agent"]).await;
    let node = person(dsn, &["node"]).await;
    let store = agent.engine.clone();
    put_ok(&store, &agent.record).await;
    put_ok(&store, &node.record).await;
    let dir = store.federation_directory();
    let mut routes = Vec::new();
    for who in [&agent, &node] {
        let head = RowId::of_statement(&who.record).unwrap();
        let st = who
            .engine
            .sign_draft(&node_route(who, &head))
            .await
            .expect("signs");
        let a = decode_statement(&st).expect("decode");
        FederationDirectory::put_edition2_statement(dir.as_ref(), &a)
            .await
            .expect("stored below the door");
        routes.push(a.row_id);
    }
    let held = node_routes(dir.as_ref(), &node.pen.iss)
        .await
        .expect("reads");
    assert_eq!(held.len(), 1, "a node's route is given: {held:?}");
    let held = node_routes(dir.as_ref(), &agent.pen.iss)
        .await
        .expect("reads");
    assert!(held.is_empty(), "an agent's route is not given: {held:?}");
    let dest = ciris_verify_core::transport_binding::compute_destination_hash(
        "ciris",
        &["node".to_owned()],
        &[1; 32],
        &[2; 32],
    )
    .expect("hash");
    let at = nodes_at(dir.as_ref(), dest, 4_000_000_000_000, None)
        .await
        .expect("nodes_at");
    assert!(
        !at.in_force.iter().any(|h| h.node_key == agent.pen.iss),
        "the agent is no node at that address: {at:?}"
    );
    let feed = node_routes_changed_since(dir.as_ref(), None, 100)
        .await
        .expect("feed");
    assert!(
        !feed.changes.iter().any(|(id, _)| *id == routes[0]),
        "the agent's route is no route change: {:?}",
        feed.changes
    );
}

/// A batch a peer offers one statement at a time
/// (`Engine::apply_replicated_statement`, the replicated door): the agent's
/// route is refused with its reason and the other statements are applied.
async fn a_peers_agent_route_is_refused_and_the_rest_of_the_batch_applies(dsn: &str) {
    let agent = person(dsn, &["agent"]).await;
    let node = person(dsn, &["node"]).await;
    let other = person(dsn, &["node"]).await;
    let receiver = person(dsn, &["user"]).await;
    let store = receiver.engine.clone();
    let route = |who: &Person| {
        let head = RowId::of_statement(&who.record).unwrap();
        (who.engine.clone(), node_route(who, &head))
    };
    let mut batch: Vec<Vec<u8>> = vec![
        agent.record.clone(),
        node.record.clone(),
        other.record.clone(),
    ];
    for who in [&agent, &node, &other] {
        let (e, d) = route(who);
        batch.push(e.sign_draft(&d).await.expect("signs"));
    }
    let mut refused = Vec::new();
    let mut applied = 0;
    for st in &batch {
        let id = RowId::of_statement(st).unwrap();
        match store.apply_replicated_statement(st, &id.0).await {
            Ok(_) => applied += 1,
            Err(e) => refused.push((id, e)),
        }
    }
    assert_eq!(refused.len(), 1, "exactly the agent's route: {refused:?}");
    assert!(is_refusal(&refused[0].1), "{:?}", refused[0].1);
    assert_eq!(applied, batch.len() - 1, "the rest of the batch applied");
    let dir = store.federation_directory();
    assert!(dir.edition2_voices(&refused[0].0).await.unwrap().is_empty());
}

struct Capture(std::sync::Mutex<Vec<ciris_persist::ask::list_owed::OwedInput>>);
impl ciris_persist::ask::list_owed::OwedRule for Capture {
    fn owed(
        &self,
        i: &ciris_persist::ask::list_owed::OwedInput,
    ) -> ciris_persist::ask::list_owed::OwedAnswer {
        self.0.lock().unwrap().push(i.clone());
        ciris_persist::ask::list_owed::OwedAnswer::default()
    }
}

/// A contact that holds only a row the person's first key signed (a device
/// add addressed to it) has a claim: the first key is among the signers read.
async fn a_row_signed_by_the_first_key_gives_a_claim(dsn: &str) {
    use ciris_persist::ask::list_owed::list_owed;
    let p = person(dsn, &["user"]).await;
    let d = person(dsn, &["user"]).await;
    let c = person(dsn, &["user"]).await;
    let store = p.engine.clone();
    put_ok(&store, &p.record).await;
    put_ok(&store, &device_record(&d, &p).await).await;
    let head = RowId::of_statement(&p.record).unwrap();
    let draft = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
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
    .expect("an addressed device add");
    let by_p = p.engine.sign_draft(&draft).await.expect("sign");
    put_ok(&store, &by_p).await;
    let row = RowId::of_statement(&by_p).unwrap();
    let rule = Capture(std::sync::Mutex::new(Vec::new()));
    let dir = store.federation_directory();
    list_owed(dir.as_ref(), &p.pen.iss, &c.pen.iss, &p.pen.iss, &rule)
        .await
        .expect("list_owed");
    let seen = rule.0.lock().unwrap();
    assert_eq!(seen.len(), 1, "the rule is asked once: {seen:?}");
    assert!(
        seen[0].device_rows.contains(&(p.pen.iss.clone(), row)),
        "the first key's row is the claim: {:?}",
        seen[0]
    );
}

/// The device add of `d` under `p` at `at`, naming `cites`, signed by `p`.
async fn add(p: &Person, d: &Person, cites: &[[u8; 32]], to: Option<&str>, ms: u64) -> Vec<u8> {
    let head = RowId::of_statement(&p.record).unwrap();
    let draft = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: ms,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites,
            room_binding_xwing_pubkey: None,
            for_key_id: to,
            at: if to.is_some() {
                BindingScope::SelfScope
            } else {
                BindingScope::Federation
            },
        },
    )
    .expect("a device add");
    p.engine.sign_draft(&draft).await.expect("sign")
}

/// Of the persons whose list lacks a row, only the one that addressed a row
/// to this node is listed. A stranger's lack is not, and a stranger's rows
/// are not loaded to find that out (v63.4.0).
async fn only_a_person_that_chose_this_node_is_missing_here(dsn: &str) {
    use ciris_persist::ask::list_owed::lists_missing_here;
    let (p, d, c) = (
        person(dsn, &["user"]).await,
        person(dsn, &["user"]).await,
        person(dsn, &["user"]).await,
    );
    let store = p.engine.clone();
    let dir = store.federation_directory();
    put_ok(&store, &p.record).await;
    put_ok(&store, &device_record(&d, &p).await).await;
    // Public, and lacking a row: no claim yet.
    let lacked = RowId([9; 32]);
    put_ok(&store, &add(&p, &d, &[lacked.0], None, 2_000).await).await;
    let none = lists_missing_here(dir.as_ref(), &c.pen.iss).await.unwrap();
    assert!(none.is_empty(), "a public row chooses nobody: {none:?}");
    // Addressed to C: P is a person here.
    put_ok(&store, &add(&p, &d, &[], Some(&c.pen.iss), 3_000).await).await;
    let read = |what: &'static str| {
        let (dir, c) = (dir.clone(), c.pen.iss.clone());
        async move {
            ciris_persist::ask::rows::forget_kept_for_tests();
            let at = ciris_persist::ask::counters::counters().rows_read;
            let got = lists_missing_here(dir.as_ref(), &c).await.expect(what);
            let n = ciris_persist::ask::counters::counters().rows_read - at;
            (got, n)
        }
    };
    let (got, before) = read("alone").await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].person, p.pen.iss);
    assert_eq!(got[0].lacks, vec![lacked]);
    for i in 0..4u8 {
        let (s, e) = (person(dsn, &["user"]).await, person(dsn, &["user"]).await);
        put_ok(&store, &s.record).await;
        put_ok(&store, &device_record(&e, &s).await).await;
        put_ok(&store, &add(&s, &e, &[[0x40 + i; 32]], None, 2_000).await).await;
    }
    let (after, n) = read("with strangers").await;
    assert_eq!(after, got, "strangers change nothing");
    assert_eq!(n, before, "and none of their rows is loaded");
}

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

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(
    only_a_person_that_chose_this_node_is_missing,
    only_a_person_that_chose_this_node_is_missing_here
);
both!(
    a_device_row_with_each_transport_member_is_refused,
    a_device_row_with_any_transport_member_is_refused
);
both!(
    a_device_row_without_an_address_is_kept_case,
    a_device_row_without_an_address_is_kept
);
both!(
    the_producer_drafts_no_address_on_a_device_row_case,
    the_producer_drafts_no_address_on_a_device_row
);
both!(
    a_nodes_own_route_is_kept,
    a_nodes_own_route_with_every_member_is_kept
);
both!(
    a_route_with_a_late_record_ends_the_same,
    a_route_whose_identity_record_arrives_later_ends_as_if_it_came_first
);
both!(
    a_device_row_held_before_its_record_stays_a_voice_case,
    a_device_row_held_before_its_record_stays_a_voice
);
both!(
    a_stored_device_row_with_an_address_is_listed,
    a_stored_device_row_with_an_address_is_still_listed
);
both!(no_rule_serves_nothing_case, no_rule_serves_nothing);
both!(
    a_waiting_list_row_is_reported_case,
    a_waiting_list_row_is_reported
);
both!(
    a_stored_agent_route_is_not_a_route,
    a_stored_agent_route_is_never_given_as_a_route
);
both!(
    a_peers_agent_route_is_refused_the_batch_goes_on,
    a_peers_agent_route_is_refused_and_the_rest_of_the_batch_applies
);
both!(
    a_row_signed_by_the_first_key_is_a_claim,
    a_row_signed_by_the_first_key_gives_a_claim
);
