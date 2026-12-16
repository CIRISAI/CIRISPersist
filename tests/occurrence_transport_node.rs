//! Only a node carries a transport binding (CC 3.3.6.2).
//!
//! The transport members are `transport_destination`, `transit_xwing_pubkey`,
//! `onion_hop_xwing_pubkey`, `onion_relay` and `dial_hints`. An
//! `identity:occurrence` carries any of them only where the `identity_type` set
//! of its `identity_key_id` contains `node`; any other occurrence that carries
//! one is refused at admission, `occurrence_transport_not_node`. A row whose
//! identity record is not held yet waits, and ends in the same state whichever
//! arrives first.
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

/// A device row with an address whose person's record arrives later is
/// refused in either order: at the door when the record is held, at the
/// reading when it lands after.
async fn a_device_row_whose_identity_record_arrives_later_is_refused_the_same(dsn: &str) {
    // The record first: refused at the door.
    let p1 = person(dsn, &["user"]).await;
    let d1 = person(dsn, &["user"]).await;
    put_ok(&p1.engine, &p1.record).await;
    put_ok(&p1.engine, &device_record(&d1, &p1).await).await;
    let (a1, _) = signed_device_row(&p1, &d1, "transport_destination").await;
    let e1 = p1
        .engine
        .put_edition2_statement(&a1, None)
        .await
        .expect_err("refused at the door");
    assert!(is_refusal(&e1), "{e1:?}");

    // The row first: it waits, then the record lands and the reading refuses.
    let p2 = person(dsn, &["user"]).await;
    let d2 = person(dsn, &["user"]).await;
    put_ok(&p2.engine, &device_record(&d2, &p2).await).await;
    let (a2, _) = signed_device_row(&p2, &d2, "transport_destination").await;
    let waits = p2.engine.put_edition2_statement(&a2, None).await;
    assert!(
        waits.is_ok(),
        "the row waits for its identity record: {waits:?}"
    );
    put_ok(&p2.engine, &p2.record).await;
    let (sid2, _) = ids_of(&a2).unwrap();
    let e2 = recheck(
        p2.engine.federation_directory().as_ref(),
        &sid2,
        &NothingConcluded,
        NOW_MS,
    )
    .await
    .expect_err("refused when the record lands");
    assert!(is_refusal(&e2), "{e2:?}");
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
    a_device_row_with_a_late_record_is_refused_the_same,
    a_device_row_whose_identity_record_arrives_later_is_refused_the_same
);
