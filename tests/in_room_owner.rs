//! v63.5.0 -- a node that sits in a private room keeps its owner. The room key
//! of a member owns the node IN that room (a second owner binding of the node,
//! signed by the room key). It is no rival of the person's own binding: no
//! reading of the node's owner outside the room changes by it, and none of them
//! names it. Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use std::collections::BTreeSet;
use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::age_guard::MinorAnnouncement;
use ciris_persist::ask::consent::community_trust_refs;
use ciris_persist::ask::moderation::{
    refusals_in_force, refuse_peer, refused_at, RefusedAt, RefusedPeer,
};
use ciris_persist::ask::produce::{
    age_self_declared, further_voice, key_record, owner_binding, BindingScope, GroupKind,
    KeyRecord, Pen, RoomKeyFacts,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "in-room").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("in-room-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("in-room".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let d: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record");
    let record = engine.sign_draft(&d).await.expect("sign");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row")
}

/// `by` owns `node` at `at`, both voices put at `store`.
async fn bind(store: &Engine, by: &Person, node: &Person, at: &BindingScope<'_>, ms: u64) -> RowId {
    let d = owner_binding(&by.pen, &node.pen.iss, &["infra:serve".to_owned()], at, ms)
        .expect("binding");
    let half = by.engine.sign_draft(&d).await.expect("sign");
    let voice = further_voice(&half, &node.pen).expect("voice");
    put(store, &half).await;
    put(store, &node.engine.sign_draft(&voice).await.expect("sign")).await
}

/// A fresh room key of a private room owns `node` there, as a host makes it.
async fn enters_a_room(store: &Engine, node: &Person, ms: u64) -> RowId {
    let ra = person("sqlite::memory:", "user").await;
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &[7; 32],
    );
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &group,
        &ra.pen.kid,
        &ra.pen.iss,
        &[5; 32],
    )
    .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &ra.key,
        identity_types: &["user"],
        asserted_at_ms: 900,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    put(store, &ra.engine.sign_draft(&rec).await.expect("sign")).await;
    bind(store, &ra, node, &BindingScope::Community(&group), ms).await
}

async fn body(dsn: &str) {
    // Node N of owner O; X, whom O refuses, owns node NX.
    let n = person(dsn, "node").await;
    let o = person("sqlite::memory:", "user").await;
    let x = person("sqlite::memory:", "user").await;
    let nx = person("sqlite::memory:", "node").await;
    let y = person("sqlite::memory:", "user").await;
    let ny = person("sqlite::memory:", "node").await;
    let e = &n.engine;
    for p in [&n, &o, &x, &nx, &y, &ny] {
        put(e, &p.record).await;
    }
    let public = bind(e, &o, &n, &BindingScope::Federation, 1_000).await;
    bind(e, &x, &nx, &BindingScope::Federation, 1_000).await;
    bind(e, &y, &ny, &BindingScope::Federation, 1_000).await;
    let refusal = refuse_peer(
        &o.pen,
        &RefusedPeer {
            node: &n.pen.iss,
            peer: &x.pen.iss,
            head: Some(&public.0),
            asserted_at_ms: 1_500,
        },
    )
    .expect("refusal");
    put(e, &o.engine.sign_draft(&refusal).await.expect("sign")).await;
    // Y is refused by the NODE itself, and owns node NY.
    let refusal = refuse_peer(
        &n.pen,
        &RefusedPeer {
            node: &n.pen.iss,
            peer: &y.pen.iss,
            head: None,
            asserted_at_ms: 1_500,
        },
    )
    .expect("refusal");
    put(e, &n.engine.sign_draft(&refusal).await.expect("sign")).await;
    let d = age_self_declared(&o.pen, "16_17", 1_600, None).expect("age");
    put(e, &o.engine.sign_draft(&d).await.expect("sign")).await;
    let dir = e.federation_directory();

    let read = |when: &'static str| {
        let dir = dir.clone();
        let (n, o, x, nx, y, ny) = (&n, &o, &x, &nx, &y, &ny);
        async move {
            let mut wrong: Vec<String> = Vec::new();
            let mut is = |what: &str, ok: bool, got: String| {
                println!("{when}: {what}: {got}");
                if !ok {
                    wrong.push(format!("{when}: {what}: {got}"));
                }
            };
            let h = e.trace_owner_heads(&n.pen.iss).await;
            is(
                "what a trace names",
                h.as_ref()
                    .is_ok_and(|h| h.head == Some(public) && h.further_heads.is_empty()),
                format!("{h:?}"),
            );
            let r = community_trust_refs(dir.as_ref(), &o.pen.iss, &n.pen.iss).await;
            is(
                "the binding a consent names",
                r.as_ref().is_ok_and(|r| r.head == Some(public)),
                format!("{r:?}"),
            );
            let r = refusals_in_force(dir.as_ref(), &n.pen.iss).await;
            is(
                "who is refused",
                r.as_ref().is_ok_and(|r| {
                    r.standing.keys().cloned().collect::<BTreeSet<_>>()
                        == BTreeSet::from([x.pen.iss.clone(), y.pen.iss.clone()])
                }),
                format!("{:?}", r.map(|r| r.standing)),
            );
            let r = refused_at(dir.as_ref(), &n.pen.iss, &nx.pen.iss).await;
            is(
                "a row of X's node",
                matches!(r, Ok(RefusedAt::Refused { .. })),
                format!("{r:?}"),
            );
            let r = refused_at(dir.as_ref(), &n.pen.iss, &ny.pen.iss).await;
            is(
                "a row of Y's node",
                matches!(r, Ok(RefusedAt::Refused { .. })),
                format!("{r:?}"),
            );
            let m = e.minor_announcements().await;
            is(
                "the announcement to take back",
                m.as_ref().is_ok_and(|m| {
                    *m == vec![MinorAnnouncement::NeedsPrivateBinding { binding: public }]
                }),
                format!("{m:?}"),
            );
            wrong
        }
    };
    let mut wrong = read("before any room").await;
    enters_a_room(e, &nx, 2_000).await;
    enters_a_room(e, &ny, 2_000).await;
    wrong.extend(read("their nodes are in private rooms").await);
    enters_a_room(e, &n, 2_000).await;
    wrong.extend(read("both are in private rooms").await);
    assert!(wrong.is_empty(), "{wrong:#?}");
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

both!(a_node_in_a_private_room_keeps_its_owner, body);
