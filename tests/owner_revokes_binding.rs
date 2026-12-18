//! Kernel 0.6.25 (CIRISKernel#114; CC 2.4.1.1 "Who may revoke a key") -- the
//! owner's revocation of an owned key ends the owner-binding it names in
//! `refs.head`, and that binding only: the owner reads none; a stranger's
//! revocation ends nothing; a later binding stands. Both backends; postgres
//! runs on a database of its own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of as accord_owner_of;
use ciris_persist::ask::audience::owned_nodes;
use ciris_persist::ask::produce::{
    further_voice, owner_binding, revoke_owner_binding, BindingScope, GrantPlacement,
    KeyRevocation, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "voice-issuer").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("voice-issuer-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("voice-issuer".into()),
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

type Readings = Vec<(&'static str, String)>;

fn dbg<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e:?}"),
    }
}

/// The owner's binding of `node` at federation scope, both voices.
async fn bind(e: &Engine, owner: &Person, node: &Person) -> RowId {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    put(e, &n).await
}

async fn owner_readings(e: &Engine, owner: &str, node: &str) -> Readings {
    let dir = e.federation_directory();
    let dir = dir.as_ref();
    vec![
        (
            "owned_nodes of the owner",
            dbg(owned_nodes(dir, &owner.to_owned()).await),
        ),
        (
            "owner_of the node",
            dbg(accord_owner_of(dir, node, ciris_persist::ask::seats::Reader::Everyone).await),
        ),
    ]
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

async fn revoke(revoker: &Person, node: &Person, binding: &RowId, at: u64) -> Vec<u8> {
    let d = revoke_owner_binding(
        &revoker.pen,
        &KeyRevocation {
            revoked_key: &node.pen.iss,
            revoked_after_ms: Some(at),
            placement: GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: at,
        },
        &binding.0,
    )
    .expect("the owner's revocation drafts");
    sign(revoker, &d).await
}

async fn world(dsn: &str) -> (Person, Person, Person, Engine, RowId) {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    let binding = bind(&store, &o, &n).await;
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    assert!(
        before[0].1.contains(&n.pen.iss) && before[1].1.contains(&o.pen.iss),
        "the owner owns N: {before:?}"
    );
    (o, n, s, store, binding)
}

/// `nodes_of` of the owner reading with the keys that hold no node left out:
/// the reading lists every key its rows name or are signed by (a stranger's
/// revocation names S, who holds none); what moves it is a node held.
async fn held_nodes(e: &Engine, node: &str) -> String {
    let dir = e.federation_directory();
    let r = accord_owner_of(
        dir.as_ref(),
        node,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("reads");
    let held: std::collections::BTreeMap<_, _> =
        r.nodes_of.iter().filter(|(_, v)| !v.is_empty()).collect();
    format!("{held:?}")
}

/// The readings up to the keys met: the owner and the live bindings.
fn core(r: &Readings) -> Vec<String> {
    r.iter()
        .map(|(_, v)| v.split("nodes_of").next().unwrap_or(v).to_owned())
        .collect()
}

/// The owner's revocation ends the binding: the owner reads none, and a
/// stranger's revocation of the same binding does nothing.
async fn owner_revokes(dsn: &str) {
    let (o, n, s, store, binding) = world(dsn).await;
    // A stranger's revocation naming the binding: no reading moves.
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    let held_before = held_nodes(&store, &n.pen.iss).await;
    put(&store, &revoke(&s, &n, &binding, 800).await).await;
    assert_eq!(
        held_before,
        held_nodes(&store, &n.pen.iss).await,
        "a stranger's revocation changes no node an owner holds"
    );
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    // `nodes_of` lists every key the reading met (S, with no nodes): the
    // owner and the live bindings are what a revocation moves.
    assert_eq!(
        core(&before),
        core(&after),
        "a stranger's revocation ends nothing"
    );
    // The owner's does.
    put(&store, &revoke(&o, &n, &binding, 810).await).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    println!("after the owner's revocation: {after:?}");
    assert!(
        !after[0].1.contains(&n.pen.iss),
        "the owner owns nothing now: {after:?}"
    );
    assert!(
        core(&after)[1].starts_with("ok") && core(&after)[1].contains("owner: None"),
        "N reads unowned: {after:?}"
    );
}

/// A binding made after the revocation stands, and N itself is not revoked:
/// the new owner reads, and N's own statements still conclude.
async fn later_binding_stands(dsn: &str) {
    let (o, n, _s, store, binding) = world(dsn).await;
    put(&store, &revoke(&o, &n, &binding, 800).await).await;
    let o2 = person(dsn).await;
    put(&store, &o2.record).await;
    let d = owner_binding(
        &o2.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        900,
    )
    .expect("binding");
    let first = sign(&o2, &d).await;
    let voice = sign(&n, &further_voice(&first, &n.pen).expect("voice")).await;
    put(&store, &first).await;
    put(&store, &voice).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    println!("after a later binding: {after:?}");
    assert!(
        after[1].1.contains(&o2.pen.iss),
        "the later binding stands (N is live, owned by O2): {after:?}"
    );
    assert!(
        !after[0].1.contains(&n.pen.iss),
        "the first owner owns nothing: {after:?}"
    );
}

both!(owner_revocation_ends_the_binding, owner_revokes);
both!(
    a_later_binding_stands_and_the_node_is_live,
    later_binding_stands
);
