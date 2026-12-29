//! v63.4.0 (CC 3.2) -- an owner binding counts only in both voices, the
//! owner's and the node's. Held in one voice, either one, it is no binding in
//! force: no owner reading counts it and none waits on it.
//!
//! Each case puts a legitimate world and reads an answer; then puts ONE
//! statement signed by an unrelated key S with S's own `kid`, whose header
//! `iss` and payload `author` name another identity, prints what the door did
//! with it, and reads the answer again. A witness fails when the answer
//! changed. Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of as accord_owner_of;
use ciris_persist::ask::audience::owned_nodes;
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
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

/// Put the one foreign statement; print and return what the door did.
async fn put_foreign(label: &str, backend: &str, store: &Engine, st: &[u8]) {
    let out = store.put_edition2_statement(st, None).await;
    println!("DOOR [{backend}] {label}: {out:?}");
    assert!(out.is_ok(), "{label}: the door refused: {out:?}");
}

fn backend(dsn: &str) -> &'static str {
    if dsn.starts_with("sqlite") {
        "sqlite"
    } else {
        "postgres"
    }
}

type Readings = Vec<(&'static str, String)>;

/// Record, print and return a failure line for every reading that moved.
fn compare(label: &str, backend: &str, before: &Readings, after: &Readings) -> Option<String> {
    let mut moved = Vec::new();
    for (b, a) in before.iter().zip(after) {
        if b.1 != a.1 {
            moved.push(format!("{}: was {} now {}", b.0, b.1, a.1));
        }
    }
    if moved.is_empty() {
        println!("WITNESS [{backend}] {label}: answer UNCHANGED");
        None
    } else {
        println!(
            "WITNESS [{backend}] {label}: answer CHANGED\n  {}",
            moved.join("\n  ")
        );
        Some(format!("{label}: {}", moved.join("; ")))
    }
}

fn dbg<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e:?}"),
    }
}

fn finish(fails: Vec<String>) {
    assert!(
        fails.is_empty(),
        "a statement whose key is not of its iss changed an answer:\n{}",
        fails.join("\n")
    );
}

// ---------------------------------------------------------------- a: config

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

#[derive(Clone, Copy, Debug)]
enum HalfVoiced {
    /// S's own binding of N, S's voice alone.
    Stranger,
}

async fn e_case(dsn: &str, which: HalfVoiced) -> Option<String> {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    bind(&store, &o, &n).await;
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    println!("BEFORE e {which:?}: {before:?}");
    assert!(
        before[0].1.contains(&n.pen.iss),
        "the owner owns N: {before:?}"
    );
    let pen = match which {
        HalfVoiced::Stranger => s.pen.clone(),
    };
    let d = owner_binding(
        &pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        600,
    )
    .expect("binding");
    let st = sign(&s, &d).await;
    put_foreign(&format!("e {which:?}"), backend(dsn), &store, &st).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    compare(&format!("e {which:?}"), backend(dsn), &before, &after)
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

/// A stranger S's own one-voice binding of N: no reading moves.
async fn stranger(dsn: &str) {
    let f = e_case(dsn, HalfVoiced::Stranger).await;
    finish(f.into_iter().collect());
}

/// N's own voice on a binding to a NEW owner O2, whose voice is missing: O is
/// still the owner. O2's voice arrives: the binding concludes, and N has two.
async fn node_voiced_half(dsn: &str) {
    let o = person(dsn).await;
    let o2 = person(dsn).await;
    let n = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &o2, &n] {
        put(&store, &x.record).await;
    }
    bind(&store, &o, &n).await;
    let d = owner_binding(
        &o2.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        700,
    )
    .expect("binding");
    let first = sign(&o2, &d).await;
    let voice = sign(&n, &further_voice(&first, &n.pen).expect("voice")).await;
    // Only the node's voice is held.
    put(&store, &voice).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    println!("node voiced half: {after:?}");
    assert!(
        after[1].1.starts_with("ok") && after[1].1.contains(&o.pen.iss),
        "a binding in the node's voice alone changes nothing: {after:?}"
    );
    put(&store, &first).await;
    let both = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    assert_ne!(after[1].1, both[1].1, "both voices held: it is read");
}

/// The owner's legitimate binding still concludes, with a stranger's row held.
async fn owner_still_concludes(dsn: &str) {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    let d = owner_binding(
        &s.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        400,
    )
    .expect("binding");
    put(&store, &sign(&s, &d).await).await;
    bind(&store, &o, &n).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    assert!(
        after[0].1.contains(&n.pen.iss) && after[1].1.contains(&o.pen.iss),
        "the owner owns N, with the stranger's row held: {after:?}"
    );
}

/// N with NO concluded binding and a one-voice binding naming it: N has no
/// owner, nothing waits, and N's own root reader answers. The node's voice
/// arrives: the owner owns it.
async fn no_concluded_is_unowned(dsn: &str) {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n] {
        put(&store, &x.record).await;
    }
    let d = owner_binding(
        &o.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let first = sign(&o, &d).await;
    put(&store, &first).await;
    let dir = store.federation_directory();
    let read = accord_owner_of(
        dir.as_ref(),
        &n.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("one voice makes nothing wait");
    assert!(read.owner.is_none() && read.live.is_empty(), "{read:?}");
    store
        .node_root_reader()
        .await
        .expect("the node's own reader answers");
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    assert!(!after[0].1.contains(&n.pen.iss), "not owned: {after:?}");
    let voice = sign(&n, &further_voice(&first, &n.pen).expect("voice")).await;
    put(&store, &voice).await;
    let after = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    assert!(
        after[0].1.contains(&n.pen.iss) && after[1].1.contains(&o.pen.iss),
        "both voices held: owned: {after:?}"
    );
}

/// v63.9.0 -- a binding held in its author's voice alone, which the author then ends,
/// by a withdrawal or by the row that ends a public one. N has no owner still, the
/// author's other node is theirs still, and nothing waits, at any placement and
/// whichever of the two rows came first.
async fn a_half_that_is_ended(dsn: &str) {
    use ciris_persist::ask::produce::{
        claim_withdraw, revoke_owner_binding, GrantPlacement, KeyRevocation,
    };
    for at_self in [true, false] {
        for revoked in [false, true] {
            for end_first in [false, true] {
                if at_self && revoked {
                    continue;
                }
                let case = format!("at self {at_self}, revoked {revoked}, end first {end_first}");
                let (o, n, m) = (person(dsn).await, person(dsn).await, person(dsn).await);
                let store = n.engine.clone();
                for x in [&o, &n, &m] {
                    put(&store, &x.record).await;
                }
                bind(&store, &o, &m).await;
                let scope = if at_self {
                    BindingScope::SelfScope
                } else {
                    BindingScope::Federation
                };
                let what = ["infra:serve".to_owned()];
                let d = owner_binding(&o.pen, &n.pen.iss, &what, &scope, 500).expect("binding");
                let half = sign(&o, &d).await;
                let binding = RowId::of_statement(&half).expect("row");
                let end = if revoked {
                    revoke_owner_binding(
                        &o.pen,
                        &KeyRevocation {
                            revoked_key: &n.pen.iss,
                            revoked_after_ms: None,
                            placement: GrantPlacement::Federation,
                            cites: &[],
                            trusted_through: &[],
                            asserted_at_ms: 9_000,
                        },
                        &binding.0,
                    )
                } else {
                    claim_withdraw(&o.pen, &half, None, 9_000)
                };
                let end = sign(&o, &end.expect("the end")).await;
                let rows = if end_first {
                    [&end, &half]
                } else {
                    [&half, &end]
                };
                for st in rows {
                    put(&store, st).await;
                }
                let dir = store.federation_directory();
                let read = accord_owner_of(
                    dir.as_ref(),
                    &n.pen.iss,
                    ciris_persist::ask::seats::Reader::Everyone,
                )
                .await
                .unwrap_or_else(|e| panic!("{case}: nothing waits: {e:?}"));
                assert!(
                    read.owner.is_none() && read.live.is_empty(),
                    "{case}: {read:?}"
                );
                let of_o = owned_nodes(dir.as_ref(), &o.pen.iss).await;
                let of_o = of_o.unwrap_or_else(|e| panic!("{case}: O's nodes: {e:?}"));
                let nodes: Vec<&str> = of_o.iter().map(|x| x.node.as_str()).collect();
                assert_eq!(nodes, [m.pen.iss.as_str()], "{case}: O's other node");
            }
        }
    }
}

/// v63.4.0 (CC 2.4.1.1: a revocation signed by any key but the key itself, or
/// its owner under the binding, "revokes nothing: it concludes nothing"). A
/// stranger revokes N and O and names a row nobody holds. How N's key stands,
/// O's devices, and who owns N read as they did.
async fn a_strangers_revocation(dsn: &str) {
    use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation};
    use ciris_persist::ask::route_read::key_state_of;
    use ciris_persist::ask::seats::person_keys;
    let (o, n, s) = (person(dsn).await, person(dsn).await, person(dsn).await);
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    bind(&store, &o, &n).await;
    let dir = store.federation_directory();
    let dir = dir.as_ref();
    let before = owner_readings(&store, &o.pen.iss, &n.pen.iss).await;
    let keys = person_keys(dir, &o.pen.iss).await.expect("O's keys");
    for victim in [&n, &o] {
        assert!(matches!(
            key_state_of(dir, &victim.pen.iss, 10_000).await,
            Ok(ciris_persist::ask::reads::KeyState::Live)
        ));
        let d = revoke_owner_binding(
            &s.pen,
            &KeyRevocation {
                revoked_key: &victim.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: 9_000,
            },
            &fresh(),
        )
        .expect("draft");
        put_foreign("revocation", backend(dsn), &store, &sign(&s, &d).await).await;
        let after = key_state_of(dir, &victim.pen.iss, 10_000).await;
        assert!(
            matches!(after, Ok(ciris_persist::ask::reads::KeyState::Live)),
            "a stranger's row changes nothing: {after:?}"
        );
    }
    assert_eq!(before, owner_readings(&store, &o.pen.iss, &n.pen.iss).await);
    assert_eq!(
        keys,
        person_keys(dir, &o.pen.iss).await.expect("O's keys, still")
    );
}

both!(
    f_a_strangers_revocation_changes_no_reading,
    a_strangers_revocation
);
both!(
    d_a_node_with_one_voice_only_is_unowned,
    no_concluded_is_unowned
);
both!(a_half_voiced_binding_that_is_ended, a_half_that_is_ended);
both!(a_strangers_half_voiced_binding, stranger);
both!(b_a_node_voiced_half_changes_nothing, node_voiced_half);
both!(
    c_owner_binding_concludes_beside_a_stranger,
    owner_still_concludes
);
