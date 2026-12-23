//! v63.4.0 (V317) -- a statement once proven a voice of its issuer is not
//! proven again after a start.
//!
//! The proof verifies a composite signature and gathers the key records
//! behind it; run for every row after each start it kept a phone busy for
//! minutes. It is written down beside the store. What is counted here is
//! `ask::counters` `proofs_run`; a start is a process that kept nothing
//! (`rows::forget_kept_for_tests`). Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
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

fn proofs_run() -> u64 {
    ciris_persist::ask::counters::counters().proofs_run
}

/// The reading each step makes: O's nodes.
async fn owned(e: &Engine, o: &Person) -> usize {
    owned_nodes(e.federation_directory().as_ref(), &o.pen.iss.clone())
        .await
        .expect("read")
        .len()
}

/// One case at a time: the counter is the process's.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn proofs_are_kept(dsn: &str) {
    let _alone = ALONE.lock().await;
    use ciris_persist::ask::rows::forget_kept_for_tests;
    use ciris_persist::ask::voice_gate::PROOF_RULES;
    let (o, n) = (person(dsn).await, person(dsn).await);
    let e = n.engine.clone();
    let rec = put(&e, &o.record).await;
    put(&e, &n.record).await;
    bind(&e, &o, &n).await;
    let dir = e.federation_directory();

    // Whether a key record is a withheld file is answered by its family.
    forget_kept_for_tests();
    let at = proofs_run();
    assert_eq!(
        ciris_persist::ask::takedown::withheld_row(dir.as_ref(), &rec)
            .await
            .expect("read"),
        None
    );
    assert_eq!(proofs_run(), at, "no voice is proven to ask that");

    assert_eq!(owned(&e, &o).await, 1);
    assert!(proofs_run() > at, "the first reading proves the voices");
    let kept = dir.voice_proofs(PROOF_RULES).await.expect("proofs");
    assert!(
        kept.len() >= 4,
        "two records and both voices: {}",
        kept.len()
    );

    // A start: the same answer, and nothing is proven again.
    forget_kept_for_tests();
    let at = proofs_run();
    assert_eq!(owned(&e, &o).await, 1);
    assert_eq!(proofs_run(), at, "proven before the start");

    // A stranger's statement under O's name is no voice, and is not kept.
    let s = person(dsn).await;
    put(&e, &s.record).await;
    let forged = Pen {
        kid: s.pen.kid,
        iss: o.pen.iss.clone(),
    };
    let d = owner_binding(
        &forged,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        900,
    )
    .expect("draft");
    let st = sign(&s, &d).await;
    let row = RowId::of_statement(&st).expect("row");
    let _ = e.put_edition2_statement(&st, None).await;
    assert_eq!(owned(&e, &o).await, 1);
    let kept = dir.voice_proofs(PROOF_RULES).await.expect("proofs");
    let held = ciris_persist::ask::voice_gate::why(dir.as_ref(), &row)
        .await
        .expect("read");
    for (id, reading) in &held {
        assert!(!kept.contains(id), "not written: {reading:?}");
    }

    // Another set of rules proves every voice again.
    dir.note_voice_proofs(&kept, "other-rules")
        .await
        .expect("note");
    assert!(dir
        .voice_proofs(PROOF_RULES)
        .await
        .expect("read")
        .is_empty());
    forget_kept_for_tests();
    let at = proofs_run();
    assert_eq!(owned(&e, &o).await, 1);
    assert!(proofs_run() > at, "proven under the present rules");
}

both!(a_proof_outlives_a_start, proofs_are_kept);
