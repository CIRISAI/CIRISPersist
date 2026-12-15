//! v63.1.0 -- the first key of a rotation chain, read through the served
//! path (the Kernel's `key_end::first_key` over the key lane and the self
//! roster of `Presented::read_keys`, the inputs `successor` takes).
//!
//! (a) A key stored through Persist's real producers (a person's own record, a
//! device's record issued by the person) is its own first key.
//! (b) A rotation, built from Persist's key-record payload, a `refs.target`
//! naming the old key's record, and the old key's co-signed voice
//! (`further_voice`, the `predecessor_key` second signer): stored, then read
//! back served, `first_key(new)` is the old key. Persist writes no rotation
//! producer; the key's owner does.
//!
//! Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::ask::seats::presented_over;
use ciris_persist::federation::edition2::emit::{
    key_record_draft, key_record_statement_draft, refs_target, self_key_record_payload,
    with_member, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::key_end;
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
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "seated-voice").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("seated-voice-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("seated-voice".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|err| panic!("panicked-detail put: {err:?}"));
    RowId::of_statement(st).expect("row id")
}

/// `first_key(key)` over the key lane and self roster read for `rows`/`keys`.
async fn first_key(
    store: &Engine,
    rows: Vec<RowId>,
    keys: Vec<String>,
    key: &str,
) -> Option<String> {
    let dir = store.federation_directory();
    let p = presented_over(dir.as_ref(), rows, keys)
        .await
        .expect("presented");
    p.read_keys(|kr| key_end::first_key(kr.c, &key.to_owned(), None, &kr.roster))
}

/// (a) Keys stored through the real producers are their own first key.
async fn an_unrotated_key_is_its_own_first_key(dsn: &str) {
    let store = person(dsn, "node").await;
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    for st in [&store.record, &a.record, &b.record] {
        put(&store.engine, st).await;
    }
    for p in [&a, &b] {
        let row = RowId::of_statement(&p.record).expect("id");
        let got = first_key(
            &store.engine,
            vec![row],
            vec![p.pen.iss.clone()],
            &p.pen.iss,
        )
        .await;
        assert_eq!(
            got.as_deref(),
            Some(p.pen.iss.as_str()),
            "its own first key"
        );
    }
}

/// (b) A co-signed rotation: `first_key(new)` is the old key.
async fn a_cosigned_rotation_descends_to_the_old_key(dsn: &str) {
    let store = person(dsn, "node").await;
    let old = person(dsn, "user").await;
    let new = person(dsn, "user").await;
    put(&store.engine, &store.record).await;
    let old_row = put(&store.engine, &old.record).await;
    // The new key's record, naming the old key's record as its `refs.target`.
    let payload = self_key_record_payload(&new.key, &["user"], 1_000, None, None).expect("payload");
    let payload = with_member(payload, "refs", refs_target(&old_row.0)).expect("refs");
    let draft: Draft = key_record_statement_draft(&new.key, &payload).expect("rotation draft");
    let by_new = new.engine.sign_draft(&draft).await.expect("new signs");
    // The old key co-signs it (`predecessor_key`).
    let by_old = old
        .engine
        .sign_draft(&further_voice(&by_new, &old.pen).expect("voice"))
        .await
        .expect("old signs");
    let rot = RowId::of_statement(&by_new).expect("row id");
    let r_new = store.engine.put_edition2_statement(&by_new, None).await;
    let r_old = store.engine.put_edition2_statement(&by_old, None).await;
    assert!(
        r_new.is_ok() && r_old.is_ok(),
        "panicked-detail door: new key's record {r_new:?}; old key's co-sign {r_old:?}"
    );
    let got = first_key(
        &store.engine,
        vec![rot, old_row],
        vec![new.pen.iss.clone(), old.pen.iss.clone()],
        &new.pen.iss,
    )
    .await;
    assert_eq!(
        got.as_deref(),
        Some(old.pen.iss.as_str()),
        "panicked-detail the rotation descends to the old key: {got:?}"
    );
    // The old key is still its own first key.
    let got = first_key(
        &store.engine,
        vec![rot, old_row],
        vec![new.pen.iss.clone(), old.pen.iss.clone()],
        &old.pen.iss,
    )
    .await;
    assert_eq!(got.as_deref(), Some(old.pen.iss.as_str()));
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

both!(unrotated_first_key, an_unrotated_key_is_its_own_first_key);
both!(
    cosigned_rotation,
    a_cosigned_rotation_descends_to_the_old_key
);
