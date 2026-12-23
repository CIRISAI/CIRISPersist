//! v63.4.0 -- `Engine::lists_missing_here`: whose device list this node lacks
//! a row of, and that strangers cost it nothing. Both backends.
//!
//! What is counted is `ask::counters` `rows_read`, one count for the whole
//! process, so this file holds nothing else and its cases take turns
//! (`cargo test` runs the tests of one file side by side).

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// One case at a time: the counter is the process's.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    let _alone = ALONE.lock().await;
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
