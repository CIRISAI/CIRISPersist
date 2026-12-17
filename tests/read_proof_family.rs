//! v63.0.0 -- the read proof of a late-proven voice runs the family checks the
//! door runs at arrival. A voice whose key is not yet held is stored held; when
//! its key record lands it is proven by signature and kid-of-iss, and must
//! also be in the family's role, or it is no voice of the row. Both backends.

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

fn dbg<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e:?}"),
    }
}

fn backend(dsn: &str) -> &'static str {
    if dsn.starts_with("sqlite") {
        "sqlite"
    } else {
        "postgres"
    }
}

async fn reading(e: &Engine, o: &Person, n: &Person) -> (String, String) {
    let dir = e.federation_directory();
    (
        dbg(owned_nodes(dir.as_ref(), &o.pen.iss.clone()).await),
        dbg(accord_owner_of(
            dir.as_ref(),
            &n.pen.iss,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await),
    )
}

async fn late_proven_voice_out_of_role(dsn: &str) {
    use ciris_persist::ask::rows::{load_row, Loaded};
    let o = person(dsn).await;
    let n = person(dsn).await;
    let x = person(dsn).await;
    let store = n.engine.clone();
    for p in [&o, &n] {
        put(&store, &p.record).await;
    }
    let d = owner_binding(
        &o.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let by_o = sign(&o, &d).await;
    let id = put(&store, &by_o).await;
    let dir = store.federation_directory();
    let voices_of = |r: &ciris_persist::present::PRow| -> Vec<String> {
        r.voices.iter().map(|v| v.key.clone()).collect()
    };
    let alone = match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::Row(r) => (voices_of(&r), r.seat.cosigners.clone()),
        other => {
            // O's voice alone does not present (N's voice is missing); the
            // node's voice completes it.
            println!("alone [{}]: {other:?}", backend(dsn));
            (vec![], vec![])
        }
    };
    let by_n = sign(&n, &further_voice(&by_o, &n.pen).expect("voice")).await;
    put(&store, &by_n).await;
    let (voices0, cos0) = match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::Row(r) => (voices_of(&r), r.seat.cosigners.clone()),
        other => panic!("the binding with O's and N's voices presents: {other:?}"),
    };
    let _ = alone;
    let read0 = reading(&store, &o, &n).await;
    assert!(read0.0.contains(&n.pen.iss), "O owns N: {read0:?}");

    // X's voice (iss = X, X not in the role), BEFORE X's key record is held.
    let by_x = sign(&x, &further_voice(&by_o, &x.pen).expect("voice")).await;
    store
        .put_edition2_statement(&by_x, None)
        .await
        .expect("held, not refused");
    // Then X's key record.
    put(&store, &x.record).await;

    match load_row(dir.as_ref(), &id).await.expect("load") {
        Loaded::Row(r) => {
            println!(
                "[{}] voices {:?} cosigners {:?}",
                backend(dsn),
                voices_of(&r),
                r.seat.cosigners
            );
            assert!(
                r.voices.iter().all(|v| v.key != x.pen.iss),
                "X is not a voice of the row: {:?}",
                voices_of(&r)
            );
            assert!(
                !r.seat.cosigners.contains(&x.pen.iss),
                "X is not a cosigner: {:?}",
                r.seat.cosigners
            );
            assert_eq!(voices_of(&r), voices0, "the voices are as before");
            assert_eq!(r.seat.cosigners, cos0, "the cosigners are as before");
        }
        other => panic!("the binding still presents: {other:?}"),
    }
    assert_eq!(
        reading(&store, &o, &n).await,
        read0,
        "the readings are as before"
    );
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

#[test]
fn sqlite_a_late_proven_voice_out_of_role_is_no_voice() {
    big(|| late_proven_voice_out_of_role("sqlite::memory:"));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_late_proven_voice_out_of_role_is_no_voice() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        late_proven_voice_out_of_role(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}
