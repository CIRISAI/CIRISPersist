//! v62.0.5 — `register_self_federation_key` refuses to re-type a key that
//! already stands as another identity set (`key_record_identity_type_change`).
//!
//! Before the refusal, a held "agent" key asked to register as "node" signed
//! and admitted a SECOND own record; the two disagree, so
//! `ask::admit::identity_types_of` read None and every row the key signs was
//! Held. CIRISServer's split home (the folded agent's engine key is "agent";
//! the node mints its own key) depends on that mistake failing loudly.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::admit::identity_types_of;
use ciris_persist::ask::rows::rows_about_in_family;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let pq_id = format!("type-change-mldsa-{seed}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("type-change-{seed}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ))
}

async fn run(dsn: &str) {
    let s = signer(61);
    let eng = Engine::with_signer(s.clone(), dsn).await.expect("engine");
    let iref = s.federation_id().await;
    let d = eng.federation_directory();

    assert_eq!(
        eng.register_self_federation_key("agent", None, None)
            .await
            .expect("agent registration"),
        iref
    );
    // A restart with the same set re-registers nothing and succeeds.
    eng.register_self_federation_key("agent", None, None)
        .await
        .expect("restart");

    let err = eng
        .register_self_federation_key("node", None, None)
        .await
        .expect_err("re-typing an agent key as node must refuse");
    let text = err.to_string();
    assert!(
        text.contains("key_record_identity_type_change"),
        "named refusal, got: {text}"
    );
    assert!(
        matches!(err, ciris_persist::federation::Error::InvalidArgument(_)),
        "InvalidArgument, got: {err:?}"
    );

    // Nothing was signed: one own record, and the key still reads "agent".
    let rows = rows_about_in_family(d.as_ref(), "key:record", &iref)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "no second record");
    assert_eq!(
        identity_types_of(d.as_ref(), &iref).await.unwrap(),
        Some(vec!["agent".to_string()])
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_agent_key_is_not_re_typed_as_node() {
    run("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_agent_key_is_not_re_typed_as_node() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
