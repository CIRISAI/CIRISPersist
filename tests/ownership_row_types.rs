//! The ownership family takes the row types its registry names: a binding is a
//! `delegates_to`; a `supersedes` or a `scores` in that family is refused at
//! the door. Runs on sqlite; postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{owner_binding, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{
    draft_row, family_of_statement, key_record_draft, Draft,
};
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ownership-types").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ownership-types-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ownership-types".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn other_row_types_are_refused(dsn: &str) {
    let owner = person(dsn).await;
    let node = person(dsn).await;
    let store = node.engine.clone();
    for p in [&owner, &node] {
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("a key record");
    }
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let binding = owner.engine.sign_draft(&d).await.expect("sign");
    let (family, _) = family_of_statement(&binding).expect("family");
    let id =
        ciris_persist::federation::edition2::names::RowId::of_statement(&binding).expect("row id");
    let payload = ciris_persist::federation::edition2::emit::with_member(
        ciris_verify_core::cde::decode(&d.payload).expect("payload"),
        "refs",
        ciris_persist::federation::edition2::emit::refs_target(&id.0),
    )
    .expect("payload with refs.target");
    // Controls, printed: the binding's own type with and without the target.
    let plain = ciris_verify_core::cde::decode(&d.payload).expect("payload");
    for (label, pl) in [("with target", &payload), ("as drafted", &plain)] {
        let d = draft_row(
            &owner.pen.kid,
            &owner.pen.iss,
            &node.pen.iss,
            "delegates_to",
            &family,
            pl,
        )
        .expect("draft");
        let st = owner.engine.sign_draft(&d).await.expect("sign");
        let out = store.put_edition2_statement(&st, None).await;
        println!("delegates_to {label}: {:?}", out.as_ref().map(|_| ()));
    }
    // `scores` as drafted for the binding (no `refs.target`, which the family
    // refuses for any row type): the row type alone is what differs. A
    // `supersedes` states `refs.target` and so is refused there.
    for (row_type, pl) in [("supersedes", &payload), ("scores", &plain)] {
        let d = draft_row(
            &owner.pen.kid,
            &owner.pen.iss,
            &node.pen.iss,
            row_type,
            &family,
            pl,
        )
        .expect("draft");
        let st = owner.engine.sign_draft(&d).await.expect("sign");
        let out = store.put_edition2_statement(&st, None).await;
        println!(
            "{row_type} in the ownership family: {:?}",
            out.as_ref().map(|_| ())
        );
        assert!(
            out.is_err(),
            "{row_type} in the ownership family is refused"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_other_row_types_in_the_ownership_family_are_refused() {
    other_row_types_are_refused("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_other_row_types_in_the_ownership_family_are_refused() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    other_row_types_are_refused(&dsn).await;
}
