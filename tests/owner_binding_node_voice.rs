//! v62.0.5 — `submit_owner_binding` through an Engine whose key is not the
//! binding's `sub` NAMES what the row waits for: `waits_on_node_voice`, with
//! the `sub` as the detail. The node's own voice is due from the Engine whose
//! key is `sub` — in a split home the node engine, not the agent's.
//!
//! One store, two engines (the agent's and `try_split_node_engine`'s), the
//! owner a separate engine whose record the node's store holds. On sqlite,
//! and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref_thumbprint;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let pq_id = format!("node-voice-mldsa-{seed}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("node-voice-{seed}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).expect("clock")
}

async fn split_home(dsn: &str) {
    // The owner: a separate engine, its record a `user` row.
    let owner_sig = signer(0x71);
    let owner_ref = owner_sig.federation_id().await;
    let owner = Engine::with_signer(owner_sig, "sqlite::memory:")
        .await
        .expect("owner engine");
    owner
        .register_self_federation_key("user", None, None)
        .await
        .expect("owner registers user");

    // The split home: the agent engine and the node engine on one store.
    let agent_sig = signer(0x61);
    let node_sig = signer(0x62);
    let node_ref = node_sig.federation_id().await;
    let agent = Engine::with_signer_pre_genesis(agent_sig, dsn)
        .await
        .expect("agent engine");
    agent
        .register_self_federation_key("agent", None, None)
        .await
        .expect("agent registers agent");
    let node = agent.try_split_node_engine(node_sig).expect("node engine");
    node.register_self_federation_key("node", None, None)
        .await
        .expect("node registers node");

    // The node's store holds the owner's record (the binding is checked
    // against the key it holds for the signer).
    let r_owner = {
        let ids = ciris_persist::ask::rows::rows_about_in_family(
            owner.federation_directory().as_ref(),
            "key:record",
            &owner_ref,
        )
        .await
        .unwrap();
        ids[0]
    };
    for st in owner
        .federation_directory()
        .edition2_voices(&r_owner)
        .await
        .unwrap()
    {
        agent.put_edition2_statement(&st, None).await.unwrap();
    }

    let draft = node
        .owner_binding_draft(
            &node_ref,
            &["infra:serve".to_owned()],
            &owner_ref,
            &hex::encode(identity_ref_thumbprint(&owner_ref).expect("an identity-ref")),
            &ciris_persist::ask::produce::BindingScope::Federation,
            None,
            now_ms(),
        )
        .await
        .expect("owner_binding_draft");
    let st = owner.sign_draft(&draft).await.expect("owner signs");

    // The agent's Engine is not the binding's node: it names the wait.
    let first = agent
        .submit_owner_binding(&st)
        .await
        .expect("submit through the agent engine");
    match &first {
        VoiceOutcome::Waiting { reason, detail, .. } => {
            assert_eq!(reason, "waits_on_node_voice", "the wait is named");
            assert_eq!(detail, &node_ref, "the detail is the sub");
        }
        other => panic!("expected Waiting, got {other:?}"),
    }
    assert!(!first.is_seated(), "nothing seated");

    // The node's own Engine adds its voice: the same statement seats.
    let second = node
        .submit_owner_binding(&st)
        .await
        .expect("submit through the node engine");
    assert!(second.is_seated(), "the node's voice seats it: {second:?}");
    assert_eq!(second.row_id(), first.row_id(), "the same row");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_engine_that_is_not_the_node_names_the_missing_voice() {
    split_home("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_engine_that_is_not_the_node_names_the_missing_voice() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    split_home(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
    eprintln!("owner_binding_node_voice postgres: RAN");
}
