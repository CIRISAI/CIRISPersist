//! v62.0.5 — `submit_owner_binding` through an Engine whose key is not the
//! binding's `sub` NAMES what the row waits for: `waits_on_node_voice`, with
//! the `sub` as the detail. The node's own voice is due from the Engine whose
//! key is `sub` — in a split home the node engine, not the agent's.
//!
//! One store, two engines (the agent's and `try_split_node_engine`'s), the
//! owner a separate engine whose record the node's store holds. On sqlite,
//! and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! v63.12.0 (CC 2.6.1.4) — and the agent's own binding beside it, by its own leaf and with no
//! scope: its voice is due from the agent's engine.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::produce::{owner_binding_of_agent, BindingScope, Pen};
use ciris_persist::ask::seats::Reader;
use ciris_persist::federation::edition2::emit::draft_row;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::identity_ref_thumbprint;
use ciris_verify_core::namespace_match::family_id;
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
    let agent_ref = agent_sig.federation_id().await;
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

    // The agent's binding: a scope on it is refused, and nothing is kept.
    let pen = Pen {
        kid: identity_ref_thumbprint(&owner_ref).expect("an identity-ref"),
        iss: owner_ref.clone(),
    };
    let at = BindingScope::Federation;
    let draft = owner_binding_of_agent(&pen, &agent_ref, &at, now_ms()).expect("a draft");
    let Ok(Value::Map(mut members)) = cde::decode(&draft.payload) else {
        panic!("a payload is a map");
    };
    let scope = Value::Array(vec![Value::Text("infra:serve".into())]);
    members.push((Value::Text("scope".into()), scope));
    // shorter texts first, as the encoding wants them
    let name = |v: &Value| v.as_text().map(|t| (t.len(), t.to_owned()));
    members.sort_by_key(|(k, _)| name(k));
    let family = family_id("ownership:{relation}:{target_kind}:{version}");
    let (sub, members) = (agent_ref.as_str(), Value::Map(members));
    let with_scope = draft_row(&pen.kid, &pen.iss, sub, "delegates_to", &family, &members);
    let with_scope = with_scope.expect("a draft");
    let st = owner.sign_draft(&with_scope).await.expect("owner signs");
    let refused = agent.submit_owner_binding(&st).await;
    let why = refused.expect_err("an agent's binding carries no scope");
    assert!(why.to_string().contains("carries no scope"), "{why}");
    let dir = agent.federation_directory();
    let row = RowId::of_statement(&st).expect("a row");
    assert!(dir.edition2_voices(&row).await.unwrap().is_empty());

    // Without one it waits for the agent, whose engine gives its voice.
    let st = owner.sign_draft(&draft).await.expect("owner signs");
    let by_node = node.submit_owner_binding(&st).await.expect("kept");
    match &by_node {
        VoiceOutcome::Waiting { reason, detail, .. } => {
            assert_eq!(
                (reason.as_str(), detail),
                ("waits_on_node_voice", &agent_ref)
            );
        }
        other => panic!("expected Waiting, got {other:?}"),
    }
    let owner_now = || async {
        let read = owner_of(dir.as_ref(), &agent_ref, Reader::Everyone).await;
        read.expect("it is told").owner
    };
    assert_eq!(owner_now().await, None);
    let by_agent = agent.submit_owner_binding(&st).await.expect("kept");
    assert!(by_agent.is_seated(), "{by_agent:?}");
    assert_eq!(owner_now().await, Some(owner_ref));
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
