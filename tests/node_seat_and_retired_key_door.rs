//! v62.0.5 — the node seat belongs to the NODE key, and the JSON key door is
//! retired by name.
//!
//! **Seat.** One store, two engines: the agent engine (key "agent") and the
//! split node engine (`try_split_node_engine`). The agent engine registering
//! "agent" a second time used to overwrite the backend's node seat with the
//! agent key (`register_self_federation_key` set it unconditionally),
//! silently handing it back from the node. The seat is what
//! `ingest`'s run_kind=mock refusal reads (`is_canonical_effective(seat)`),
//! fountain admission, and the rotation-on-removal counter, so it moves only
//! when the registration's identity set includes "node".
//!
//! **Retired door.** `Engine::register_federation_key` answers
//! `Unsupported { method: "register_federation_key" }` (as the Python arm
//! does) before the directory is asked, and writes nothing.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::federation::{Error, SignedKeyRecord};
use ciris_persist::signing::LocalSigner;
use ciris_persist::{Engine, EngineError};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let pq_id = format!("node-seat-mldsa-{seed}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("node-seat-{seed}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ))
}

async fn seat_after_every_step(dsn: &str) {
    let agent_sig = signer(0x61);
    let node_sig = signer(0x62);
    let agent_ref = agent_sig.federation_id().await;
    let node_ref = node_sig.federation_id().await;
    let agent = Engine::with_signer_pre_genesis(agent_sig.clone(), dsn)
        .await
        .expect("agent engine");
    let seat = |e: &Engine| e.federation_directory().node_key_id();
    assert_eq!(
        seat(&agent).as_deref(),
        Some(agent_ref.as_str()),
        "0: built"
    );

    agent
        .register_self_federation_key("agent", None, None)
        .await
        .expect("1: agent registers agent");
    assert_eq!(seat(&agent).as_deref(), Some(agent_ref.as_str()), "1");

    let node = agent
        .try_split_node_engine(node_sig.clone())
        .expect("2: the split node engine");
    assert_eq!(
        seat(&agent).as_deref(),
        Some(node_ref.as_str()),
        "2: the node takes the seat"
    );

    // 3: the agent registers "agent" AGAIN. Not refused, and the seat STAYS
    // the node's (it used to move back to the agent).
    agent
        .register_self_federation_key("agent", None, None)
        .await
        .expect("3: a restart's re-registration succeeds");
    assert_eq!(
        seat(&agent).as_deref(),
        Some(node_ref.as_str()),
        "3: an agent registration never moves the node seat"
    );

    // 4: the node registers "node": the seat is the node's.
    node.register_self_federation_key("node", None, None)
        .await
        .expect("4: node registers node");
    assert_eq!(seat(&agent).as_deref(), Some(node_ref.as_str()), "4");

    // 5: the agent again.
    agent
        .register_self_federation_key("agent", None, None)
        .await
        .expect("5");
    assert_eq!(seat(&agent).as_deref(), Some(node_ref.as_str()), "5");

    // 6: the split constructor again is no conflict.
    agent
        .try_split_node_engine(node_sig.clone())
        .expect("6: the node's own key on the handle");
    assert_eq!(seat(&agent).as_deref(), Some(node_ref.as_str()), "6");

    // 7: a shared constructor for the agent key still refuses.
    // `LocalSignerHardwareAdapter` is crate-private (v62.0.5): a plain
    // keyring signer stands in; the seat is decided by the local signer.
    let mut classical = ciris_keyring::Ed25519SoftwareSigner::new("node-seat-shared");
    classical.import_key(&[0x53u8; 32]).expect("import_key");
    let refused = Engine::try_from_shared_with_local(
        agent.backend().clone(),
        Arc::new(classical),
        Some(agent_sig.clone()),
    );
    assert!(
        matches!(refused, Err(EngineError::NodeKeyConflict { .. })),
        "7: node_key_conflict from the shared constructor"
    );
    assert_eq!(seat(&agent).as_deref(), Some(node_ref.as_str()), "7");
}

fn dummy_record() -> SignedKeyRecord {
    let record = serde_json::from_value(serde_json::json!({
        "key_id": "ciris:key:retired-door",
        "pubkey_ed25519_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "algorithm": "hybrid",
        "identity_type": "agent",
        "identity_ref": "ciris:key:retired-door",
        "valid_from": "2026-01-01T00:00:00Z",
        "registration_envelope": {},
        "original_content_hash": "00",
        "scrub_signature_classical": "AA==",
        "scrub_key_id": "ciris:key:retired-door",
        "scrub_timestamp": "2026-01-01T00:00:00Z",
        "persist_row_hash": "00",
    }))
    .expect("a KeyRecord");
    SignedKeyRecord { record }
}

async fn retired_door(dsn: &str) {
    let e = Engine::with_signer_pre_genesis(signer(0x63), dsn)
        .await
        .expect("engine");
    let err = e
        .register_federation_key(dummy_record())
        .await
        .expect_err("the JSON key door is retired");
    assert!(
        matches!(
            err,
            Error::Unsupported {
                method: "register_federation_key"
            }
        ),
        "named: {err:?}"
    );
    assert_eq!(
        e.federation_directory()
            .lookup_public_key("ciris:key:retired-door")
            .await
            .unwrap(),
        None,
        "nothing was written"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_node_seat_stays_with_the_node() {
    seat_after_every_step("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_register_federation_key_is_retired_by_name() {
    retired_door("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_node_seat_stays_with_the_node() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    seat_after_every_step(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
    eprintln!("node_seat postgres: RAN");
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_register_federation_key_is_retired_by_name() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    retired_door(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
