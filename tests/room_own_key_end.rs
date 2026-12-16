//! v63.2.0 -- a room reads a seated agent's key end through the kernel's
//! `key_end::revoked_at`: a revocation the kernel does not conclude (one
//! signed by a key with no authority over the key) leaves the room decided,
//! and the key's own revocation ends the key, so the room is not read as
//! decided. Reached through `ask::seats::concluded_room`. On sqlite, and on
//! postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, propose_member, revoke_key,
    Change, Founder, Founding, GrantPlacement, GroupKind, KeyRevocation, Pen, Proposal, RoomVoice,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: [u8; 32], dsn: &str, ty: &str, from: u64) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "own-key-end").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("own-key-end-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("own-key-end".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], from, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

fn row_of(st: &[u8]) -> Digest32 {
    ciris_persist::federation::edition2::names::RowId::of_statement(st)
        .expect("row")
        .0
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    match e.put_edition2_statement(st, None).await.expect("door") {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::KeyPlane { row_id, .. } => row_id,
        other => panic!("the door did not admit the row: {other:?}"),
    }
}

fn seed(b: u8) -> [u8; 32] {
    let mut s = [b; 32];
    s[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    s
}

/// A revocation of `key` signed by `by`, held by `store`.
async fn revoke(store: &Engine, by: &Person, key: &str, at: u64) -> RowId {
    let rev = revoke_key(
        &by.pen,
        &KeyRevocation {
            revoked_key: key,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            trusted_through: &[],
            asserted_at_ms: at,
        },
    )
    .expect("revocation draft");
    put(store, &sign(by, &rev).await).await
}

async fn run(dsn: &str) {
    let at = now_ms() - 120_000;
    let a = person(seed(0xA1), dsn, "user", 0).await;
    let b = person(seed(0xB2), dsn, "user", 0).await;
    let d = person(seed(0xD4), dsn, "user", 0).await;
    let stranger = person(seed(0xE5), dsn, "user", 0).await;
    // The agent's record runs from before the room, its end the longest a
    // record may run.
    let agent = person(seed(0xC3), dsn, "agent", at - 5_000).await;
    let e = &a.engine;
    for p in [&a, &b, &d, &stranger, &agent] {
        put(e, &p.record).await;
    }
    let founders = [&a, &b, &d].map(|p| Founder {
        key: p.pen.iss.clone(),
        role: None,
    });
    let nonce: [u8; 32] = *uuid::Uuid::new_v4()
        .as_bytes()
        .repeat(2)
        .first_chunk()
        .unwrap();
    let room = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "own-key-end",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: at,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let f_a = sign(&a, &room.draft).await;
    let f_b = sign(&b, &further_voice(&f_a, &b.pen).unwrap()).await;
    let f_d = sign(&d, &further_voice(&f_a, &d.pen).unwrap()).await;
    for st in [&f_a, &f_b, &f_d] {
        put(e, st).await;
    }
    let head = row_of(&f_a);
    // Seat the agent: proposal (A), acceptance (the agent), widening (A and B).
    let prop = sign(
        &a,
        &propose_member(
            &a.pen,
            &agent.pen.iss,
            &Proposal {
                kind: GroupKind::Community,
                group: &room.group,
                head: &head,
                role: None,
                asserted_at_ms: at + 1000,
                expires_at_ms: at + 86_400_000,
                voice: RoomVoice::Public,
            },
        )
        .unwrap(),
    )
    .await;
    let acc = sign(
        &agent,
        &accept_invitation(
            &agent.pen,
            GroupKind::Community,
            &room.group,
            &row_of(&prop),
            None,
            &RoomVoice::Public,
            at + 2000,
        )
        .unwrap(),
    )
    .await;
    let agent_iss = agent.pen.iss.clone();
    let wd_a = sign(
        &a,
        &counted_widening(
            &a.pen,
            &Change {
                kind: GroupKind::Community,
                group: &room.group,
                member: &agent_iss,
                head: &head,
                effective_at_ms: at + 3000,
                asserted_at_ms: at + 3000,
                voice: RoomVoice::Public,
            },
            &row_of(&acc),
            None,
            at + 3000,
        )
        .unwrap(),
    )
    .await;
    let wd_b = sign(&b, &further_voice(&wd_a, &b.pen).unwrap()).await;
    for st in [&prop, &acc, &wd_a, &wd_b] {
        put(e, st).await;
    }
    let dir = e.federation_directory();
    let gid = group_id32(&room.group).expect("group id");

    let seated = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("a room that seats a live agent is decided");
    assert!(seated.roster().contains(&agent_iss), "the agent is seated");

    // A revocation of the agent's key by a key with no authority over it is
    // not concluded: the room stays decided.
    revoke(e, &stranger, &agent_iss, at + 4000).await;
    let still = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("a revocation the kernel does not conclude leaves the room decided");
    assert!(still.roster().contains(&agent_iss));

    // The agent's own revocation ends the key: the room is not read as decided.
    let own = revoke(e, &agent, &agent_iss, at + 5000).await;
    match concluded_room(dir.as_ref(), &gid).await {
        Err(AskError::UndecidedAt { row, .. }) => {
            assert_eq!(row, own, "the room names the revocation that ended the key");
        }
        other => panic!(
            "assert a seated key that ended is not a decided room: {:?}",
            other.map(|r| r.roster().clone())
        ),
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_seated_keys_end_is_the_kernels_revoked_at() {
    run("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_seated_keys_end_is_the_kernels_revoked_at() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn).await;
}
