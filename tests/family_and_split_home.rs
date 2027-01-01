//! v62.0.3 — the family ceremony and the split home's node engine, through
//! the door and the seat lane (CIRISServer's `families.awaits_persist_family_scope`
//! and `node_key.split_engine_awaits_persist`).
//!
//! Every membership question is the rule crate's: `ask::seats` over
//! `ciris-kernel`'s seat lane. Persist builds the rows (`ask::produce`) and
//! asks; it decides no roster here.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, propose_member, Change,
    Founder, Founding, GroupKind, Pen, Proposal, RoomVoice,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, pending_of, rooms_of};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::seat::CommunityKind;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{Engine, EngineError};
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "family-split").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("family-split-{seed}"),
        Some(Arc::new(mldsa)),
        Some("family-split".into()),
    ))
}

async fn person(seed: u8) -> Person {
    let signer = signer(seed);
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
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

/// The signer of the store engine: it signs nothing under test.
fn signer_for_store() -> Arc<LocalSigner> {
    signer(0xEE)
}

/// 32 fresh bytes, so a run on a shared postgres database founds a group of
/// its own.
fn run_nonce() -> [u8; 32] {
    ciris_persist::federation::edition2::group_id::fresh_nonce().expect("nonce")
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// The row id the door kept a statement under (a row, a voice, or a held
/// counted voice); anything else fails the test.
fn kept(what: &str, o: &StatementOutcome) -> Digest32 {
    match o {
        StatementOutcome::Row { row_id, .. }
        | StatementOutcome::Voice { row_id, .. }
        | StatementOutcome::Pending { row_id, .. } => row_id.0,
        other => panic!("{what}: the door kept no row: {other:?}"),
    }
}

/// Two founders found a FAMILY (`GroupKind::Family`, majority); a
/// founder proposes a third person, who accepts; one founder's voice on the
/// counted widening is held, pending (`seats::pending_of`), and the second
/// voice seats the invitee. The invitation rows state `role: "member"`, as
/// CIRISServer's invite does (presented as no role, Kernel 2026-12-01). The
/// room is the crate's `CommunityKind::Family` and the caller admission keeps
/// it in the family set.
#[tokio::test(flavor = "multi_thread")]
async fn a_family_is_founded_widened_and_read_on_the_seat_lane() {
    a_family_is_founded_widened_and_read_on_the_seat_lane_on("sqlite::memory:").await;
}

/// The same on postgres (`CIRIS_PERSIST_TEST_PG_URL`; skipped when unset).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_family_is_founded_widened_and_read_on_the_seat_lane_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("a_family_is_founded_widened_and_read_on_the_seat_lane_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    a_family_is_founded_widened_and_read_on_the_seat_lane_on(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

async fn a_family_is_founded_widened_and_read_on_the_seat_lane_on(dsn: &str) {
    let a = person(0x41).await;
    let b = person(0x42).await;
    let c = person(0x43).await;
    // The store under test (sqlite or postgres); the persons sign.
    let store = Engine::with_signer_pre_genesis(signer_for_store(), dsn)
        .await
        .expect("store engine");
    let e = &store;
    for p in [&a, &b, &c] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("key record lands");
    }
    let dir = e.federation_directory();

    // 1. FOUND THE FAMILY: two voices of one row.
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: Some("founder".into()),
        })
        .collect();
    // No `duty_holders`: persist's payload table (the Constitution's
    // `group-roster` note) states it "on the first version of a community
    // only", so a family's founding carries none; Kernel's ADOPTING asks a
    // family's founders as the `founder` entry, and its minted family rows
    // carry one. Under `majority` the body is the members and the entry is
    // not read; a `founder_only` family waits on that ruling.
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "household",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &run_nonce(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found a family");
    let g_a = sign(&a, &founded.draft).await;
    let g_b = sign(&b, &further_voice(&g_a, &b.pen).expect("voice")).await;
    let o = e
        .put_edition2_statement(&g_a, None)
        .await
        .expect("founding A");
    let founding = kept("founding A", &o);
    let o = e
        .put_edition2_statement(&g_b, None)
        .await
        .expect("founding B");
    assert_eq!(kept("founding B", &o), founding, "one founding row");
    let gid = group_id32(&founded.group).expect("a group id");
    let cr = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("the family");
    assert_eq!(cr.kind(), Some(CommunityKind::Family), "the crate's kind");
    let mut founders_keys = vec![a.pen.iss.clone(), b.pen.iss.clone()];
    founders_keys.sort();
    assert_eq!(
        cr.roster().iter().cloned().collect::<Vec<_>>(),
        founders_keys,
        "the founders are the roster"
    );

    // 2. PROPOSE C; C ACCEPTS.
    let prop = propose_member(
        &a.pen,
        &c.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &founded.group,
            head: &founding,
            role: Some("member"),
            asserted_at_ms: 2000,
            expires_at_ms: 2000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("propose");
    let o = e
        .put_edition2_statement(&sign(&a, &prop).await, None)
        .await
        .expect("proposal");
    let proposal = kept("proposal", &o);
    let acc = accept_invitation(
        &c.pen,
        GroupKind::Family,
        &founded.group,
        &proposal,
        Some("member"),
        &RoomVoice::Public,
        &[],
        3000,
    )
    .expect("accept");
    let o = e
        .put_edition2_statement(&sign(&c, &acc).await, None)
        .await
        .expect("acceptance");
    let acceptance = kept("acceptance", &o);

    // 3. THE COUNTED WIDENING: A's voice is held, pending; B's seats C.
    let wd = counted_widening(
        &a.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Family,
            group: &founded.group,
            member: &c.pen.iss,
            head: &founding,
            further_heads: &[],
            effective_at_ms: 4000,
            asserted_at_ms: 4000,
            voice: RoomVoice::Public,
        },
        &acceptance,
        Some("member"),
        4000,
    )
    .expect("widening");
    let wd_a = sign(&a, &wd).await;
    let o = e
        .put_edition2_statement(&wd_a, None)
        .await
        .expect("widening A");
    let widening = kept("widening A", &o);
    let pending = pending_of(dir.as_ref(), &gid).await.expect("pending");
    assert!(
        pending
            .iter()
            .any(|p| p.row.0 == widening && p.leaf == "widening"),
        "one voice of two: the widening is pending: {pending:?}"
    );
    let cr = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("the family");
    assert!(!cr.roster().contains(&c.pen.iss), "not seated on one voice");
    let wd_b = sign(&b, &further_voice(&wd_a, &b.pen).expect("voice")).await;
    e.put_edition2_statement(&wd_b, None)
        .await
        .expect("widening B");
    let cr = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("the family");
    assert!(
        cr.roster().contains(&c.pen.iss),
        "seated: {:?}",
        cr.roster()
    );
    assert!(
        pending_of(dir.as_ref(), &gid)
            .await
            .expect("pending")
            .iter()
            .all(|p| p.row.0 != widening),
        "concluded: no longer pending"
    );

    // 4. THE READS: C's rooms and admission name the family as a family.
    let rooms = rooms_of(dir.as_ref(), &c.pen.iss).await.expect("rooms");
    assert!(
        rooms
            .rooms
            .iter()
            .any(|r| r.group == gid && r.kind == Some(CommunityKind::Family)),
        "{:?} / {:?}",
        rooms.rooms,
        rooms.undecided
    );
    let adm = ciris_persist::scope::build_caller_admission(e, &c.pen.iss)
        .await
        .expect("admission");
    assert!(
        adm.family_key_ids.contains(&founded.group),
        "C's family set: {adm:?}"
    );
    assert!(
        !adm.community_key_ids.contains(&founded.group),
        "never in the community set: {adm:?}"
    );
}

/// The split home's node engine (`Engine::try_split_node_engine`). The engine
/// signs as the AGENT and its backend's node key is the agent's; the shared
/// constructor refuses the node key on that handle (`node_key_conflict`,
/// which is why CIRISServer's split home refused). The split constructor
/// hands the node seat to the node key: the node engine signs as the node,
/// the backend's node key is the node's, the agent engine still signs as the
/// agent. A third key is refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_split_home_node_engine_takes_the_node_seat_from_the_agent() {
    the_split_home_node_engine_takes_the_node_seat_from_the_agent_on("sqlite::memory:").await;
}

/// The same on postgres (`CIRIS_PERSIST_TEST_PG_URL`; skipped when unset).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn the_split_home_node_engine_takes_the_node_seat_from_the_agent_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the_split_home_node_engine_takes_the_node_seat_from_the_agent_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    the_split_home_node_engine_takes_the_node_seat_from_the_agent_on(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

async fn the_split_home_node_engine_takes_the_node_seat_from_the_agent_on(dsn: &str) {
    let agent = person(0x51).await;
    let node = signer(0x52);
    let node_ref = node.federation_id().await;
    // The agent's engine over the store under test.
    let agent_engine = Engine::with_signer_pre_genesis(signer(0x51), dsn)
        .await
        .expect("agent engine");
    let e = &agent_engine;
    let dir = e.federation_directory();
    assert_eq!(
        dir.node_key_id().as_deref(),
        Some(agent.pen.iss.as_str()),
        "the agent engine told its backend its own key"
    );
    // v62.0.5 — `LocalSignerHardwareAdapter` is crate-private (the last public
    // route to a bare classical sign): a plain keyring signer stands in.
    let mut classical = ciris_keyring::Ed25519SoftwareSigner::new("split-node");
    classical.import_key(&[0x52u8; 32]).expect("import_key");
    let refused = Engine::try_from_shared_with_local(
        e.backend().clone(),
        Arc::new(classical),
        Some(node.clone()),
    );
    assert!(
        matches!(refused, Err(EngineError::NodeKeyConflict { .. })),
        "the shared constructor refuses a second key on the handle"
    );
    let node_engine = e
        .try_split_node_engine(node.clone())
        .expect("the split node engine");
    assert_eq!(
        node_engine.local_derived_key_id().await.unwrap(),
        node_ref,
        "it signs as the node"
    );
    assert_eq!(
        dir.node_key_id().as_deref(),
        Some(node_ref.as_str()),
        "the backend's node key is the node's"
    );
    assert_eq!(
        e.local_derived_key_id().await.unwrap(),
        agent.pen.iss,
        "the agent engine still signs as the agent"
    );
    e.try_split_node_engine(node.clone())
        .expect("the node's own key on the handle is no conflict");
    let refused = e.try_split_node_engine(signer(0x53));
    assert!(
        matches!(refused, Err(EngineError::NodeKeyConflict { .. })),
        "a third key never takes the seat from the node"
    );
    assert_eq!(dir.node_key_id().as_deref(), Some(node_ref.as_str()));
}
