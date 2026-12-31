//! World #1 of the model-world harness: a node bound by the founder of a
//! public community room, read as CIRISEdge reads it (Edge's flow 1,
//! `store_port::persist::live_call`,
//! `persist_adapter_an_owner_reading_that_waits_is_a_wait_never_corrupt`).
//!
//! The expected answers are the Kernel model's (2026-12-18), not persist's
//! own. A binding's owner must be a person (in a private room, a member's live
//! room key), and the model drops a binding whose owner key is registered
//! `node` or `agent` (`seat.owner_qualifies`). No rule reads the binding's
//! community target or its `infra:serve` scope. So:
//!
//! | founder's key | binding at | may C receive the founder's room row? |
//! |---|---|---|
//! | `node` (Edge's shape) | the room | No |
//! | `node` | federation | No |
//! | a person's (`user`) | the room | Yes |
//! | a person's (`user`) | federation | Yes |
//!
//! Edge's own test had A typed `node` and expected Yes. Once the model
//! answered, Edge found that was a fixture error (CC: only a person's key owns
//! a key). With A a person's key, Edge's test passes on v63.2.0. So persist,
//! the model and Edge agree on every row of the table.
//!
//! In the `node` rows both founders are node keys, and such a founding
//! concludes nothing (CC 3.1.3.2 "A node at founding"): C is owed nothing
//! there on either ground. The table's No holds before and after persist
//! takes the Kernel release that reads the founding rule.
//!
//! The steps before the last are Edge's, and persist and the model agree on
//! them: with only C's voice of the binding held, and then with C's key record
//! too, C is owed nothing (a half-voiced binding binds no one).
//!
//! Left out of Edge's flow: C's route row (the audience reads no route row).
//!
//! v63.10.1 -- each step also asks how C stands in the room (`node_member`), as a call in it does:
//! through A where A placed the binding in the room, and through nobody by a plain announcement.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/verdict_log.rs"]
mod verdict_log;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::produce::{
    claim_withdraw, content_row, further_voice, owner_binding, BindingScope, ContentFacts,
    GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, node_member, row_concluded, NodeStanding};
use ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER;
use ciris_persist::federation::edition2::group::CommunityFounding;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::types::CommunityMember;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).expect("a clock after 1970")
}

/// A key on an engine of its own, with its key record (typed `ty`) signed.
struct Node {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn node(dsn: &str, ty: &str) -> Node {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "world-1").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("world-1-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("world-1".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    // The engine's own key record, as a node registers itself (the rows its
    // own drafts and voices name).
    engine
        .register_self_federation_key(ty, None, None)
        .await
        .expect("register");
    let dir = engine.federation_directory();
    let rec = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), "key:record", &iss)
        .await
        .expect("a read");
    assert_eq!(rec.len(), 1, "one key record");
    let record = dir
        .edition2_voices(&rec[0])
        .await
        .expect("voices")
        .into_iter()
        .next()
        .expect("the record's statement");
    Node {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// Every statement of row `row` held at `from`, put at `to`.
async fn copy(from: &Engine, to: &Engine, row: &RowId) {
    let voices = from
        .federation_directory()
        .edition2_voices(row)
        .await
        .expect("the row's voices");
    assert!(!voices.is_empty(), "{row:?} is held at the source");
    for st in voices {
        to.put_edition2_statement(&st, None)
            .await
            .expect("the copy is taken");
    }
}

#[derive(Clone, Copy, Debug)]
enum Founder {
    /// Edge's shape: the founder's own key is typed `node`.
    NodeKey,
    /// A person's key (`user`).
    PersonKey,
}

#[derive(Clone, Copy, Debug)]
enum At {
    /// `BindingScope::Community(room)`, Edge's shape.
    TheRoom,
    /// `BindingScope::Federation`: a plain announcement (CC 5.4.6).
    Federation,
}

/// The model's answer for the last step.
fn model_says(founder: Founder) -> bool {
    matches!(founder, Founder::PersonKey)
}

fn yes(r: &MayReceive) -> Option<bool> {
    match r {
        MayReceive::Yes => Some(true),
        MayReceive::No => Some(false),
        _ => None,
    }
}

/// Edge's flow over store A (`dsn`); B and C sign on engines of their own.
/// Returns one line per step that differs from the expected answer.
async fn world(dsn: &str, founder: Founder, at: At) -> Vec<String> {
    verdict_log::init();
    let mut wrong = Vec::new();
    let ty = match founder {
        Founder::NodeKey => "node",
        Founder::PersonKey => "user",
    };
    let a = node(dsn, ty).await;
    let b = node("sqlite::memory:", "node").await;
    let c = node("sqlite::memory:", "node").await;
    for e in [&a.engine, &b.engine] {
        for r in [&a.record, &b.record] {
            e.put_edition2_statement(r, None)
                .await
                .expect("a key record is held");
        }
    }
    // The founding: A founder, B a member; it lands when B's voice is held.
    let founded_at = chrono::Utc::now();
    let founded = a
        .engine
        .state_community_founding(CommunityFounding {
            name: "call room".into(),
            members: vec![
                CommunityMember {
                    key_id: a.pen.iss.clone(),
                    joined_at: founded_at,
                    role: Some(MEMBER_ROLE_FOUNDER.into()),
                },
                CommunityMember {
                    key_id: b.pen.iss.clone(),
                    joined_at: founded_at,
                    role: None,
                },
            ],
            founded_at,
            consensus_protocol: "majority".into(),
            policy_blob: None,
            charter_digest: String::new(),
        })
        .await
        .expect("the room is founded");
    // Held until B's voice lands (every listed member signs the founding).
    let f = match founded.outcome {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the founding is taken: {other:?}"),
    };
    copy(&a.engine, &b.engine, &f).await;
    b.engine
        .voice_held_row(&hex::encode(f.0), None)
        .await
        .expect("B voices the founding");
    copy(&b.engine, &a.engine, &f).await;
    let dir = a.engine.federation_directory();
    // A founding stands only where a founder whose signature counts is a
    // person (CC 3.1.3.2 "A node at founding", CC 3.2): with a person founder
    // it lands. A founding by node keys alone is admitted, concludes nothing
    // and seats nobody (Kernel 0.7.16, read from the keys' held records).
    let concluded = row_concluded(dir.as_ref(), &f).await;
    println!("world 1 {founder:?}/{at:?} the founding concluded at A: {concluded:?}");
    if matches!(founder, Founder::PersonKey) {
        assert!(
            matches!(concluded, Ok(true)),
            "{founder:?}/{at:?}: a person's founding lands at A: {concluded:?}"
        );
    } else {
        assert!(
            matches!(concluded, Ok(false)),
            "{founder:?}/{at:?}: a founding no person signed concludes nothing: {concluded:?}"
        );
    }
    let group = founded.group_id.clone();
    // A's room row M, public voice.
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &group,
        head: &f.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: now_ms(),
    };
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("hello".into()),
    )]);
    let blind = content_row(&a.pen, "chat:message:v1", &body, &facts).expect("a draft");
    let m_st = a.engine.sign_blind_draft(&blind).await.expect("signed");
    let put_m = a.engine.put_edition2_statement(&m_st, None).await;
    assert!(
        matches!(put_m, Ok(StatementOutcome::Row { .. })),
        "{founder:?}/{at:?}: A's room row is taken: {put_m:?}"
    );
    let m = RowId::of_statement(&m_st).expect("a row");
    // A binds C; C voices it.
    let scope = match at {
        At::TheRoom => BindingScope::Community(&group),
        At::Federation => BindingScope::Federation,
    };
    let binding = owner_binding(
        &a.pen,
        &c.pen.iss,
        &["infra:serve".to_owned()],
        &scope,
        now_ms(),
    )
    .expect("a binding");
    let by_owner = a.engine.sign_draft(&binding).await.expect("owner voice");
    let by_node = c
        .engine
        .sign_draft(&further_voice(&by_owner, &c.pen).expect("node voice draft"))
        .await
        .expect("node voice");
    let mut step = |name: &str, got: Result<MayReceive, _>, want: bool| {
        let got_yes = got.as_ref().ok().and_then(yes);
        println!("world 1 {founder:?}/{at:?} {name}: {got:?} (want {want})");
        if got_yes != Some(want) {
            wrong.push(format!(
                "{founder:?}/{at:?} {name}: got {got:?}, the model says {}",
                if want { "Yes" } else { "No" }
            ));
        }
    };
    // How C stands in the room: through A, by the binding, or not at all. A founding that concludes
    // nothing makes no room to stand in.
    let gid = group_id32(&group).expect("a group id");
    let stands = async |name: &str, through_a: bool| {
        if matches!(founder, Founder::NodeKey) {
            return;
        }
        let got = node_member(dir.as_ref(), &gid, c.pen.kid).await;
        let got = got.unwrap_or_else(|e| panic!("{at:?} {name}: {e}"));
        match &got {
            NodeStanding::Through { binding, .. } => {
                assert!(through_a, "{at:?} {name}: {got:?}");
                assert_eq!(*binding, RowId::of_statement(&by_owner).expect("a row"));
            }
            _ => {
                assert!(!through_a, "{at:?} {name}: {got:?}");
                assert_eq!(got, NodeStanding::NotMember, "{at:?} {name}");
            }
        }
    };
    // C's voice only: no proven voice, no binding.
    let _ = a.engine.put_edition2_statement(&by_node, None).await;
    step(
        "C's voice only",
        may_receive(dir.as_ref(), &m, &c.pen.iss).await,
        false,
    );
    stands("C's voice only", false).await;
    // C's key record: the node voice is proven, the owner's is missing.
    let _ = a.engine.put_edition2_statement(&c.record, None).await;
    step(
        "C's voice and key record",
        may_receive(dir.as_ref(), &m, &c.pen.iss).await,
        false,
    );
    stands("C's voice and key record", false).await;
    // The owner's voice: the binding is whole.
    let _ = a.engine.put_edition2_statement(&by_owner, None).await;
    step(
        "the whole binding",
        may_receive(dir.as_ref(), &m, &c.pen.iss).await,
        model_says(founder),
    );
    stands("the whole binding", matches!(at, At::TheRoom)).await;
    // The owner takes it back (CC 2.4.1.1: a row's author ends it), where it was placed.
    let back = claim_withdraw(&a.pen, &by_owner, None, now_ms()).expect("a withdrawal");
    let back = a.engine.sign_draft(&back).await.expect("signed");
    let kept = a.engine.put_edition2_statement(&back, None).await;
    assert!(matches!(kept, Ok(StatementOutcome::Row { .. })), "{kept:?}");
    step(
        "the binding taken back",
        may_receive(dir.as_ref(), &m, &c.pen.iss).await,
        false,
    );
    stands("the binding taken back", false).await;
    if std::env::var("WORLD_DUMP").as_deref() == Ok("1") {
        for (what, st) in [("founding", None), ("binding (owner's)", Some(&by_owner))] {
            let bytes = match st {
                Some(b) => b.clone(),
                None => dir
                    .edition2_voices(&f)
                    .await
                    .expect("voices")
                    .into_iter()
                    .next()
                    .expect("a voice"),
            };
            let row = ciris_persist::ask::rows::decode_statement(&bytes).expect("a row");
            println!(
                "DUMP {founder:?}/{at:?} {what}: family {} row_type {} iss {} sub {} author {:?} names {:?}\n  payload {:?}",
                row.family, row.row_type, row.iss, row.sub, row.author, row.names, row.payload
            );
        }
    }
    wrong
}

/// Every founder and binding shape, each on a store of its own.
async fn every_world(pg: bool) {
    let mut wrong = Vec::new();
    for founder in [Founder::NodeKey, Founder::PersonKey] {
        for at in [At::TheRoom, At::Federation] {
            #[cfg(feature = "postgres")]
            if pg {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                wrong.extend(world(&dsn, founder, at).await);
                fresh_pg::drop_pg(&base, &name).await;
                continue;
            }
            let _ = pg;
            wrong.extend(world("sqlite::memory:", founder, at).await);
        }
    }
    assert!(
        wrong.is_empty(),
        "differs from the model:\n{}",
        wrong.join("\n")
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
fn sqlite_a_node_bound_by_the_founder_is_owed_the_rooms_rows_as_the_model_says() {
    big(|| every_world(false));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_node_bound_by_the_founder_is_owed_the_rooms_rows_as_the_model_says() {
    big(|| every_world(true));
}
