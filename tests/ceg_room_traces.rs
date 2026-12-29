//! What the door for traces does with one that is placed in a room, on SQLite and on the new store
//! (`design/ceg-store/step2/ROOM-TRACES.md`, CIRISPersist#1389). It holds what **is**: today no such trace is taken.
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::ingest::{seal_trace_row, BatchSummary, IngestError, SealedTrace};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::{group::group_ref, identity_ref};
use ed25519_dalek::SigningKey;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(
    trace_id: &str,
    at: i64,
    kinds: &[Option<&str>],
    scope: (&str, Option<&str>),
) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let components = kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| {
            let mut data = serde_json::Map::new();
            data.insert("attempt_index".into(), i.into());
            data.insert("action_executed".into(), "speak".into());
            data.insert("benefit_exchanged".into(), true.into());
            if let Some(k) = kind {
                data.insert("run_kind".into(), (*k).into());
            }
            data.insert("requester_id".into(), "r".into());
            TraceComponent {
                component_type: ComponentType::Action,
                event_type: ReasoningEventType::ActionResult,
                timestamp: stamp(at).parse().expect("wire instant"),
                data,
                agent_id_hash: None,
            }
        })
        .collect();
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-run-kind".into()),
        agent_id_hash: "run-kind-agent".into(),
        started_at: stamp(at - 2000).parse().expect("wire instant"),
        completed_at: stamp(at).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components,
        deployment_profile: None,
        cohort_scope: scope.0.into(),
        cohort_target_id: scope.1.map(Into::into),
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

/// A node that holds the record of an agent, and the agent's hand.
struct Scene {
    engine: Engine,
    signer: Arc<LocalSigner>,
}

impl Scene {
    async fn new() -> Self {
        let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "ceg-traces").unwrap();
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x51; 32]),
            "ceg-traces".into(),
            Some(Arc::new(mldsa)),
            Some("ceg-traces".into()),
        ));
        let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:");
        let engine = engine.await.expect("engine");
        let key = composite_public_key(&signer).await.expect("key");
        let record = key_record_draft(&key, &["agent"], 0, None, None).expect("record");
        let record = engine.sign_draft(&record).await.expect("signed");
        let put = engine.put_edition2_statement(&record, None).await;
        put.expect("held");
        Self { engine, signer }
    }

    async fn sealed(&self, id: &str, scope: &str) -> Result<SealedTrace, IngestError> {
        let room = group_ref(&[9; 32]);
        let target = matches!(scope, "community" | "affiliations" | "family").then_some(&room[..]);
        let trace = trace_of(id, 1_500_000, &[Some("production")], (scope, target));
        let heads = ciris_persist::ask::seats::OwnerHeads::default();
        seal_trace_row(&self.signer, &trace, TraceLevel::Generic, &heads).await
    }

    async fn send(&self, traces: &[&SealedTrace]) -> Result<BatchSummary, IngestError> {
        let events: Vec<_> = traces
            .iter()
            .map(|t| {
                serde_json::json!({
                    "event_type": "complete_trace",
                    "trace_level": "generic",
                    "statement": BASE64.encode(&t.statement),
                    "trace_blob": BASE64.encode(&t.trace_blob),
                })
            })
            .collect();
        let batch = serde_json::json!({
            "events": events,
            "batch_timestamp": "1970-01-01T00:25:00+00:00",
            "consent_timestamp": "1970-01-01T00:00:00+00:00",
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
        });
        let batch = batch.to_string();
        self.engine
            .receive_and_persist(batch.as_bytes(), &NullScrubber)
            .await
    }

    async fn holds(&self, t: &SealedTrace) -> bool {
        let row = RowId::of_statement(&t.statement).unwrap();
        let voices = self
            .engine
            .federation_directory()
            .edition2_voices(&row)
            .await;
        !voices.unwrap().is_empty()
    }
}

/// What the door says of every trace in a room: who the writer writes for cannot be told, for the reading of a node's
/// owner (`owner_of`) was taken out and not put back. It is a fault of the store to the sender, who may send it again for
/// ever. **The trace's statement is held all the same.**
fn owner_is_not_read(said: Result<BatchSummary, IngestError>) {
    match said {
        Err(IngestError::Store(e)) => {
            let e = e.to_string();
            assert!(e.contains("owner_of is not carried"), "{e}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_trace_in_a_room_is_held_and_answered_with_an_error() {
    for scope in ["community", "affiliations"] {
        let s = Scene::new().await;
        let t = s.sealed("t-room", scope).await.expect("sealed");
        for _ in 0..2 {
            owner_is_not_read(s.send(&[&t]).await);
            assert!(s.holds(&t).await, "{scope}");
        }
    }
}

/// One trace in a room takes the rows of the whole batch with it.
#[tokio::test]
async fn a_trace_in_a_room_spoils_its_batch() {
    // the new store keeps no trace rows at all
    let kept = usize::from(!cfg!(feature = "ceg-under-test"));
    let s = Scene::new().await;
    let (public, room) = (
        s.sealed("t-public", "federation").await.expect("sealed"),
        s.sealed("t-room", "community").await.expect("sealed"),
    );
    owner_is_not_read(s.send(&[&public, &room]).await);
    assert!(s.holds(&public).await && s.holds(&room).await);
    // its row was not written: sent alone it is a new one
    let alone = s.send(&[&public]).await.expect("taken");
    assert_eq!(alone.trace_events_inserted, kept);
    let again = s.send(&[&public]).await.expect("taken");
    assert_eq!(again.trace_events_inserted, 0);
    assert_eq!(again.trace_events_conflicted, kept);
}

/// A trace for oneself or for a family is sealed, or it is no trace: with readable bytes none comes to the question of a
/// room.
#[tokio::test]
async fn a_readable_trace_of_ones_own_or_a_familys_is_not_made() {
    let s = Scene::new().await;
    for scope in ["self", "family"] {
        let no = s.sealed("t-own", scope).await.expect_err("refused");
        assert!(no.to_string().contains("trace_blob_seal_mismatch"), "{no}");
    }
}

/// The other door from which one of these reads could be reached is an error on both stores.
#[tokio::test]
async fn whose_nodes_are_a_persons_cannot_be_asked() {
    let s = Scene::new().await;
    let asked = s.engine.nodes_stewarded_by(&identity_ref(&[9; 32])).await;
    asked.expect_err("not carried");
}
