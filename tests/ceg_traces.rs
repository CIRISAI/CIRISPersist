//! What the trace doors of the engine do on the CEG store, which keeps no trace rows (CIRISPersist#1389, `KEYS.md`,
//! section 5d). The same on SQLite, beside it.
#![cfg(all(feature = "ceg", feature = "scrub", feature = "test-anchor"))]

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::ingest::{seal_trace_row, IngestError};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(trace_id: &str, at: i64, kinds: &[Option<&str>]) -> serde_json::Value {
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
        cohort_scope: "federation".into(),
        cohort_target_id: None,
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

/// Offer one trace of the agent's own to each door. What each door said, and whether the trace's statement is held.
async fn offer(address: &str) -> (Result<usize, IngestError>, bool, Result<usize, IngestError>) {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "ceg-traces").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x51; 32]),
        "ceg-traces".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-traces".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), address)
        .await
        .expect("engine");
    let key = composite_public_key(&signer).await.expect("key");
    let record = key_record_draft(&key, &["agent"], 0, None, None).expect("record");
    let record = engine.sign_draft(&record).await.expect("signed");
    engine
        .put_edition2_statement(&record, None)
        .await
        .expect("held");

    let trace = trace_of("t-one", 1_500_000, &[Some("production")]);
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    let sealed = seal_trace_row(&signer, &trace, TraceLevel::Generic, &heads)
        .await
        .expect("sealed");
    let batch = serde_json::json!({
        "events": [{
            "event_type": "complete_trace",
            "trace_level": "generic",
            "statement": BASE64.encode(&sealed.statement),
            "trace_blob": BASE64.encode(&sealed.trace_blob),
        }],
        "batch_timestamp": "1970-01-01T00:25:00+00:00",
        "consent_timestamp": "1970-01-01T00:00:00+00:00",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    });
    let batch = batch.to_string();
    let received = engine
        .receive_and_persist(batch.as_bytes(), &NullScrubber)
        .await;
    let row = RowId::of_statement(&sealed.statement).unwrap();
    let voices = engine
        .federation_directory()
        .edition2_voices(&row)
        .await
        .unwrap();
    let local = engine
        .keep_trace_local(&trace_of("t-two", 1_600_000, &[Some("production")]))
        .await;
    (
        received.map(|s| s.signatures_verified),
        !voices.is_empty(),
        local.map(|k| k.events),
    )
}

#[cfg(not(feature = "ceg-under-test"))] // the switch opens the other store here
#[tokio::test]
async fn sqlite_keeps_what_both_doors_are_given() {
    let (received, held, local) = offer("sqlite::memory:").await;
    assert_eq!(received.expect("taken"), 1);
    assert!(held);
    assert_eq!(local.expect("kept"), 1);
}

/// **The batch door keeps the trace's statement and its bytes, and then fails at the trace rows.** The caller is told of
/// an error for a trace that is held. The local door keeps nothing, and says so.
#[tokio::test]
async fn the_ceg_store_keeps_the_statement_and_the_batch_door_says_that_it_failed() {
    let (received, held, local) = offer("ceg::memory:").await;
    let why = received.expect_err("no trace rows here").to_string();
    assert!(why.contains("this store keeps no traces"), "{why}");
    assert!(held, "the statement is kept all the same");
    let why = local.expect_err("no trace rows here").to_string();
    assert!(why.contains("this store keeps no traces"), "{why}");
}
