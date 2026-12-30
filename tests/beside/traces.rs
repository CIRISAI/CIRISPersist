//! Traces of agents as a node takes them, for the tests that compare how two
//! stores erase them.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::seats::OwnerHeads;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::ingest::seal_trace_row;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};
use std::sync::Arc;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(trace_id: &str, agent: &str, at: i64) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let components = vec![{
        let mut data = serde_json::Map::new();
        data.insert("attempt_index".into(), 0.into());
        data.insert("action_executed".into(), "speak".into());
        data.insert("benefit_exchanged".into(), true.into());
        data.insert("run_kind".into(), "production".into());
        data.insert("requester_id".into(), "r".into());
        TraceComponent {
            component_type: ComponentType::Action,
            event_type: ReasoningEventType::ActionResult,
            timestamp: stamp(at).parse().expect("wire instant"),
            data,
            agent_id_hash: None,
        }
    }];
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-run-kind".into()),
        agent_id_hash: agent.into(),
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

/// The node that signs the traces.
pub fn signer() -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "traces").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x51; 32]),
        "traces".into(),
        Some(Arc::new(mldsa)),
        Some("traces".into()),
    ))
}

/// A node of this signer, with its key record.
pub async fn engine(signer: &Arc<LocalSigner>, address: &str) -> Engine {
    let e = Engine::with_signer_pre_genesis(signer.clone(), address).await;
    let e = e.expect("an engine");
    let key = composite_public_key(signer).await.expect("a key");
    let record = key_record_draft(&key, &["agent"], 0, None, None).expect("a record");
    let record = e.sign_draft(&record).await.expect("signed");
    e.put_edition2_statement(&record, None).await.expect("held");
    e
}

/// A trace as it was sealed.
#[allow(dead_code)] // each test needs some of it
pub struct Sealed {
    pub statement: Vec<u8>,
    pub row: RowId,
    pub body: [u8; 32],
}

/// One batch of traces, each by its name, its agent and its time.
pub async fn batch(
    signer: &Arc<LocalSigner>,
    some: &[(String, &str, i64)],
) -> (String, Vec<Sealed>) {
    let (heads, mut events, mut all) = (OwnerHeads::default(), Vec::new(), Vec::new());
    for (name, agent, at) in some {
        let trace = trace_of(name, agent, *at);
        let sealed = seal_trace_row(signer, &trace, TraceLevel::Generic, &heads).await;
        let sealed = sealed.expect("sealed");
        events.push(serde_json::json!({
            "event_type": "complete_trace",
            "trace_level": "generic",
            "statement": BASE64.encode(&sealed.statement),
            "trace_blob": BASE64.encode(&sealed.trace_blob),
        }));
        all.push(Sealed {
            row: RowId::of_statement(&sealed.statement).expect("a row"),
            body: Sha256::digest(&sealed.trace_blob).into(),
            statement: sealed.statement,
        });
    }
    let batch = serde_json::json!({
        "events": events,
        "batch_timestamp": "1970-01-01T01:25:00+00:00",
        "consent_timestamp": "1970-01-01T00:00:00+00:00",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    });
    (batch.to_string(), all)
}
