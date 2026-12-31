//! The erasure of one agent's traces where a store holds more than twenty
//! thousand traces of several agents (CIRISPersist#1389, step 2): on SQLite and
//! on the new store the same bodies go and the same stay.
//!
//! `BESIDE_TRACES` says how many (20,100 unless said).
#![cfg(all(feature = "ceg", feature = "scrub", feature = "test-anchor"))]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::federation::BlobStorage as _;
use ciris_persist::ingest::seal_trace_row;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine};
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

/// The agents by their hash; the traces of the second are erased.
const AGENTS: [&str; 3] = ["agent-a", "agent-b", "agent-c"];
/// In one batch.
const TOGETHER: usize = 100;

fn signer() -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "traces").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x51; 32]),
        "traces".into(),
        Some(Arc::new(mldsa)),
        Some("traces".into()),
    ))
}

async fn has(e: &Engine, sha: &[u8; 32]) -> bool {
    let has = match e.backend() {
        #[cfg(feature = "postgres")]
        ciris_persist::BackendDispatch::Postgres(_) => unreachable!("a file"),
        BackendDispatch::Sqlite(b) => b.has_blob(sha).await,
        BackendDispatch::Ceg(b) => b.has_blob(sha).await,
    };
    has.expect("a read")
}

/// How many bodies and how many statements each agent has.
async fn left(e: &Engine, all: &[(usize, RowId, [u8; 32])]) -> [(usize, usize); 3] {
    let mut out = [(0, 0); 3];
    let dir = e.federation_directory();
    for (agent, row, sha) in all {
        out[*agent].0 += usize::from(has(e, sha).await);
        let held = dir.edition2_voices(row).await.expect("a read");
        out[*agent].1 += usize::from(!held.is_empty());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "minutes: more than twenty thousand traces"]
async fn the_traces_of_one_agent_go_from_among_twenty_thousand() {
    let n: usize = std::env::var("BESIDE_TRACES").map_or(20_100, |n| n.parse().expect("a number"));
    let home = tempfile::tempdir().expect("a folder");
    let (signer, at) = (signer(), home.path().display());
    let mut stores = Vec::new();
    for address in [format!("sqlite:///{at}/a.db"), format!("ceg://{at}/store")] {
        let e = Engine::with_signer_pre_genesis(signer.clone(), &address).await;
        let e = e.expect("an engine");
        let key = composite_public_key(&signer).await.expect("a key");
        let record = key_record_draft(&key, &["agent"], 0, None, None).expect("a record");
        let record = e.sign_draft(&record).await.expect("signed");
        e.put_edition2_statement(&record, None).await.expect("held");
        stores.push(e);
    }
    let (mut all, since) = (Vec::with_capacity(n), std::time::Instant::now());
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    for from in (0..n).step_by(TOGETHER) {
        let mut events = Vec::new();
        for i in from..n.min(from + TOGETHER) {
            let at = 1_500_000 + i64::try_from(i).expect("small");
            let trace = trace_of(&format!("t-{i}"), AGENTS[i % 3], at);
            let sealed = seal_trace_row(&signer, &trace, TraceLevel::Generic, &heads).await;
            let sealed = sealed.expect("sealed");
            events.push(serde_json::json!({
                "event_type": "complete_trace",
                "trace_level": "generic",
                "statement": BASE64.encode(&sealed.statement),
                "trace_blob": BASE64.encode(&sealed.trace_blob),
            }));
            let row = RowId::of_statement(&sealed.statement).expect("a row");
            all.push((i % 3, row, Sha256::digest(&sealed.trace_blob).into()));
        }
        let batch = serde_json::json!({
            "events": events,
            "batch_timestamp": "1970-01-01T01:25:00+00:00",
            "consent_timestamp": "1970-01-01T00:00:00+00:00",
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
        });
        let batch = batch.to_string();
        for e in &stores {
            let got = e.receive_and_persist(batch.as_bytes(), &NullScrubber);
            got.await.expect("the batch is taken");
        }
        if from % 2_000 == 0 {
            println!("{from} traces, {:.0} s", since.elapsed().as_secs_f64());
        }
    }
    let of = |agent: usize| all.iter().filter(|t| t.0 == agent).count();
    let whole = [0, 1, 2].map(|a| (of(a), of(a)));
    let mut said = Vec::new();
    for e in &stores {
        assert_eq!(left(e, &all).await, whole, "all are there before");
        let mut answers = Vec::new();
        for _ in 0..2 {
            let t = std::time::Instant::now();
            let erased = e.delete_traces_for_agent_id_hash(AGENTS[1]).await;
            let erased = erased.expect("the erasure");
            println!("{erased:?} in {:.1} s", t.elapsed().as_secs_f64());
            answers.push((
                erased.trace_events,
                erased.trace_llm_calls,
                erased.detection_events_tombstoned,
            ));
        }
        said.push((answers, left(e, &all).await));
    }
    println!("SQLite {:?}\nthe new store {:?}", said[0], said[1]);
    // Every body of the one agent is gone, and none of the others'.
    let expected = [whole[0], (0, whole[1].1), whole[2]];
    assert_eq!(said[0].1, expected, "SQLite");
    assert_eq!(said[1].1, expected, "the new store");
    // The rows of a trace's events are tables of SQLite; the new store keeps none.
    let events = u64::try_from(whole[1].0).expect("small");
    assert_eq!(said[0].0, [(events, 0, 0), (0, 0, 0)]);
    assert_eq!(said[1].0, [(0, 0, 0); 2]);
}
