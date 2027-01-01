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
use ciris_persist::federation::BlobStorage as _;
use ciris_persist::ingest::{seal_trace_row, BatchSummary, IngestError};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine, KeptTables};
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn trace_of(trace_id: &str, at: i64, kinds: &[Option<&str>]) -> serde_json::Value {
    trace_by("run-kind-agent", trace_id, at, kinds)
}

fn trace_by(agent: &str, trace_id: &str, at: i64, kinds: &[Option<&str>]) -> serde_json::Value {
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

/// What the doors said of one trace each, and what is there afterwards.
#[derive(Debug)]
struct Offered {
    /// The batch door, for the same batch twice.
    received: [Result<BatchSummary, IngestError>; 2],
    /// Whether the trace's statement is held, and its bytes.
    held: [bool; 2],
    /// The door for this node's own traces.
    local: Result<usize, IngestError>,
    keeps: KeptTables,
}

fn signer() -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x51; 32], "ceg-traces").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x51; 32]),
        "ceg-traces".into(),
        Some(Arc::new(mldsa)),
        Some("ceg-traces".into()),
    ))
}

/// This trace in a batch, its row and the digest of its bytes.
async fn batch_of(trace: &serde_json::Value) -> (String, RowId, [u8; 32]) {
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    let sealed = seal_trace_row(&signer(), trace, TraceLevel::Generic, &heads)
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
    let row = RowId::of_statement(&sealed.statement).unwrap();
    let digest: [u8; 32] = Sha256::digest(&sealed.trace_blob).into();
    (batch.to_string(), row, digest)
}

/// A node of an agent, a batch with one trace of that agent, the trace's row and the digest of its bytes.
async fn node_and_batch(address: &str) -> (Engine, String, RowId, [u8; 32]) {
    let signer = signer();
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
    let (batch, row, digest) = batch_of(&trace).await;
    (engine, batch, row, digest)
}

async fn offer(address: &str) -> Offered {
    let (engine, batch, row, digest) = node_and_batch(address).await;
    let send = || engine.receive_and_persist(batch.as_bytes(), &NullScrubber);
    let received = [send().await, send().await];
    let directory = engine.federation_directory();
    let voices = directory.edition2_voices(&row).await.unwrap();
    let bytes = match engine.backend() {
        BackendDispatch::Sqlite(b) => b.has_blob(&digest).await,
        BackendDispatch::Ceg(b) => b.has_blob(&digest).await,
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(b) => b.has_blob(&digest).await,
    };
    let own = trace_of("t-two", 1_600_000, &[Some("production")]);
    Offered {
        received,
        held: [!voices.is_empty(), bytes.unwrap()],
        local: engine.keep_trace_local(&own).await.map(|k| k.events),
        keeps: engine.keeps_tables(),
    }
}

#[cfg(not(feature = "ceg-under-test"))] // the switch opens the other store here
#[tokio::test]
async fn sqlite_takes_a_trace_at_both_doors() {
    let said = offer("sqlite::memory:").await;
    for received in said.received {
        assert_eq!(received.expect("taken").signatures_verified, 1);
    }
    assert_eq!(said.held, [true; 2]);
    assert_eq!(said.local.expect("kept"), 1);
    assert!(said.keeps.trace_rows);
    assert_eq!(said.keeps.audit, cfg!(feature = "cirisaudit"));
}

/// The batch door keeps the trace's statement and its bytes, which is all of it that is CEG, and **whoever sent it hears
/// no error**. The door that has the trace rows alone refuses. A host can ask before.
#[tokio::test]
async fn the_ceg_store_takes_a_batch_without_its_rows_and_refuses_rows_alone() {
    let said = offer("ceg::memory:").await;
    for received in said.received {
        let taken = received.expect("the sender hears no error");
        assert_eq!(
            (taken.envelopes_processed, taken.signatures_verified),
            (1, 1)
        );
        assert_eq!(
            (taken.trace_events_inserted, taken.trace_llm_calls_inserted),
            (0, 0)
        );
    }
    assert_eq!(said.held, [true; 2]);
    let why = said.local.expect_err("no trace rows here").to_string();
    assert!(why.contains("this store keeps no traces"), "{why}");
    let none = KeptTables {
        trace_rows: false,
        audit: false,
        detection_events: false,
        fountain_content: false,
    };
    assert_eq!(said.keeps, none);
}

/// The erasure of an agent's traces has no row to count here, so it says 0. **The bytes are gone all the same**; the signed statement stays, as on
/// SQLite.
#[tokio::test]
async fn an_erasure_counts_no_rows_and_takes_the_bytes() {
    let (engine, batch, row, digest) = node_and_batch("ceg::memory:").await;
    let taken = engine.receive_and_persist(batch.as_bytes(), &NullScrubber);
    taken.await.expect("taken");
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    assert!(b.has_blob(&digest).await.unwrap());
    // as `trace_of` states it
    let erased = engine
        .delete_traces_for_agent_id_hash("run-kind-agent")
        .await
        .unwrap();
    assert_eq!((erased.trace_events, erased.trace_llm_calls), (0, 0));
    assert!(!b.has_blob(&digest).await.unwrap(), "the bytes are gone");
    let voices = engine.federation_directory().edition2_voices(&row).await;
    assert_eq!(voices.unwrap().len(), 1, "the signed statement stays");
}

/// SQLite, with the writes of one table failing while the batch comes: a cut there. Under which rows the bytes came, after
/// the same batch was sent again without a cut.
#[cfg(not(feature = "ceg-under-test"))]
async fn cut_at(table: Option<&str>) -> (usize, bool) {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node.db");
    let address = format!("sqlite:///{}", path.display());
    let (engine, batch, row, digest) = node_and_batch(&address).await;
    let sql = rusqlite::Connection::open(&path).unwrap();
    if let Some(table) = table {
        let cut = format!(
            "CREATE TRIGGER cut BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'cut here'); END"
        );
        sql.execute_batch(&cut).unwrap();
    }
    let send = || engine.receive_and_persist(batch.as_bytes(), &NullScrubber);
    assert_eq!(send().await.is_err(), table.is_some());
    sql.execute_batch("DROP TRIGGER IF EXISTS cut").unwrap();
    send().await.expect("taken");
    let directory = engine.federation_directory();
    assert!(!directory.edition2_voices(&row).await.unwrap().is_empty());
    let under = directory.blob_received_under(&digest).await.unwrap();
    let ciris_persist::BackendDispatch::Sqlite(b) = engine.backend() else {
        panic!("not SQLite");
    };
    (under.len(), b.has_blob(&digest).await.unwrap())
}

/// This holds what **is**, on SQLite as on the CEG store (`tests/ceg_more_cuts.rs`): a cut before the last write of the batch
/// door, and nothing ever says under which row the bytes came. The same batch again finds them held and says nothing.
#[cfg(not(feature = "ceg-under-test"))]
#[tokio::test]
async fn a_cut_before_the_last_write_leaves_the_bytes_without_their_row() {
    assert_eq!(cut_at(None).await, (1, true));
    assert_eq!(cut_at(Some("local_blob_received")).await, (0, true));
}

/// Of three traces of an agent the statement of one is damaged when the agent's traces are erased. The two others are gone, another agent's stays, and
/// **the call says that it could not do all, and which row it could not read**. Asked again it says so again; offered again, the last one goes too.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn an_erasure_says_which_trace_it_could_not_read() {
    let (engine, ..) = node_and_batch("ceg::memory:").await;
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    let mut traces = vec![];
    for (n, agent) in ["one", "one", "one", "another"].iter().enumerate() {
        let trace = trace_by(agent, &format!("t-{n}"), 1_500_000, &[Some("production")]);
        let (batch, row, digest) = batch_of(&trace).await;
        let taken = engine.receive_and_persist(batch.as_bytes(), &NullScrubber);
        taken.await.expect("taken");
        traces.push((batch, row, digest));
    }
    let held = async || {
        let mut held = vec![];
        for (_, _, digest) in &traces {
            held.push(b.has_blob(digest).await.unwrap());
        }
        held
    };
    assert_eq!(held().await, [true; 4]);
    let (batch, row, _) = &traces[1];
    assert_eq!(b.for_tests().damage_row(&row.0).await.unwrap(), 1);
    for _ in 0..2 {
        let said = engine.delete_traces_for_agent_id_hash("one").await;
        let said = said.expect_err("one could not be read").to_string();
        let begins = ciris_persist::store::ceg::ERASED_BUT_FOR_DAMAGED;
        assert!(said.contains(begins) && said.contains(&row.hex()), "{said}");
        assert_eq!(held().await, [false, true, false, true]);
    }
    let taken = engine.receive_and_persist(batch.as_bytes(), &NullScrubber);
    taken.await.expect("offered again");
    engine
        .delete_traces_for_agent_id_hash("one")
        .await
        .expect("all of them");
    assert_eq!(held().await, [false, false, false, true]);
}
