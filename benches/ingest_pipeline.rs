//! End-to-end ingest pipeline throughput against the in-memory SQLite test backend.
//!
//! The full path: bytes-in → schema parse → verify → scrub → decompose →
//! backend insert. SECURITY_AUDIT_v0.1.4.md §3.4 named per-batch latency as
//! observable from this number; QA scenario A exercises 768 rows in ~9 ms
//! (release mode), this bench gives the per-batch unit cost across
//! component-count sweeps.
//!
//! Sweep is 1 / 6 / 16 / 64 components — covers single-step traces, typical
//! thoughts, full thoughts with all H3ERE steps, and stress.
//!
//! # v62 port (what changed, and what did not)
//!
//! Same group (`ingest_pipeline`), same ids (`1`, `6`, `16`, `64`), so the
//! trend line continues from v61.4.4. Same measured call:
//! `IngestPipeline::receive_and_persist` on a fresh in-memory backend per
//! iteration, the setup untimed.
//!
//! What the call does is NOT the same work. v61 verified an inline trace
//! carrying its own bound-hybrid signature. v62 refuses that form
//! (`earlier_form_object`, v62.0.5) and takes the **row form**: a
//! `trace:complete:v1` statement (one composite Ed25519 + ML-DSA-65
//! signature under the agent's `agent`-kind edition-2 key) plus the trace
//! blob, admitted through the statement door, with the `trace_events`
//! projected in the row's own write (the fixture is `tests/qa_harness.rs`'s
//! `row_event`). So a v61 -> v62 delta here mixes the code's speed with the
//! wire's change; it is the cost of ingesting one trace of this size, which
//! is what the number always meant, not a like-for-like of the same bytes.
//!
//! Setup (untimed, per iteration): a fresh migrated in-memory backend, and
//! the agent's pre-signed `key:record` put on it. The batch body is built
//! and signed ONCE per size, outside the timing.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_persist::federation::edition2::{emit, ingest as e2ingest, produce};
use ciris_persist::ingest::{
    canonical_trace_blob, trace_row_payload, IngestPipeline, TRACE_FAMILY_ID, TRACE_ROW_TYPE,
};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::verify::PythonJsonDumpsCanonicalizer;
use criterion::{black_box, BenchmarkId, Criterion, Throughput};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const DAY_MS: u64 = 86_400_000;
/// How far into its key's window a trace is dated (`tests/qa_harness.rs`).
const TRACE_OFFSET_DAYS: u64 = 150;

/// The default agent record's start: 180 days before today 00:00 UTC.
fn agent_key_record_start_ms() -> u64 {
    let now = u64::try_from(Utc::now().timestamp_millis()).expect("after 1970");
    now / DAY_MS * DAY_MS - 180 * DAY_MS
}

fn trace_value(iss_hash: &str, n_components: usize, start: DateTime<Utc>) -> serde_json::Value {
    let started = start + chrono::Duration::hours(1);
    let stamp = |t: DateTime<Utc>| {
        t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            .parse()
            .expect("a wire instant")
    };
    let components = (0..n_components)
        .map(|i| {
            let mut data = serde_json::Map::new();
            data.insert("attempt_index".into(), serde_json::json!(i));
            data.insert("seq".into(), serde_json::json!(i));
            data.insert("run_kind".into(), serde_json::json!("production"));
            TraceComponent {
                component_type: ComponentType::Conscience,
                event_type: ReasoningEventType::ConscienceResult,
                timestamp: stamp(started + chrono::Duration::seconds(i as i64)),
                data,
                agent_id_hash: None,
            }
        })
        .collect();
    let trace = CompleteTrace {
        trace_id: "trace-bench-fixed".into(),
        thought_id: "th-bench-fixed".into(),
        task_id: Some("task-bench".into()),
        agent_id_hash: iss_hash.into(),
        started_at: stamp(started),
        completed_at: stamp(started + chrono::Duration::seconds(n_components as i64 + 1)),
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

/// The agent: its signer, identity-ref, and its signed `key:record` bytes.
struct Agent {
    signer: LocalSigner,
    iss: String,
    record: Vec<u8>,
    trace_at: DateTime<Utc>,
}

async fn agent(seed: u8) -> Agent {
    let id = format!("bench-agent-{seed:02x}");
    let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], id.clone())
        .expect("ml-dsa seed");
    let signer = LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        id.clone(),
        Some(Arc::new(pqc)),
        Some(id),
    );
    let key = produce::composite_public_key(&signer)
        .await
        .expect("composite public key");
    let (_, iss) = produce::signer_identity(&signer)
        .await
        .expect("identity-ref");
    let start = agent_key_record_start_ms();
    let payload = emit::key_record_payload(
        &key,
        &["agent"],
        &iss,
        start,
        Some(start + 364 * DAY_MS),
        None,
    )
    .expect("key:record payload");
    let record = produce::sign_row(
        &signer,
        &iss,
        &iss,
        ciris_persist::federation::types::attestation_type::SCORES,
        emit::KEY_RECORD_FAMILY,
        &payload,
    )
    .await
    .expect("sign the key:record");
    let valid_from =
        DateTime::from_timestamp_millis(i64::try_from(start).expect("ms")).expect("an instant");
    Agent {
        signer,
        iss,
        record,
        trace_at: valid_from
            + chrono::Duration::days(i64::try_from(TRACE_OFFSET_DAYS).expect("days")),
    }
}

/// One one-trace row-form batch, signed once.
async fn row_batch(agent: &Agent, n_components: usize) -> Vec<u8> {
    let trace = trace_value("hash-bench", n_components, agent.trace_at);
    let blob = canonical_trace_blob(&trace).expect("a trace object");
    let parsed: CompleteTrace = serde_json::from_slice(&blob).expect("the blob is a trace");
    let payload = trace_row_payload(&parsed, &blob, &agent.iss).expect("the row payload");
    let statement = produce::sign_row(
        &agent.signer,
        &agent.iss,
        &agent.iss,
        TRACE_ROW_TYPE,
        TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .expect("sign the trace row");
    serde_json::json!({
        "events": [{
            "event_type": "complete_trace",
            "trace_level": "generic",
            "statement": BASE64.encode(statement),
            "trace_blob": BASE64.encode(&blob),
        }],
        "batch_timestamp": "2026-05-01T00:00:00Z",
        "consent_timestamp": "2025-01-01T00:00:00Z",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    })
    .to_string()
    .into_bytes()
}

fn ingest_pipeline_sweep(c: &mut Criterion) {
    let mut group = c.benchmark_group("ingest_pipeline");
    // ML-DSA-65 verification overflows a 2 MB stack: workers get 64 MB.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(64 << 20)
        .build()
        .unwrap();
    // `cargo test --benches` runs bench bins in smoke mode outside any
    // runtime context (see benches/queue.rs).
    let _guard = runtime.enter();
    let agent = runtime.block_on(agent(0xBE));

    for &n_components in &[1usize, 6, 16, 64] {
        let bytes = runtime.block_on(row_batch(&agent, n_components));

        group.throughput(Throughput::Elements(n_components as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(n_components),
            &bytes,
            |b, body| {
                b.iter_with_setup(
                    || {
                        // A fresh backend per iteration so the dedup tuple does
                        // not short-circuit: a clone of the migrated in-memory
                        // SQLite template (#1002), with the agent's key:record.
                        let backend = ciris_persist::store::test_backend::test_backend();
                        runtime.block_on(async {
                            e2ingest::put_statement(
                                &backend,
                                &agent.record,
                                None,
                                e2ingest::INGEST_TIER,
                            )
                            .await
                            .expect("the agent's key:record lands");
                        });
                        backend
                    },
                    |backend| {
                        runtime.block_on(async {
                            let pipeline = IngestPipeline {
                                backend: &backend,
                                canonicalizer: &PythonJsonDumpsCanonicalizer,
                                scrubber: &NullScrubber,
                                signer_key_id: "bench-signer",
                            };
                            let summary =
                                pipeline.receive_and_persist(black_box(body)).await.unwrap();
                            black_box(summary);
                        });
                    },
                );
            },
        );
    }
    group.finish();
}

fn main() {
    // The bench body runs on a 256 MB stack (the tests' `big` helper's size):
    // `block_on` polls the verify futures on the calling thread.
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            let mut c = Criterion::default().configure_from_args();
            ingest_pipeline_sweep(&mut c);
            c.final_summary();
        })
        .expect("thread")
        .join()
        .expect("the bench body");
}
