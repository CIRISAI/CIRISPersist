//! v0.1.3 post-tag QA harness — stress-test the pipeline against
//! the threats the threat model catalogs and confirm the
//! mission-aligned guarantees hold under load.
//!
//! Run: `cargo test --test qa_harness --release -- --test-threads=1 --nocapture`
//!
//! Each scenario is a single `#[tokio::test]` so harness output
//! groups cleanly. Some scenarios stress concurrency and need
//! `--test-threads=1` to avoid noisy interactions; release mode
//! exercises the v0.1.3 hardening profile (panic=abort,
//! overflow-checks=true) the production binary uses.
//!
//! Findings → v0.1.4 fixes.
//!
//! v62.0.0 (P7-fix8; CC 3.1.5, ruling (a)) — **the v62 trace wire.** A trace
//! arrives as its `trace:complete:v1` ROW (one composite statement under the
//! agent's AGENT-kind edition-2 key) plus the trace BLOB (its JCS bytes, no
//! signature members); the earlier form (an inline trace carrying its own
//! bound-hybrid signature) is refused `earlier_form_object` under
//! `VerifyMode::Full`. Every scenario that touches storage runs on sqlite AND
//! postgres (`_postgres`, a database of its own, like scenario H).
//!
//! - Traces are dated from the agent key's OWN window (the rule
//!   `prelude::agent_trace_instant_ms` applies under `test-anchor`): each
//!   agent's `key:record` is put with the default agent window
//!   ([`agent_key_record_start_ms`]: 180 days before today 00:00 UTC, as
//!   `fixture_switch::key_window_start_ms`), its window start is READ BACK
//!   from the record this node holds, and every trace is dated
//!   [`TRACE_OFFSET_DAYS`] (K2's 150) into it. This file does not use the
//!   `test-anchor` helpers themselves: the postgres + sqlite test lane does
//!   not enable that feature, and these scenarios must run there.
//! - A row-form trace's `trace_events` are projected in the row's OWN write,
//!   so `BatchSummary::trace_events_inserted` counts 0 for it; the scenarios
//!   count the stored rows instead ([`events`]).

#![cfg(any(feature = "sqlite", feature = "postgres"))]
// v62 delete lane (TEMPORARY): tests of deleted code were removed; helpers they used remain.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
#[cfg(feature = "queue")]
use std::time::Duration;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::{Ed25519SoftwareSigner, HardwareSigner};
use ed25519_dalek::SigningKey;

use ciris_persist::federation::edition2::{emit, ingest as e2ingest, produce};
use ciris_persist::federation::{BlobStorage, FederationDirectory};
use ciris_persist::ingest::{IngestError, IngestPipeline, VerifyMode};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::types::TraceEventRow;
use ciris_persist::store::Backend;
use ciris_persist::verify::canonical::Canonicalizer;
use ciris_persist::verify::PythonJsonDumpsCanonicalizer;

// ─── shared fixtures ───────────────────────────────────────────────

/// What every scenario backend is: the ingest pipeline's store, the key
/// plane the statement door reads, and the blob plane the trace lands on.
trait QaBackend: Backend + FederationDirectory + BlobStorage + Send + Sync + 'static {}
impl<T: Backend + FederationDirectory + BlobStorage + Send + Sync + 'static> QaBackend for T {}

fn test_signer() -> Box<dyn HardwareSigner> {
    let mut s = Ed25519SoftwareSigner::new("qa-harness-signer");
    s.import_key(&[0x42u8; 32]).expect("import_key");
    Box::new(s) as Box<dyn HardwareSigner>
}

const DAY_MS: u64 = 86_400_000;

/// The default agent record's start, as `fixture_switch` derives it
/// (`NODE_DEFAULT_BACK_DAYS` = 180 days before today 00:00 UTC): the window
/// covers the traces dated [`TRACE_OFFSET_DAYS`] into it, and it is re-derived
/// each day, so no fixed calendar date outlives an agent record (at most 365
/// days).
fn agent_key_record_start_ms() -> u64 {
    let now = u64::try_from(Utc::now().timestamp_millis()).expect("after 1970");
    now / DAY_MS * DAY_MS - 180 * DAY_MS
}

/// How far into its key's window a trace is dated (K2's
/// `OWNER_BINDING_OFFSET_DAYS`, the offset `agent_trace_instant_ms` adds).
const TRACE_OFFSET_DAYS: u64 = 150;

/// A simulated agent: its composite signer, its identity-ref (`iss`), and
/// the instant its traces are dated from: its key's window start (read back
/// from the record this node holds) plus [`TRACE_OFFSET_DAYS`].
struct Agent {
    signer: LocalSigner,
    iss: String,
    trace_at: DateTime<Utc>,
}

/// A trace (no signature members: the row is its signature) starting one hour
/// after `start` (an agent's dated instant), with `n_components` components (`attempt_index` =
/// `seq` = the component's index unless `data_of` says otherwise).
fn trace_value(
    agent_id_hash: &str,
    trace_id: &str,
    thought_id: &str,
    n_components: usize,
    start: DateTime<Utc>,
    data_of: impl Fn(usize) -> serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    let started = start + chrono::Duration::hours(1);
    let stamp = |t: DateTime<Utc>| {
        t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            .parse()
            .expect("a wire instant")
    };
    let components = (0..n_components)
        .map(|i| TraceComponent {
            component_type: ComponentType::Conscience,
            event_type: ReasoningEventType::ConscienceResult,
            timestamp: stamp(started + chrono::Duration::seconds(i as i64)),
            data: data_of(i),
            agent_id_hash: None,
        })
        .collect();
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: thought_id.into(),
        task_id: Some("task-qa".into()),
        agent_id_hash: agent_id_hash.into(),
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

fn seq_data(i: usize) -> serde_json::Map<String, serde_json::Value> {
    let mut data = serde_json::Map::new();
    data.insert("attempt_index".into(), serde_json::json!(i));
    data.insert("seq".into(), serde_json::json!(i));
    data
}

/// `trace` as a ROW-FORM batch event signed by `agent`: the trace blob (JCS,
/// no signature members) and its `trace:complete:v1` statement, the same
/// row `ingest::seal_trace_row` builds (without its scrub, which needs the
/// `scrub` feature and would rewrite the trace under test).
async fn row_event(agent: &Agent, trace: &serde_json::Value) -> (serde_json::Value, Vec<u8>) {
    use ciris_persist::ingest::{
        canonical_trace_blob, trace_row_payload, TRACE_FAMILY_ID, TRACE_ROW_TYPE,
    };
    let blob = canonical_trace_blob(trace).expect("a trace object");
    let parsed: CompleteTrace = serde_json::from_slice(&blob).expect("the blob is a trace");
    let payload = trace_row_payload(&parsed, &blob, &agent.iss).expect("the row payload");
    let statement = produce::sign_row(
        &agent.signer,
        &agent.iss,
        TRACE_ROW_TYPE,
        TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .expect("sign the trace row");
    (
        serde_json::json!({
            "event_type": "complete_trace",
            "trace_level": "generic",
            "statement": BASE64.encode(statement),
            "trace_blob": BASE64.encode(&blob),
        }),
        blob,
    )
}

/// A batch envelope around `events`.
fn batch(events: Vec<serde_json::Value>) -> Vec<u8> {
    serde_json::json!({
        "events": events,
        "batch_timestamp": "2026-05-01T00:00:00Z",
        "consent_timestamp": "2025-01-01T00:00:00Z",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    })
    .to_string()
    .into_bytes()
}

/// A one-trace row-form batch by `agent`.
async fn row_batch(
    agent: &Agent,
    agent_id_hash: &str,
    trace_id: &str,
    thought_id: &str,
    n_components: usize,
) -> Vec<u8> {
    let trace = trace_value(
        agent_id_hash,
        trace_id,
        thought_id,
        n_components,
        agent.trace_at,
        seq_data,
    );
    batch(vec![row_event(agent, &trace).await.0])
}

/// Every stored `trace_events` row (each scenario's backend is its own).
async fn events<B: Backend>(b: &B) -> Vec<TraceEventRow> {
    b.fetch_trace_events_page(-1, i64::MAX, None)
        .await
        .expect("fetch_trace_events_page")
        .into_iter()
        .map(|(_, r)| r)
        .collect()
}

#[cfg(feature = "sqlite")]
fn sqlite() -> Arc<ciris_persist::store::sqlite::SqliteBackend> {
    Arc::new(ciris_persist::store::test_backend::test_backend())
}

/// Run `body` over a migrated postgres backend in a database of ITS OWN
/// (created here, dropped after, as scenario H does): the scenarios count
/// every stored row. Skipped when `CIRIS_PERSIST_TEST_PG_URL` is unset.
#[cfg(feature = "postgres")]
async fn on_fresh_pg<F, Fut>(tag: &str, body: F)
where
    F: FnOnce(Arc<ciris_persist::store::PostgresBackend>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("{tag} skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let name = format!("ciris_qa_{tag}_{}", uuid::Uuid::new_v4().simple());
    let cut = base.rfind('/').expect("dsn has a database");
    let dsn = format!("{}/{name}", &base[..cut]);
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect to the base test database");
    tokio::spawn(conn);
    admin
        .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
        .await
        .expect("create this scenario's database");
    let outcome = tokio::spawn(async move {
        let b = ciris_persist::store::PostgresBackend::connect(&dsn)
            .await
            .expect("connect");
        b.run_migrations().await.expect("migrations");
        body(Arc::new(b)).await;
    })
    .await;
    admin
        .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
        .await
        .expect("drop this scenario's database");
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

// ─── Scenario A: high-volume concurrent agents ─────────────────────

// ─── Scenario B: AV-5 schema-version flood ─────────────────────────

/// THREAT_MODEL.md AV-5 stress: 10k malformed bodies, assert pipeline
/// rejects each typed without unbounded memory growth (the v0.1.2
/// `Cow<'static, str>` fix should hold), and nothing is stored.
async fn av5_schema_version_flood_on<B: QaBackend>(backend: Arc<B>) {
    const N: usize = 10_000;
    let signer = test_signer();

    let pipeline = IngestPipeline {
        backend: &*backend,
        canonicalizer: &PythonJsonDumpsCanonicalizer,
        scrubber: &NullScrubber,
        signer: &*signer,
        signer_key_id: "qa-harness-signer",
    };

    for i in 0..N {
        let body = serde_json::json!({
            "events": [],
            "batch_timestamp": "2026-05-01T00:00:00Z",
            "consent_timestamp": "2025-01-01T00:00:00Z",
            "trace_level": "generic",
            "trace_schema_version": format!("99.{i}.0"),
        });
        let err = pipeline
            .receive_and_persist(body.to_string().as_bytes())
            .await
            .expect_err("malformed version must reject");
        assert!(matches!(err, IngestError::Schema(_)));
    }
    assert!(events(&*backend).await.is_empty(), "backend untouched");
    println!("scenario B: {N} malformed schema-version submissions, all rejected, no rows");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn av5_schema_version_flood() {
    av5_schema_version_flood_on(sqlite()).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn av5_schema_version_flood_postgres() {
    on_fresh_pg(
        "b",
        av5_schema_version_flood_on::<ciris_persist::store::PostgresBackend>,
    )
    .await;
}

// ─── Scenario C: AV-6 JSON-bomb depth ──────────────────────────────

/// THREAT_MODEL.md AV-6: 64-deep nested data blob → typed
/// DataTooDeep rejection, at the batch parse (no store is reached, so this
/// runs once).
#[tokio::test]
#[cfg(feature = "sqlite")]
async fn av6_json_bomb_depth() {
    let mut nested = serde_json::Value::Null;
    for _ in 0..64 {
        let mut m = serde_json::Map::new();
        m.insert("a".into(), nested);
        nested = serde_json::Value::Object(m);
    }
    let body = serde_json::json!({
        "events": [{
            "event_type": "complete_trace", "trace_level": "generic",
            "trace": {
                "trace_id": "trace-bomb", "thought_id": "th-bomb",
                "agent_id_hash": "deadbeef",
                "started_at": "2026-05-01T00:00:00Z",
                "completed_at": "2026-05-01T00:01:00Z",
                "trace_level": "generic", "trace_schema_version": "2.7.0",
                "components": [{
                    "component_type": "observation", "event_type": "THOUGHT_START",
                    "timestamp": "2026-05-01T00:00:00Z", "data": nested
                }],
                "signature": "AAAA", "signature_key_id": "k",
            }
        }],
        "batch_timestamp": "2026-05-01T00:00:00Z",
        "consent_timestamp": "2025-01-01T00:00:00Z",
        "trace_level": "generic", "trace_schema_version": "2.7.0",
    });
    let backend = ciris_persist::store::test_backend::test_backend();
    let signer = test_signer();
    let pipeline = IngestPipeline {
        backend: &backend,
        canonicalizer: &PythonJsonDumpsCanonicalizer,
        scrubber: &NullScrubber,
        signer: &*signer,
        signer_key_id: "qa",
    };
    let err = pipeline
        .receive_and_persist(body.to_string().as_bytes())
        .await
        .expect_err("64-deep blob must be rejected");
    match err {
        IngestError::Schema(ciris_persist::schema::Error::DataTooDeep(_)) => {}
        other => panic!("expected DataTooDeep, got {other:?}"),
    }
    println!("scenario C: 64-deep JSON blob rejected with typed DataTooDeep");
}

// ─── Scenario D: AV-9 cross-agent dedup-key collision ──────────────

// ─── Scenario E: AV-24 sign-verify round-trip on every row ─────────

// ─── Scenario F: graceful shutdown drain under load ────────────────

// ─── Scenario G: AV-17 attempt_index out-of-range ──────────────────

// ─── Scenario H: AV-26 multi-worker boot race (v0.1.5) ─────────────

/// Multi-worker boot race regression. v0.1.5 added a session-scoped
/// `pg_advisory_lock(MIGRATION_LOCK_ID)` on a dedicated single-use
/// connection at the top of `run_migrations`; this scenario spawns
/// N concurrent `PostgresBackend::connect + run_migrations` calls
/// against a freshly-truncated DB and asserts every one returns
/// `Ok(())`.
///
/// Pre-v0.1.5 this raced on Postgres catalog inserts (`pg_type` for
/// hypertable types, `IF NOT EXISTS` over the V001+V003 set) and
/// surfaced as `Error::Backend("migrations: error asserting
/// migrations table — db error")` with no SQLSTATE handle. v0.1.5
/// the second worker blocks on the advisory lock until the first
/// worker's session closes, then sees "no migrations to apply" and
/// returns clean.
///
/// Gated on `CIRIS_PERSIST_TEST_PG_URL` like the other postgres
/// integration tests, but it boots in a database of its own. It used to
/// `DROP SCHEMA` every application schema of the shared database to simulate
/// a cold start, which pulled `cirislens` out from under whichever direct-DSN
/// neighbour was running. The test-group serializer only covered neighbours
/// named `postgres_*`, so `i1152_member_commitment_unique_postgres` reported
/// `relation "cirislens.content_manifest" does not exist` on a loaded run
/// (certify, v61.0.1). A database nobody else has ever touched is also the
/// truer cold start: nothing can survive a drop that never happens.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn av26_concurrent_boot_advisory_lock() {
    let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("scenario H skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let name = format!("ciris_av26_{}", uuid::Uuid::new_v4().simple());
    let cut = base.rfind('/').expect("dsn has a database");
    let dsn = format!("{}/{name}", &base[..cut]);
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("scenario H setup: connect to the base test database");
    tokio::spawn(conn);
    admin
        .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
        .await
        .expect("scenario H setup: create this test's database");

    // Spawned so a failed assertion comes back as a value: the database is
    // dropped either way, then the panic resumes.
    let outcome = tokio::spawn(av26_cold_boot(dsn)).await;
    admin
        .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
        .await
        .expect("scenario H teardown: drop this test's database");
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

#[cfg(feature = "postgres")]
async fn av26_cold_boot(dsn: String) {
    use ciris_persist::store::{Backend, PostgresBackend};

    // The precondition is CHECKED, not narrated (#704: a warm boot once ran
    // under this test's name because one schema was dropped of five).
    // DERIVED, not listed, so a migration that adds a schema is covered.
    {
        let backend = PostgresBackend::connect(&dsn)
            .await
            .expect("scenario H setup: connect");
        let client = backend.pool().get().await.expect("setup: client");
        let residual: Vec<String> = client
            .query(
                "SELECT nspname FROM pg_namespace \
                 WHERE nspname NOT IN ('public', 'information_schema') \
                   AND nspname NOT LIKE 'pg\\_%'",
                &[],
            )
            .await
            .expect("setup: enumerate application schemas")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert!(
            residual.is_empty(),
            "scenario H is a COLD start: {residual:?} already exist, so the \
             workers below would migrate over existing objects and this test \
             would measure a warm boot under a cold boot's name"
        );
    }

    const N_WORKERS: usize = 10;
    let start = Instant::now();
    let mut tasks = Vec::with_capacity(N_WORKERS);
    for w in 0..N_WORKERS {
        let dsn = dsn.clone();
        tasks.push(tokio::spawn(async move {
            let backend = PostgresBackend::connect(&dsn)
                .await
                .map_err(|e| format!("worker {w}: connect: kind={} {e}", e.kind()))?;
            backend
                .run_migrations()
                .await
                .map_err(|e| format!("worker {w}: migrate: kind={} {e}", e.kind()))?;
            Ok::<_, String>(())
        }));
    }
    let mut errors = Vec::new();
    for (i, t) in tasks.into_iter().enumerate() {
        match t.await {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => errors.push(msg),
            Err(je) => errors.push(format!("worker {i}: join: {je}")),
        }
    }
    let elapsed = start.elapsed();

    assert!(
        errors.is_empty(),
        "scenario H: {} of {N_WORKERS} workers failed:\n  {}",
        errors.len(),
        errors.join("\n  ")
    );

    // Sanity: schema_history table should have one row per embedded
    // migration script — exactly one set, not N_WORKERS sets — proving
    // the lock serialized correctly. v3.11.0: count comes from the
    // backend's `embedded_lens_migration_count()` helper instead of a
    // hardcoded number, so the test doesn't drift each time a
    // migration is added.
    let backend = PostgresBackend::connect(&dsn).await.unwrap();
    let client = backend.pool().get().await.unwrap();
    let row = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM ciris_persist_schema_history",
            &[],
        )
        .await
        .expect("schema_history count");
    let count: i64 = row.get(0);
    let expected = ciris_persist::store::postgres::embedded_lens_migration_count() as i64;
    assert_eq!(
        count,
        expected,
        "schema_history has {count} rows; expected exactly {expected} (one per \
         embedded migration). Any other value means either an unexpected migration \
         landed (count > expected) or the advisory lock didn't hold (would yield \
         N_WORKERS×{expected} = {} rows).",
        N_WORKERS as i64 * expected
    );

    println!(
        "scenario H: {N_WORKERS} concurrent boots all OK in {elapsed:?}, \
         schema_history has {count} migration rows"
    );
}

// ─── scenario I: the ceremony's host verbs, awaited in a spawned task ──
