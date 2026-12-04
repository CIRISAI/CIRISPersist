//! v62.0.5 (CIRISServer#931, CC 3.1.8.1 "the people count") — the
//! `distinct_requesters` read, on both backends: the number of distinct
//! non-null `requester_id` among one agent's production traces whose
//! `benefit_exchanged` is true and whose completion instant (the latest
//! component `ts`) is in `(from, to]`.
//!
//! Around a window `(from, to]`, for agent `K`:
//! - `a1`, `a2`: one person (`r-A`) served twice, both inside: once;
//! - `b`: `r-B`, completes exactly at `to` (in: the bound is closed);
//! - `f`: `r-F`, completes exactly at `from` (out: the bound is open);
//! - `late`: `r-L`, its ACTION_RESULT inside but a later component after
//!   `to` (out: the trace completes after the window);
//! - `nobenefit`: `r-N`, `benefit_exchanged` false (out);
//! - `qa`, `mock`: `r-Q`, `r-M`, run kinds that are not production (out);
//! - `anon`: no `requester_id` (adds nothing);
//! - `outside`: `r-O`, well after the window (out);
//! - another agent's trace `r-Z` (out).
//!
//! The answer is exactly 2 (`r-A`, `r-B`); an empty window answers 0; and an
//! agent whose traces carry the three production kinds counts all three.

use chrono::{DateTime, Duration, TimeZone as _, Utc};

use super::trace_schema_v4_summary::row;
use crate::read::CompletedWindow;
use crate::schema::ReasoningEventType as E;

fn at(
    t: DateTime<Utc>,
    trace: &str,
    agent: &str,
    key: &str,
    event: E,
    attempt: u32,
    payload: serde_json::Value,
) -> crate::store::TraceEventRow {
    crate::store::TraceEventRow {
        ts: t,
        signing_key_id: key.to_owned(),
        ..row(trace, agent, event, attempt, payload)
    }
}

/// One trace's ACTION_RESULT at `t`.
fn action(
    t: DateTime<Utc>,
    trace: &str,
    key: &str,
    run_kind: &str,
    benefit: bool,
    requester: Option<&str>,
) -> crate::store::TraceEventRow {
    let mut p = serde_json::json!({
        "action_executed": "speak",
        "benefit_exchanged": benefit,
        "requester_kind": "other",
        "run_kind": run_kind,
    });
    if let Some(r) = requester {
        p["requester_id"] = serde_json::json!(r);
    }
    at(t, trace, "pc-agent", key, E::ActionResult, 0, p)
}

async fn body<B>(b: &B, s: &str)
where
    B: crate::store::Backend + crate::ceg::ReadEngine + Sync,
{
    let k = format!("ciris-keyring:k-{s}");
    let other = format!("ciris-keyring:other-{s}");
    let from = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
    let to = from + Duration::minutes(10);
    let m = |n: i64| from + Duration::minutes(n);
    let id = |n: &str| format!("pc-{n}-{s}");
    let rows = vec![
        action(m(2), &id("a1"), &k, "production", true, Some("r-A")),
        action(m(3), &id("a2"), &k, "production", true, Some("r-A")),
        action(to, &id("b"), &k, "production", true, Some("r-B")),
        action(from, &id("f"), &k, "production", true, Some("r-F")),
        action(m(4), &id("late"), &k, "production", true, Some("r-L")),
        at(
            to + Duration::microseconds(1),
            &id("late"),
            "pc-agent",
            &k,
            E::DmaResults,
            1,
            serde_json::json!({"pdma_plausibility_score": 0.5}),
        ),
        action(m(5), &id("nobenefit"), &k, "production", false, Some("r-N")),
        action(m(5), &id("qa"), &k, "qa", true, Some("r-Q")),
        action(m(5), &id("mock"), &k, "mock", true, Some("r-M")),
        action(m(6), &id("anon"), &k, "production", true, None),
        action(m(60), &id("outside"), &k, "production", true, Some("r-O")),
        action(m(5), &id("other"), &other, "production", true, Some("r-Z")),
    ];
    b.insert_trace_events_batch(&rows)
        .await
        .unwrap_or_else(|e| panic!("people count: insert: {e}"));

    let w = CompletedWindow::new(from, to).unwrap();
    let n = crate::ceg::ReadEngine::distinct_requesters(b, &k, w)
        .await
        .unwrap_or_else(|e| panic!("people count: {e}"));
    assert_eq!(
        n, 2,
        "r-A once however many traces; r-B at `to`; no one else"
    );

    // The other agent's own count is its own.
    let z = crate::ceg::ReadEngine::distinct_requesters(b, &other, w)
        .await
        .unwrap();
    assert_eq!(z, 1, "another agent's count");

    // An empty window is 0, not an error.
    let empty = CompletedWindow::new(m(100), m(110)).unwrap();
    assert_eq!(
        crate::ceg::ReadEngine::distinct_requesters(b, &k, empty)
            .await
            .unwrap(),
        0
    );

    // The three production kinds all count; a person is counted once across
    // them.
    let k3 = format!("ciris-keyring:three-{s}");
    b.insert_trace_events_batch(&[
        action(m(1), &id("p1"), &k3, "production", true, Some("r-1")),
        action(m(2), &id("p2"), &k3, "prod-personal", true, Some("r-2")),
        action(m(3), &id("p3"), &k3, "prod-managed", true, Some("r-3")),
        action(m(4), &id("p4"), &k3, "prod-managed", true, Some("r-1")),
    ])
    .await
    .unwrap();
    assert_eq!(
        crate::ceg::ReadEngine::distinct_requesters(b, &k3, w)
            .await
            .unwrap(),
        3,
        "production, prod-personal and prod-managed"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn the_people_count_is_distinct_production_benefit_in_the_window_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    body(&b, &uuid::Uuid::new_v4().simple().to_string()).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn the_people_count_is_distinct_production_benefit_in_the_window_postgres() {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::empty_dsn() else {
        return;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    body(&b, &uuid::Uuid::new_v4().simple().to_string()).await
}
