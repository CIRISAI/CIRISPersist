//! v62.0.5 (CIRISServer#931, RATCHET crc-v1e §5 rule 7) — the
//! `completed_window` filter: `from < completed_at <= to`, decided per
//! trace on the latest component timestamp, on both backends.
//!
//! Five traces of one agent around a window `(from, to]`:
//! - `inside`: every row inside;
//! - `at_to`: completes exactly at `to` (in: the bound is closed);
//! - `at_from`: completes exactly at `from` (out: the bound is open);
//! - `straddles`: starts before `from`, completes inside (in, WHOLE: its
//!   `started_at` is still the earlier row's, so no row was cut away);
//! - `after`: completes after `to` though it starts inside (out).

use chrono::{DateTime, Duration, TimeZone as _, Utc};

use super::trace_schema_v4_summary::row;
use crate::read::{CompletedWindow, TraceFilter};
use crate::schema::ReasoningEventType as E;
use crate::scope::CallerScope;

fn at(t: DateTime<Utc>, trace: &str, agent: &str, attempt: u32) -> crate::store::TraceEventRow {
    crate::store::TraceEventRow {
        ts: t,
        ..row(
            trace,
            agent,
            E::DmaResults,
            attempt,
            serde_json::json!({"pdma_plausibility_score": 0.5}),
        )
    }
}

async fn body<B>(b: &B, s: &str)
where
    B: crate::store::Backend + crate::ceg::ReadEngine + Sync,
{
    let agent = format!("cw-agent-{s}");
    let from = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
    let to = from + Duration::minutes(10);
    let id = |n: &str| format!("cw-{n}-{s}");
    let m = |k: i64| from + Duration::minutes(k);
    let rows = [
        at(m(2), &id("inside"), &agent, 0),
        at(m(3), &id("inside"), &agent, 1),
        at(m(5), &id("at_to"), &agent, 0),
        at(to, &id("at_to"), &agent, 1),
        at(m(-5), &id("at_from"), &agent, 0),
        at(from, &id("at_from"), &agent, 1),
        at(m(-3), &id("straddles"), &agent, 0),
        at(m(4), &id("straddles"), &agent, 1),
        at(m(8), &id("after"), &agent, 0),
        at(to + Duration::microseconds(1), &id("after"), &agent, 1),
    ];
    b.insert_trace_events_batch(&rows)
        .await
        .unwrap_or_else(|e| panic!("completed window: insert: {e}"));

    let page = crate::ceg::ReadEngine::list_trace_summaries(
        b,
        TraceFilter {
            agent_id_hash: Some(agent.clone()),
            completed_window: Some(CompletedWindow::new(from, to).unwrap()),
            ..Default::default()
        },
        None,
        100,
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap_or_else(|e| panic!("completed window: list: {e}"))
    .items;
    let mut got: Vec<String> = page.iter().map(|t| t.trace_id.clone()).collect();
    got.sort();
    let mut want = vec![id("at_to"), id("inside"), id("straddles")];
    want.sort();
    assert_eq!(got, want, "(from, to] on the latest component timestamp");

    let straddles = page.iter().find(|t| t.trace_id == id("straddles")).unwrap();
    assert_eq!(
        straddles.started_at,
        m(-3),
        "a trace in the window is listed whole, its earlier row included"
    );
    assert_eq!(straddles.completed_at, m(4));

    assert!(
        CompletedWindow::new(to, from).is_err(),
        "from must precede to"
    );
    assert!(
        CompletedWindow::new(to, to).is_err(),
        "an empty window is refused"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn completed_window_is_open_below_closed_above_per_trace_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    body(&b, &uuid::Uuid::new_v4().simple().to_string()).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn completed_window_is_open_below_closed_above_per_trace_postgres() {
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
