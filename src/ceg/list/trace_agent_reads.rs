//! v62.0.5 (RATCHET crc-v1e §7) -- the reads a scorer that selects by agent
//! identity reference needs, both backends:
//!
//! - `TraceFilter::agent_identity_ref` narrows a trace listing to one agent's
//!   traces, composes with `completed_window`, and never matches a trace kept
//!   local (signed by the name its agent wrote);
//! - `ReadEngine::trace_agents` lists the distinct identity references of the
//!   traces admitted in a window, sorted, and names no agent for a kept-local
//!   trace or a trace admitted outside the window.

use base64::Engine as _;

use super::trace_schema_v4_summary::row;
use crate::read::{CompletedWindow, TimeWindow, TraceFilter};
use crate::schema::ReasoningEventType as E;
use crate::scope::CallerScope;

/// An identity reference: the thumbprint URI of the hybrid key the test
/// support derives for `key_id`.
fn reference_of(key_id: &str) -> String {
    let (ed, mldsa) = crate::federation::tier_ingest::test_support::hybrid_pubkeys(key_id);
    let b64 = base64::engine::general_purpose::STANDARD;
    let ed = b64.decode(ed).unwrap();
    let mldsa = b64.decode(mldsa.unwrap()).unwrap();
    let composite = ciris_crypto::composite::CompositePublicKey::from_halves(&mldsa, &ed).unwrap();
    let r = crate::ceremony::identity_ref_of(&composite);
    assert!(ciris_verify_core::edition2::is_identity_ref(&r));
    r
}

fn signed_by(
    trace: &str,
    agent: &str,
    key: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> crate::store::TraceEventRow {
    crate::store::TraceEventRow {
        signing_key_id: key.to_owned(),
        ts: at,
        ..row(
            trace,
            agent,
            E::ActionResult,
            0,
            serde_json::json!({"action_executed": "speak"}),
        )
    }
}

async fn pause() {
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
}

async fn ids<B>(b: &B, f: TraceFilter) -> Vec<String>
where
    B: crate::ceg::ReadEngine + Sync,
{
    let mut v: Vec<String> =
        crate::ceg::ReadEngine::list_trace_summaries(b, f, None, 100, CallerScope::Unauthenticated)
            .await
            .unwrap_or_else(|e| panic!("agent reads: list: {e}"))
            .items
            .into_iter()
            .map(|t| t.trace_id)
            .collect();
    v.sort();
    v
}

/// The name a node that was upgraded still holds as an earlier-form
/// hybrid `federation_keys` row (rule 2): planted by SQL by each backend.
fn named_key(s: &str) -> String {
    format!("ciris-agent-named-{s}")
}

async fn body<B>(b: &B, s: &str)
where
    B: crate::store::Backend + crate::ceg::ReadEngine + Sync,
{
    let ref_n = reference_of(&named_key(s));
    let (ref_a, ref_b, ref_c) = (
        reference_of(&format!("ar-a-{s}")),
        reference_of(&format!("ar-b-{s}")),
        reference_of(&format!("ar-c-{s}")),
    );
    assert!(ref_a != ref_b && ref_b != ref_c && ref_a != ref_c);
    let id = |n: &str| format!("ar-{n}-{s}");
    let agent = |n: &str| format!("ar-agent-{n}-{s}");
    let t0 = chrono::Utc::now();

    // Agent C is admitted BEFORE the window opens.
    b.insert_trace_events_batch(&[signed_by(&id("c1"), &agent("c"), &ref_c, t0)])
        .await
        .unwrap();
    pause().await;
    let opens = chrono::Utc::now();
    pause().await;
    // Inside the window: A twice (an hour apart on the signed clock), B once,
    // and one trace kept local (signed by the name its agent wrote).
    b.insert_trace_events_batch(&[
        signed_by(
            &id("a1"),
            &agent("a"),
            &ref_a,
            t0 + chrono::Duration::minutes(10),
        ),
        signed_by(
            &id("a2"),
            &agent("a"),
            &ref_a,
            t0 + chrono::Duration::minutes(70),
        ),
        signed_by(
            &id("b1"),
            &agent("b"),
            &ref_b,
            t0 + chrono::Duration::minutes(20),
        ),
        signed_by(
            &id("n1"),
            &agent("n"),
            &named_key(s),
            t0 + chrono::Duration::minutes(40),
        ),
        signed_by(
            &id("local"),
            &agent("l"),
            &format!("ciris-agent-kept-local-{s}"),
            t0 + chrono::Duration::minutes(30),
        ),
    ])
    .await
    .unwrap();
    pause().await;
    let closes = chrono::Utc::now();

    // ── the filter ──
    let only = |r: &str| TraceFilter {
        agent_identity_ref: Some(r.to_owned()),
        ..Default::default()
    };
    assert_eq!(
        ids(b, only(&ref_a)).await,
        vec![id("a1"), id("a2")],
        "filter: only agent A's traces"
    );
    assert_eq!(
        ids(b, only(&ref_b)).await,
        vec![id("b1")],
        "filter: only B's"
    );
    assert_eq!(
        ids(b, only(&ref_c)).await,
        vec![id("c1")],
        "filter: only C's"
    );
    // Rule 2: a held named key whose summaries read thumbprint(x): filtering
    // by thumbprint(x) returns those traces.
    assert_eq!(
        ids(b, only(&ref_n)).await,
        vec![id("n1")],
        "filter: the held named key's traces, by its thumbprint"
    );
    assert!(
        ids(b, only(&format!("ciris-agent-kept-local-{s}")))
            .await
            .is_empty(),
        "a name is not a reference: the kept-local trace's own name matches nothing"
    );
    // Narrowed by the completed window: A's first trace completes at +10m,
    // its second at +70m.
    let w = |from_m: i64, to_m: i64| CompletedWindow {
        from: t0 + chrono::Duration::minutes(from_m),
        to: t0 + chrono::Duration::minutes(to_m),
    };
    let narrowed = ids(
        b,
        TraceFilter {
            agent_identity_ref: Some(ref_a.clone()),
            completed_window: Some(w(60, 90)),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(narrowed, vec![id("a2")], "filter AND completed_window");
    let none = ids(
        b,
        TraceFilter {
            agent_identity_ref: Some(ref_b.clone()),
            completed_window: Some(w(60, 90)),
            ..Default::default()
        },
    )
    .await;
    assert!(none.is_empty(), "B has nothing completing in that window");
    // A kept-local trace never matches a reference filter, and a reference
    // no trace carries matches nothing.
    let local_listed = ids(
        b,
        TraceFilter {
            agent_id_hash: Some(agent("l")),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        local_listed,
        vec![id("local")],
        "the kept-local trace is held"
    );
    for r in [&ref_a, &ref_b, &ref_c] {
        assert!(
            !ids(b, only(r)).await.contains(&id("local")),
            "a kept-local trace never matches a reference"
        );
    }
    assert!(ids(b, only(&reference_of(&format!("ar-nobody-{s}"))))
        .await
        .is_empty());

    // ── trace_agents ──
    let mut want = vec![ref_a.clone(), ref_b.clone(), ref_n.clone()];
    want.sort();
    let got = crate::ceg::ReadEngine::trace_agents(
        b,
        TimeWindow::new(opens, closes).unwrap(),
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap_or_else(|e| panic!("trace_agents: {e}"));
    assert_eq!(
        got, want,
        "exactly the three in-window references, sorted; C (outside) and the \
         kept-local trace (a name) are not agents"
    );
    let wide = crate::ceg::ReadEngine::trace_agents(
        b,
        TimeWindow::new(t0 - chrono::Duration::seconds(1), closes).unwrap(),
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap();
    for r in [&ref_a, &ref_b, &ref_c, &ref_n] {
        assert!(wide.contains(r), "a wide window holds {r}");
    }
    // The property: every summary is returned by filtering on its own
    // reference, and `trace_agents` is exactly the set of non-null references.
    let all = crate::ceg::ReadEngine::list_trace_summaries(
        b,
        TraceFilter::default(),
        None,
        100,
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap()
    .items;
    let mut refs = std::collections::BTreeSet::new();
    for t in &all {
        if let Some(r) = &t.agent_identity_ref {
            refs.insert(r.clone());
            assert!(
                ids(b, only(r)).await.contains(&t.trace_id),
                "filtering by {r} returns {}",
                t.trace_id
            );
        }
    }
    assert_eq!(
        wide,
        refs.into_iter().collect::<Vec<_>>(),
        "trace_agents is the set of non-null references"
    );
    assert!(
        wide.windows(2).all(|p| p[0] < p[1]),
        "sorted ascending, distinct: {wide:?}"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn agent_identity_filter_and_trace_agents_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    let s = uuid::Uuid::new_v4().simple().to_string();
    let named = named_key(&s);
    let (ed, mldsa) = crate::federation::tier_ingest::test_support::hybrid_pubkeys(&named);
    b.write(move |c| {
        c.execute(
            "INSERT INTO federation_keys (key_id, pubkey_ed25519_base64, \
                pubkey_ml_dsa_65_base64, algorithm, identity_type, identity_ref, valid_from, \
                registration_envelope, original_content_hash, scrub_signature_classical, \
                scrub_key_id, scrub_timestamp, persist_row_hash, admitted_at) \
             VALUES (?1, ?2, ?3, 'hybrid', 'agent', ?1, '2026-01-01T00:00:00+00:00', '{}', \
                zeroblob(32), 'c2ln', ?1, '2026-01-01T00:00:00+00:00', ?4, \
                '2026-01-01T00:00:00+00:00')",
            rusqlite::params![named, ed, mldsa, "0".repeat(64)],
        )
    })
    .await
    .unwrap_or_else(|e| panic!("plant the earlier-form row: {e}"));
    body(&b, &s).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn agent_identity_filter_and_trace_agents_postgres() {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::empty_dsn() else {
        return;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    let s = uuid::Uuid::new_v4().simple().to_string();
    let named = named_key(&s);
    let (ed, mldsa) = crate::federation::tier_ingest::test_support::hybrid_pubkeys(&named);
    b.get_client()
        .await
        .unwrap()
        .execute(
            "INSERT INTO cirislens.federation_keys (key_id, pubkey_ed25519_base64, \
                pubkey_ml_dsa_65_base64, algorithm, identity_type, identity_ref, valid_from, \
                registration_envelope, original_content_hash, scrub_signature_classical, \
                scrub_key_id, scrub_timestamp, persist_row_hash, admitted_at) \
             VALUES ($1, $2, $3, 'hybrid', 'agent', $1, '2026-01-01T00:00:00Z', '{}', '\\x00', \
                'sig', $1, '2026-01-01T00:00:01Z', 'h', '2026-01-01T00:00:01Z')",
            &[&named, &ed, &mldsa],
        )
        .await
        .unwrap_or_else(|e| panic!("plant the earlier-form row: {e}"));
    body(&b, &s).await
}
