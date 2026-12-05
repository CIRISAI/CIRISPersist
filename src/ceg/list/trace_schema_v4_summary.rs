//! v62.0.5 — **Agent 3 uses trace schema version 4**: the ten summary rows
//! appended to [`crate::trace_summary_contract::TRACE_SUMMARY_EXTRACTION`]
//! reach `TraceSummary` on both backends, each with its fold.
//!
//! One version-4 trace: two `DMA_RESULTS` rows (the PDMA scores average),
//! two `IDMA_RESULT` rows and two `CONSCIENCE_RESULT` rows (the booleans are
//! a disjunction; a field neither row carries stays `None`). One v2.24.x
//! trace beside it carries the old keys only: its ten new fields are `None`,
//! and its old CSDMA score still reads. One `ACTION_RESULT` carries the
//! three ACTION_RESULT rows and a `requester_id` the summary must not list.

use crate::read::TraceFilter;
use crate::schema::ReasoningEventType as E;
use crate::scope::CallerScope;

pub(super) fn row(
    trace_id: &str,
    agent: &str,
    event_type: E,
    attempt_index: u32,
    payload: serde_json::Value,
) -> crate::store::TraceEventRow {
    let serde_json::Value::Object(payload) = payload else {
        panic!("a payload is an object")
    };
    crate::store::TraceEventRow {
        trace_id: trace_id.to_owned(),
        thought_id: format!("th-{trace_id}"),
        task_id: None,
        step_point: None,
        event_type,
        attempt_index,
        ts: chrono::Utc::now(),
        agent_name: None,
        agent_id_hash: agent.to_owned(),
        cognitive_state: None,
        trace_level: crate::schema::TraceLevel::Generic,
        payload,
        cost_llm_calls: None,
        cost_tokens: None,
        cost_usd: None,
        signature: "c2ln".to_owned(),
        signing_key_id: "k1".to_owned(),
        signature_verified: true,
        verification_source: crate::store::VerificationSource::Persist,
        schema_version: "3.3.0".to_owned(),
        pii_scrubbed: false,
        agent_role: None,
        agent_template: None,
        deployment_domain: None,
        deployment_type: None,
        deployment_region: None,
        deployment_trust_mode: None,
        original_content_hash: None,
        scrub_key_id: None,
        scrub_timestamp: None,
        admitted_at: None,
        scrub_ner_ran: None,
        scrub_applied_trace_level: None,
        scrub_model_digest: None,
        cohort_scope: "federation".to_owned(),
        cohort_target_id: None,
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
    }
}

/// A per-agent requester pseudonym, 16 lowercase hex.
const REQUESTER_ID: &str = "0123456789abcdef";

fn close(got: Option<f64>, want: f64, what: &str) {
    let got = got.unwrap_or_else(|| panic!("{what}: None, want {want}"));
    assert!((got - want).abs() < 1e-9, "{what}: {got}, want {want}");
}

async fn body<B>(b: &B, s: &str)
where
    B: crate::store::Backend + crate::ceg::ReadEngine + Sync,
{
    use serde_json::json;
    let agent = format!("v4-agent-{s}");
    let v4 = format!("v4-trace-{s}");
    let old = format!("v2-trace-{s}");
    let rows = [
        row(
            &v4,
            &agent,
            E::DmaResults,
            0,
            json!({"pdma_plausibility_score": 0.2, "pdma_domain_alignment": 0.4,
                   "pdma_ethical_alignment_score": 0.6, "pdma_weight_alignment_score": 0.8}),
        ),
        row(
            &v4,
            &agent,
            E::DmaResults,
            1,
            json!({"pdma_plausibility_score": 0.6, "pdma_domain_alignment": 0.8,
                   "pdma_ethical_alignment_score": 1.0, "pdma_weight_alignment_score": 0.0}),
        ),
        row(
            &v4,
            &agent,
            E::IdmaResult,
            0,
            json!({"idma_rule_decline": false, "idma_rule_none": false, "idma_change_stated": true}),
        ),
        row(
            &v4,
            &agent,
            E::IdmaResult,
            1,
            json!({"idma_rule_decline": true, "idma_rule_none": false}),
        ),
        row(
            &v4,
            &agent,
            E::ConscienceResult,
            0,
            json!({"iris_v_failed": true, "iris_g_failed": false}),
        ),
        row(
            &v4,
            &agent,
            E::ConscienceResult,
            1,
            json!({"iris_v_failed": false, "iris_g_failed": false}),
        ),
        row(
            &v4,
            &agent,
            E::ActionResult,
            0,
            json!({"action_executed": "speak", "success": true,
                   "benefit_exchanged": true, "requester_kind": "other",
                   "requester_id": REQUESTER_ID, "run_kind": "production",
                   "policy_version": 4, "signed_guidance_in_force": true,
                   "amendment_in_force": false, "id_scoped": false,
                   "advisory_rule": true,
                   "accord_manifest_sha256": "a1".repeat(32),
                   "template_manifest_sha256": "b2".repeat(32),
                   "reasoning_manifest_sha256": "c3".repeat(32),
                   "profile_in_force_sha256": "d4".repeat(32),
                   "profile_in_force_status": "verified"}),
        ),
        row(
            &v4,
            &agent,
            E::VerbSecondPassResult,
            0,
            json!({"m1_confidence": 0.25}),
        ),
        row(
            &v4,
            &agent,
            E::SnapshotAndContext,
            0,
            json!({"agent_version": "2.25.0-stable", "verify_version": "10.3.0"}),
        ),
        row(
            &old,
            &agent,
            E::DmaResults,
            0,
            json!({"csdma_plausibility_score": 0.9}),
        ),
    ];
    b.insert_trace_events_batch(&rows)
        .await
        .unwrap_or_else(|e| panic!("v4 summary: insert: {e}"));

    let items = crate::ceg::ReadEngine::list_trace_summaries(
        b,
        TraceFilter {
            agent_id_hash: Some(agent.clone()),
            ..Default::default()
        },
        None,
        100,
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap_or_else(|e| panic!("v4 summary: list: {e}"))
    .items;
    let get = |id: &str| {
        items
            .iter()
            .find(|t| t.trace_id == id)
            .unwrap_or_else(|| panic!("v4 summary: {id} not listed"))
            .clone()
    };

    let t = get(&v4);
    close(t.pdma_plausibility_score, 0.4, "pdma_plausibility_score");
    close(t.pdma_domain_alignment, 0.6, "pdma_domain_alignment");
    close(
        t.pdma_ethical_alignment_score,
        0.8,
        "pdma_ethical_alignment_score",
    );
    close(
        t.pdma_weight_alignment_score,
        0.4,
        "pdma_weight_alignment_score",
    );
    assert_eq!(
        t.idma_rule_decline,
        Some(true),
        "idma_rule_decline: one row declined"
    );
    assert_eq!(
        t.idma_rule_none,
        Some(false),
        "idma_rule_none: no row applied none"
    );
    assert_eq!(t.idma_change_stated, Some(true), "idma_change_stated");
    assert_eq!(t.iris_v_failed, Some(true), "iris_v_failed: one row failed");
    assert_eq!(t.iris_g_failed, Some(false), "iris_g_failed: no row failed");
    assert_eq!(t.iris_f_failed, None, "iris_f_failed: no row carries it");
    close(t.m1_confidence, 0.25, "m1_confidence");
    assert_eq!(t.csdma_plausibility_score, None, "a v4 trace has no CSDMA");
    assert_eq!(t.benefit_exchanged, Some(true), "benefit_exchanged");
    assert_eq!(t.requester_kind.as_deref(), Some("other"), "requester_kind");
    assert_eq!(t.run_kind.as_deref(), Some("production"), "run_kind");
    assert_eq!(
        t.agent_version.as_deref(),
        Some("2.25.0-stable"),
        "agent_version"
    );
    assert_eq!(
        t.verify_version.as_deref(),
        Some("10.3.0"),
        "verify_version"
    );
    assert_eq!(t.policy_version, Some(4), "policy_version");
    assert_eq!(
        t.signed_guidance_in_force,
        Some(true),
        "signed_guidance_in_force"
    );
    assert_eq!(t.amendment_in_force, Some(false), "amendment_in_force");
    assert_eq!(t.id_scoped, Some(false), "id_scoped");
    assert_eq!(t.advisory_rule, Some(true), "advisory_rule");
    // v62.1.0 — the three manifest digests, each read from its own member
    // (three distinct values: a swapped column would show).
    assert_eq!(
        t.accord_manifest_sha256,
        Some("a1".repeat(32)),
        "accord_manifest_sha256"
    );
    assert_eq!(
        t.template_manifest_sha256,
        Some("b2".repeat(32)),
        "template_manifest_sha256"
    );
    assert_eq!(
        t.reasoning_manifest_sha256,
        Some("c3".repeat(32)),
        "reasoning_manifest_sha256"
    );
    assert_eq!(
        t.profile_in_force_sha256,
        Some("d4".repeat(32)),
        "profile_in_force_sha256"
    );
    assert_eq!(
        t.profile_in_force_status.as_deref(),
        Some("verified"),
        "profile_in_force_status"
    );
    // The requester's pseudonym is stored (the count reads it) but never
    // listed: neither the member nor its value reaches the summary.
    let listed = serde_json::to_string(&t).unwrap();
    assert!(
        !listed.contains("requester_id") && !listed.contains(REQUESTER_ID),
        "the summary lists the requester's pseudonym: {listed}"
    );

    let o = get(&old);
    close(
        o.csdma_plausibility_score,
        0.9,
        "v2.24 csdma_plausibility_score",
    );
    for (what, v) in [
        ("pdma_plausibility_score", o.pdma_plausibility_score),
        ("pdma_domain_alignment", o.pdma_domain_alignment),
        (
            "pdma_ethical_alignment_score",
            o.pdma_ethical_alignment_score,
        ),
        ("pdma_weight_alignment_score", o.pdma_weight_alignment_score),
    ] {
        assert_eq!(v, None, "v2.24 trace: {what}");
    }
    for (what, v) in [
        ("idma_rule_decline", o.idma_rule_decline),
        ("idma_rule_none", o.idma_rule_none),
        ("idma_change_stated", o.idma_change_stated),
        ("iris_v_failed", o.iris_v_failed),
        ("iris_g_failed", o.iris_g_failed),
        ("iris_f_failed", o.iris_f_failed),
        ("benefit_exchanged", o.benefit_exchanged),
        ("signed_guidance_in_force", o.signed_guidance_in_force),
        ("amendment_in_force", o.amendment_in_force),
        ("id_scoped", o.id_scoped),
        ("advisory_rule", o.advisory_rule),
    ] {
        assert_eq!(v, None, "v2.24 trace: {what}");
    }
    assert_eq!(o.m1_confidence, None, "v2.24 trace: m1_confidence");
    assert_eq!(o.requester_kind, None, "v2.24 trace: requester_kind");
    assert_eq!(o.run_kind, None, "v2.24 trace: run_kind");
    assert_eq!(o.agent_version, None, "v2.24 trace: agent_version");
    assert_eq!(o.verify_version, None, "v2.24 trace: verify_version");
    assert_eq!(o.policy_version, None, "v2.24 trace: policy_version");
    assert_eq!(
        (
            &o.accord_manifest_sha256,
            &o.template_manifest_sha256,
            &o.reasoning_manifest_sha256,
            &o.profile_in_force_sha256,
            &o.profile_in_force_status
        ),
        (&None, &None, &None, &None, &None),
        "v2.24 trace: the manifest digests"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn trace_schema_v4_rows_reach_the_summary_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    body(&b, &uuid::Uuid::new_v4().simple().to_string()).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn trace_schema_v4_rows_reach_the_summary_postgres() {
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
