//! v62.0.5 (CIRISServer#931) — `TraceSummary::agent_identity_ref` on both
//! backends, through `list_trace_summaries`, `get_trace_summary` and
//! `get_trace_detail`.
//!
//! - `unheld`: signed by a name this node holds no key for: `None`. A v62
//!   node takes keys only as edition-2 `key:record` statements, projected
//!   under their identity reference, so a 2.x agent's name
//!   (`ciris-agent-…`) is unheld unless an upgraded node kept its row;
//! - `already`: signed by a key id that is itself an identity reference:
//!   that reference;
//! - `named` (sqlite): a name an UPGRADED node still holds as an
//!   earlier-form `federation_keys` row, hybrid: the composite key's
//!   thumbprint URI, never the name. Planted by SQL, since no v62 door
//!   writes such a row.

use base64::Engine as _;

use super::trace_schema_v4_summary::row;
use crate::read::TraceFilter;
use crate::schema::ReasoningEventType as E;
use crate::scope::CallerScope;

fn signed_by(trace: &str, agent: &str, key: &str) -> crate::store::TraceEventRow {
    crate::store::TraceEventRow {
        signing_key_id: key.to_owned(),
        ..row(
            trace,
            agent,
            E::ActionResult,
            0,
            serde_json::json!({"action_executed": "speak"}),
        )
    }
}

/// The thumbprint URI of the hybrid key the test support derives for
/// `key_id`, computed from its two public halves.
fn thumbprint_uri_of(key_id: &str) -> String {
    let (ed, mldsa) = crate::federation::tier_ingest::test_support::hybrid_pubkeys(key_id);
    let b64 = base64::engine::general_purpose::STANDARD;
    let ed = b64.decode(ed).unwrap();
    let mldsa = b64.decode(mldsa.unwrap()).unwrap();
    let composite = ciris_crypto::composite::CompositePublicKey::from_halves(&mldsa, &ed).unwrap();
    crate::ceremony::identity_ref_of(&composite)
}

async fn list_one<B>(b: &B, agent: &str) -> Vec<crate::read::TraceSummary>
where
    B: crate::ceg::ReadEngine + Sync,
{
    crate::ceg::ReadEngine::list_trace_summaries(
        b,
        TraceFilter {
            agent_id_hash: Some(agent.to_owned()),
            ..Default::default()
        },
        None,
        100,
        CallerScope::Unauthenticated,
    )
    .await
    .unwrap_or_else(|e| panic!("agent identity: list: {e}"))
    .items
}

async fn body<B>(b: &B, s: &str)
where
    B: crate::store::Backend + crate::ceg::ReadEngine + Sync,
{
    let agent = format!("ai-agent-{s}");
    let already = thumbprint_uri_of(&format!("other-{s}"));
    assert!(ciris_verify_core::edition2::is_identity_ref(&already));

    let id = |n: &str| format!("ai-{n}-{s}");
    b.insert_trace_events_batch(&[
        signed_by(&id("unheld"), &agent, &format!("ciris-agent-unheld-{s}")),
        signed_by(&id("already"), &agent, &already),
    ])
    .await
    .unwrap_or_else(|e| panic!("agent identity: insert: {e}"));

    let page = list_one(b, &agent).await;
    let of = |n: &str| {
        page.iter()
            .find(|t| t.trace_id == id(n))
            .unwrap_or_else(|| panic!("{n} listed"))
            .agent_identity_ref
            .clone()
    };
    assert_eq!(of("unheld"), None, "a key this node does not hold");
    assert_eq!(
        of("already"),
        Some(already.clone()),
        "a key id that is a reference"
    );

    let one =
        crate::ceg::ReadEngine::get_trace_summary(b, &id("already"), CallerScope::Unauthenticated)
            .await
            .unwrap()
            .expect("get_trace_summary");
    assert_eq!(
        one.agent_identity_ref,
        Some(already.clone()),
        "get_trace_summary"
    );
    let detail =
        crate::ceg::ReadEngine::get_trace_detail(b, &id("already"), CallerScope::Unauthenticated)
            .await
            .unwrap()
            .expect("get_trace_detail");
    assert_eq!(
        detail.summary.agent_identity_ref,
        Some(already),
        "get_trace_detail"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn agent_identity_ref_is_the_signing_keys_thumbprint_uri_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    body(&b, &uuid::Uuid::new_v4().simple().to_string()).await
}

/// An upgraded node's earlier-form hybrid row for a 2.x agent's NAMED key:
/// the summary names the agent by its composite key's thumbprint URI.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn agent_identity_ref_resolves_a_held_named_key_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    let s = uuid::Uuid::new_v4().simple().to_string();
    let named = format!("ciris-agent-bootstrap-{s}");
    let (ed, mldsa) = crate::federation::tier_ingest::test_support::hybrid_pubkeys(&named);
    let k = named.clone();
    b.write(move |c| {
        c.execute(
            "INSERT INTO federation_keys (key_id, pubkey_ed25519_base64, \
                pubkey_ml_dsa_65_base64, algorithm, identity_type, identity_ref, valid_from, \
                registration_envelope, original_content_hash, scrub_signature_classical, \
                scrub_key_id, scrub_timestamp, persist_row_hash, admitted_at) \
             VALUES (?1, ?2, ?3, 'hybrid', 'agent', ?1, '2026-01-01T00:00:00+00:00', '{}', \
                zeroblob(32), 'c2ln', ?1, '2026-01-01T00:00:00+00:00', ?4, \
                '2026-01-01T00:00:00+00:00')",
            rusqlite::params![k, ed, mldsa, "0".repeat(64)],
        )
    })
    .await
    .unwrap_or_else(|e| panic!("plant the earlier-form row: {e}"));

    let agent = format!("ai-agent-{s}");
    b.insert_trace_events_batch(&[signed_by(&format!("ai-named-{s}"), &agent, &named)])
        .await
        .unwrap();
    let page = list_one(&b, &agent).await;
    let want = thumbprint_uri_of(&named);
    assert_ne!(want, named);
    assert_eq!(page[0].agent_key_id.as_deref(), Some(named.as_str()));
    assert_eq!(
        page[0].agent_identity_ref,
        Some(want),
        "the thumbprint URI, not the name"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn agent_identity_ref_is_the_signing_keys_thumbprint_uri_postgres() {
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
