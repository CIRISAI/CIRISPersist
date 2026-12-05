//! v62.0.5 — **Agent 3 uses trace schema version 4**, against the agent's
//! own sealed traces.
//!
//! The fixtures are batches from CIRISAgent 2.25.0 (feat/m4-next-design @
//! cea818faf), copied byte-exact: two from its mock accord_metrics run (one
//! at `generic`, one at `detailed`) and three from a live smoke (qwen3.6-35b
//! on public-rubric test questions, `detailed`), chosen for what the mock
//! cannot produce: a rule that acted, a declined rule with a failed IRIS-G
//! shard and an overridden action, and a stated change. Two more are from
//! RATCHET's mock run on the agent's 24a8049f (`detailed`), which carries
//! ACTION_RESULT `requester_kind` / `requester_id` / `benefit_exchanged`
//! and CONSCIENCE_RESULT `iris_f.draft_declines`: one with requester kind
//! `other`, one `owner`. Two from its mock run on d4147c05 carry the
//! version and policy members, one with signed guidance and an amendment
//! in force, one with an amendment in force. They are sealed by Server 0.5.255's
//! lens-core, which stamps `trace_schema_version` "3.0.0" and declares no
//! `deployment_profile.trace_format_version`: their COMPONENTS carry the
//! format-4 members, the trace envelope does not. So they witness that the
//! ten summary rows read the agent's real payload names; a whole trace that
//! declares 4.0.0 only comes from a 0.6 seal.
#![cfg(feature = "sqlite")]

use ciris_persist::schema::trace_format::{check_trace_format, TRACE_FORMAT_V4_0_0_PIN};
use ciris_persist::schema::{BatchEnvelope, BatchEvent, CompleteTrace};
use ciris_persist::store::Backend as _;
use ciris_persist::trace_summary_contract::{summary_fields, Agg};
use serde_json::Value;

const FIXTURES: [(&str, &str); 9] = [
    (
        "mock generic",
        include_str!("fixtures/trace_format/agent_2_25_0_mock_generic.json"),
    ),
    (
        "mock detailed",
        include_str!("fixtures/trace_format/agent_2_25_0_mock_detailed.json"),
    ),
    (
        "live act",
        include_str!("fixtures/trace_format/agent_2_25_0_live_act.json"),
    ),
    (
        "live decline, iris_g failed",
        include_str!("fixtures/trace_format/agent_2_25_0_live_decline_iris_g_failed.json"),
    ),
    (
        "live change stated",
        include_str!("fixtures/trace_format/agent_2_25_0_live_change_stated.json"),
    ),
    (
        "24a8049f mock, requester other",
        include_str!("fixtures/trace_format/agent_2_25_0_24a8049f_mock_requester_other.json"),
    ),
    (
        "24a8049f mock, requester owner",
        include_str!("fixtures/trace_format/agent_2_25_0_24a8049f_mock_requester_owner.json"),
    ),
    (
        "d4147c05 mock, owner, guidance and amendment in force",
        include_str!(
            "fixtures/trace_format/agent_2_25_0_d4147c05_mock_owner_guidance_amendment.json"
        ),
    ),
    (
        "d4147c05 mock, other, amendment in force",
        include_str!("fixtures/trace_format/agent_2_25_0_d4147c05_mock_other_amendment.json"),
    ),
];

/// The agent's d4147c05 batches carry the seven version and policy members
/// (two with a policy fact TRUE), so the round trip checks real values, not
/// only absence.
#[test]
fn the_d4147c05_fixtures_carry_the_version_and_policy_members() {
    for (name, batch) in &FIXTURES[7..] {
        let t = trace(batch);
        let data = |et: &str| {
            &t.components
                .iter()
                .find(|c| c.event_type.as_str() == et)
                .unwrap_or_else(|| panic!("{name}: a {et}"))
                .data
        };
        let snap = data("SNAPSHOT_AND_CONTEXT");
        assert!(
            snap.get("agent_version").is_some_and(|v| v.is_string()),
            "{name}"
        );
        assert!(
            snap.get("verify_version").is_some_and(|v| v.is_string()),
            "{name}"
        );
        let act = data("ACTION_RESULT");
        assert!(
            act.get("policy_version").is_some_and(|v| v.is_i64()),
            "{name}"
        );
        for f in [
            "signed_guidance_in_force",
            "amendment_in_force",
            "id_scoped",
            "advisory_rule",
        ] {
            assert!(act.get(f).is_some_and(|v| v.is_boolean()), "{name}: {f}");
        }
        assert_eq!(act["amendment_in_force"], Value::Bool(true), "{name}");
    }
}

/// The agent's 24a8049f batches carry the three ACTION_RESULT members
/// (`benefit_exchanged` false: a mock run cannot exchange one) and
/// CONSCIENCE_RESULT `iris_f.draft_declines`, and still pass the gate.
/// Their `requester_id` is stored with the row and never listed: neither
/// the member nor its value reaches the summary.
#[tokio::test]
async fn the_requester_members_read_back_and_the_pseudonym_is_never_listed() {
    let b = ciris_persist::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    let mut kinds = Vec::new();
    let mut draft_declines_seen = false;
    for (name, batch) in &FIXTURES[5..] {
        let t = trace(batch);
        check_trace_format(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
        let action = t
            .components
            .iter()
            .find(|c| c.event_type.as_str() == "ACTION_RESULT")
            .unwrap_or_else(|| panic!("{name}: an ACTION_RESULT"));
        let id = action.data["requester_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: the agent sealed a requester_id"));
        assert!(
            id.len() == 16
                && id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "{name}: requester_id {id}"
        );
        draft_declines_seen |= t.components.iter().any(|c| {
            c.event_type.as_str() == "CONSCIENCE_RESULT"
                && c.data
                    .get("iris_f")
                    .and_then(|f| f.get("draft_declines"))
                    .is_some()
        });

        let rows = ciris_persist::store::decompose::decompose(&t)
            .unwrap()
            .events;
        b.insert_trace_events_batch(&rows).await.unwrap();
        let items = ciris_persist::ceg::ReadEngine::list_trace_summaries(
            &b,
            ciris_persist::read::TraceFilter {
                agent_id_hash: Some(t.agent_id_hash.clone()),
                ..Default::default()
            },
            None,
            100,
            ciris_persist::scope::CallerScope::Unauthenticated,
        )
        .await
        .unwrap()
        .items;
        let s = items
            .iter()
            .find(|s| s.trace_id == t.trace_id)
            .unwrap_or_else(|| panic!("{name}: the trace is listed"));
        assert_eq!(s.benefit_exchanged, Some(false), "{name}");
        assert_eq!(s.run_kind.as_deref(), Some("mock"), "{name}");
        kinds.push(s.requester_kind.clone().unwrap_or_default());
        let listed = serde_json::to_string(&items).unwrap();
        assert!(
            !listed.contains("requester_id") && !listed.contains(id),
            "{name}: the listing carries the requester's pseudonym"
        );
    }
    kinds.sort();
    kinds.dedup();
    assert_eq!(kinds, ["other", "owner"], "both requester kinds read back");
    assert!(
        draft_declines_seen,
        "a fixture carries iris_f.draft_declines"
    );
}

/// The trace schema version 4 aliases: the ten every fixture carries, the
/// three ACTION_RESULT requester rows (24a8049f) and the seven version and
/// policy rows (650ad94b). Fixtures sealed before a row's members existed
/// must read `None` for it.
const V4: [&str; 26] = [
    "pdma_plausibility_score",
    "pdma_domain_alignment",
    "pdma_ethical_alignment_score",
    "pdma_weight_alignment_score",
    "idma_rule_decline",
    "idma_rule_none",
    "idma_change_stated",
    "iris_v_failed",
    "iris_g_failed",
    "iris_f_failed",
    "m1_confidence",
    "benefit_exchanged",
    "requester_kind",
    "run_kind",
    "agent_version",
    "verify_version",
    "policy_version",
    "signed_guidance_in_force",
    "amendment_in_force",
    "id_scoped",
    "advisory_rule",
    "accord_manifest_sha256",
    "template_manifest_sha256",
    "reasoning_manifest_sha256",
    "profile_in_force_sha256",
    "profile_in_force_status",
];

/// The rows every fixture must carry. The other V4 rows are checked when a
/// fixture carries them, and must read `None` when it does not.
const CARRIED_BY_EVERY_FIXTURE: [&str; 11] = [
    "pdma_plausibility_score",
    "pdma_domain_alignment",
    "pdma_ethical_alignment_score",
    "pdma_weight_alignment_score",
    "idma_rule_decline",
    "idma_rule_none",
    "idma_change_stated",
    "iris_v_failed",
    "iris_g_failed",
    "iris_f_failed",
    "run_kind",
];

fn trace(batch: &str) -> CompleteTrace {
    let env = BatchEnvelope::from_json(batch.as_bytes()).expect("persist admits the batch");
    let BatchEvent::CompleteTrace { trace, .. } = &env.events[0];
    trace.clone()
}

#[test]
fn the_agents_batches_parse_and_pass_the_format_gate() {
    for (name, batch) in FIXTURES {
        let t = trace(batch);
        assert_eq!(t.trace_schema_version.as_str(), "3.0.0", "{name}");
        check_trace_format(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// The live fixtures carry what the round trip must see TRUE at least once
/// (the mock set carries every boolean false or absent).
#[test]
fn the_live_fixtures_carry_true_rule_and_shard_outcomes() {
    for (member, event_type) in [
        ("idma_rule_decline", "IDMA_RESULT"),
        ("idma_rule_none", "IDMA_RESULT"),
        ("idma_change_stated", "IDMA_RESULT"),
        ("iris_g_failed", "CONSCIENCE_RESULT"),
    ] {
        let seen = FIXTURES.iter().any(|(_, batch)| {
            trace(batch).components.iter().any(|c| {
                c.event_type.as_str() == event_type
                    && c.data.get(member) == Some(&Value::Bool(true))
            })
        });
        assert!(seen, "no fixture carries {member} true");
    }
}

/// Each format-4 member a summary row reads is a property of its event's
/// data definition in the vendored 4.0.0 file.
#[test]
fn every_v4_row_is_a_member_of_the_vendored_format() {
    let schema: Value = serde_json::from_str(TRACE_FORMAT_V4_0_0_PIN.schema).unwrap();
    let def = |et: &str| match et {
        "DMA_RESULTS" => "DmaResultsData",
        "IDMA_RESULT" => "IdmaResultData",
        "CONSCIENCE_RESULT" => "ConscienceResultData",
        "ACTION_RESULT" => "ActionResultData",
        "SNAPSHOT_AND_CONTEXT" => "SnapshotAndContextData",
        "VERB_SECOND_PASS_RESULT" => "VerbSecondPassResultData",
        other => panic!("no v4 row reads {other}"),
    };
    for f in summary_fields().iter().filter(|f| V4.contains(&f.alias)) {
        let props = &schema["definitions"][def(f.event_type)]["properties"];
        assert!(
            props.get(f.flat_path).is_some(),
            "{}::{} is not in the vendored 4.0.0 format",
            f.event_type,
            f.flat_path
        );
    }
    assert_eq!(
        summary_fields()
            .iter()
            .filter(|f| V4.contains(&f.alias))
            .count(),
        26
    );
}

/// The agent's real components, decomposed and stored, read back through
/// `list_trace_summaries` with each V4 field equal to the value
/// its component carries.
#[tokio::test]
async fn the_agents_components_reach_the_ten_summary_fields() {
    // One store per fixture: the mock generic and mock detailed batches are
    // ONE trace at two levels, so in a shared store the dedup key keeps
    // whichever came first.
    for (name, batch) in FIXTURES {
        let b = ciris_persist::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        let t = trace(batch);
        let rows = ciris_persist::store::decompose::decompose(&t)
            .unwrap()
            .events;
        b.insert_trace_events_batch(&rows).await.unwrap();

        let items = ciris_persist::ceg::ReadEngine::list_trace_summaries(
            &b,
            ciris_persist::read::TraceFilter {
                agent_id_hash: Some(t.agent_id_hash.clone()),
                ..Default::default()
            },
            None,
            100,
            ciris_persist::scope::CallerScope::Unauthenticated,
        )
        .await
        .unwrap()
        .items;
        let s = items
            .iter()
            .find(|s| s.trace_id == t.trace_id)
            .unwrap_or_else(|| panic!("{name}: the trace is listed"));
        let got = serde_json::to_value(s).unwrap();

        for f in summary_fields().iter().filter(|f| V4.contains(&f.alias)) {
            let carried = t
                .components
                .iter()
                .find(|c| c.event_type.as_str() == f.event_type)
                .and_then(|c| c.data.get(f.flat_path));
            let Some(want) = carried else {
                assert!(
                    !CARRIED_BY_EVERY_FIXTURE.contains(&f.alias),
                    "{name}: the agent's {} carries {}",
                    f.event_type,
                    f.flat_path
                );
                assert!(
                    got.get(f.alias).is_none_or(Value::is_null),
                    "{name}: {} reads {:?} though no component carries it",
                    f.alias,
                    got.get(f.alias)
                );
                continue;
            };
            match f.agg {
                Agg::AvgF64 => {
                    let (w, g) = (want.as_f64().unwrap(), got[f.alias].as_f64());
                    assert!(
                        g.is_some_and(|g| (g - w).abs() < 1e-9),
                        "{name}: {} {g:?}, the agent sent {w}",
                        f.alias
                    );
                }
                _ => assert_eq!(&got[f.alias], want, "{name}: {}", f.alias),
            }
        }
    }
}

/// A validator for one component's data definition of the vendored 4.0.0
/// format (the schema is closed per component: `additionalProperties`
/// false).
fn component_validator(definition: &str) -> jsonschema::Validator {
    let mut schema: Value = serde_json::from_str(TRACE_FORMAT_V4_0_0_PIN.schema).unwrap();
    let target = if definition.starts_with('#') {
        definition.to_owned()
    } else {
        format!("#/definitions/{definition}")
    };
    schema["$ref"] = Value::String(target);
    jsonschema::validator_for(&schema).expect("the vendored schema compiles")
}

/// crc-v1e §8 (RATCHET 35e6e4d): the call-manifest members validate, in the
/// shapes the agent seals. A call with no manifest is the word "none"; a
/// null element is refused; and the format stays closed (an unknown member
/// is refused).
#[test]
fn the_section_8_members_validate_and_the_format_stays_closed() {
    let digest = "ab".repeat(32);
    let action = component_validator("ActionResultData");
    let action_data = |digests: Value| {
        serde_json::json!({
            "run_kind": "production",
            "advisory_rule": false,
            "amendment_in_force": false,
            "benefit_exchanged": false,
            "id_scoped": false,
            "requester_kind": "none",
            "signed_guidance_in_force": false,
            "manifest_digest_alg": "sha-256",
            "thought_manifests_digest": digest,
            "call_manifest_digests": digests,
            // crc-v1e §10 (v62.1.0): required since the re-cut.
            "accord_manifest_sha256": "a1".repeat(32),
            "template_manifest_sha256": "b2".repeat(32),
            "reasoning_manifest_sha256": "c3".repeat(32),
            "profile_in_force_status": "unanchored",
        })
    };
    let ok = action_data(serde_json::json!([digest, "none"]));
    assert!(
        action.is_valid(&ok),
        "ACTION_RESULT with call_manifest_digests [digest, \"none\"]: {:?}",
        action.iter_errors(&ok).next().map(|e| e.to_string())
    );

    // (2) a null element is refused.
    let null_elem = action_data(serde_json::json!([digest, null]));
    assert!(
        !action.is_valid(&null_elem),
        "a null element of call_manifest_digests is refused"
    );

    // CONSCIENCE_RESULT: the verdict-read members, and output_of's shapes.
    let conscience = component_validator("ConscienceResultData");
    let call = "0f".repeat(16);
    let conscience_ok = serde_json::json!({
        "run_kind": "production",
        "verdict_read_stages": ["voice", "fidelity", "govrule", "govrecord"],
        "verdict_read_calls": [call],
    });
    assert!(
        conscience.is_valid(&conscience_ok),
        "CONSCIENCE_RESULT verdict_read_stages / verdict_read_calls: {:?}",
        conscience
            .iter_errors(&conscience_ok)
            .next()
            .map(|e| e.to_string())
    );
    let bad_stage = serde_json::json!({
        "run_kind": "production",
        "verdict_read_stages": ["nonsense"],
    });
    assert!(
        !conscience.is_valid(&bad_stage),
        "a verdict_read_stage outside the closed set is refused"
    );

    // A context-manifest segment's `output_of`: call ids, "engine", "unknown".
    let output_of = component_validator(
        "#/definitions/ContextManifest/properties/segments/items/properties/output_of",
    );
    assert!(output_of.is_valid(&serde_json::json!(["engine", "unknown", call])));
    assert!(!output_of.is_valid(&serde_json::json!(["nobody"])));

    // (3) an unknown member is still refused, on both.
    let mut unknown = ok.clone();
    unknown["not_a_member"] = Value::Bool(true);
    assert!(
        !action.is_valid(&unknown),
        "an unknown ACTION_RESULT member is refused"
    );
    let mut unknown_c = conscience_ok.clone();
    unknown_c["not_a_member"] = Value::Bool(true);
    assert!(
        !conscience.is_valid(&unknown_c),
        "an unknown CONSCIENCE_RESULT member is refused"
    );
}
