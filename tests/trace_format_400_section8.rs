//! v62.0.5 — trace format 4.0.0 at blob a678e501 (CIRISAgent@f20bbe087, the
//! file RATCHET locked in crc-v1e §8). Fixtures are the agent's own detailed
//! traces from a 0.6 node (agent head 186fdd7f7, schema blob unchanged),
//! egress-filtered and null-stripped. Each passes the gate; each with a §8
//! member removed or malformed is refused.
#![cfg(feature = "sqlite")]

use ciris_persist::schema::trace_format::{check_trace_format, TRACE_FORMAT_V4_0_0_PIN};
use ciris_persist::schema::CompleteTrace;
use serde_json::Value;

const FIXTURES: [(&str, &str); 2] = [
    (
        "detailed, 12 components",
        include_str!("fixtures/trace_format/agent_3_0_186fdd7f7_detailed_mock/trace-00000000.json"),
    ),
    (
        "detailed, task-closing thought",
        include_str!("fixtures/trace_format/agent_3_0_186fdd7f7_detailed_mock/trace-00000005.json"),
    ),
];

fn check(v: &Value) -> Result<(), String> {
    let t: CompleteTrace = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
    check_trace_format(&t).map_err(|e| e.to_string())
}

fn data_of<'a>(v: &'a mut Value, et: &str) -> &'a mut serde_json::Map<String, Value> {
    v["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["event_type"] == et)
        .unwrap_or_else(|| panic!("a {et}"))["data"]
        .as_object_mut()
        .unwrap()
}

#[test]
fn the_pin_is_the_locked_blob() {
    assert_eq!(
        TRACE_FORMAT_V4_0_0_PIN.sha256,
        "c6dd24f71c59946fdfa3020c0acbe265e8ec45d39e19ccea3fa08b56f6d11b3d"
    );
}

#[test]
fn the_agents_3_0_traces_pass_and_carry_section_8() {
    for (name, raw) in FIXTURES {
        let mut v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(v["trace_schema_version"], "4.0.0", "{name}");
        check(&v).unwrap_or_else(|e| panic!("{name}: {e}"));
        let ar = data_of(&mut v, "ACTION_RESULT");
        for m in [
            "call_manifest_digests",
            "manifest_digest_alg",
            "thought_manifests_digest",
        ] {
            assert!(ar.contains_key(m), "{name}: ACTION_RESULT {m}");
        }
    }
    // The verdict members are optional and null-stripped at egress; the
    // first fixture carries both.
    let mut first: Value = serde_json::from_str(FIXTURES[0].1).unwrap();
    let cr = data_of(&mut first, "CONSCIENCE_RESULT");
    for m in ["verdict_read_calls", "verdict_read_stages"] {
        assert!(cr.contains_key(m), "first fixture: CONSCIENCE_RESULT {m}");
    }
    let mut closing: Value = serde_json::from_str(FIXTURES[1].1).unwrap();
    let ar = data_of(&mut closing, "ACTION_RESULT");
    for m in [
        "task_manifests_digest",
        "task_policy_digests",
        "task_thought_ids",
        "task_thought_manifests",
    ] {
        assert!(ar.contains_key(m), "task-closing ACTION_RESULT {m}");
    }
}

#[test]
fn a_trace_missing_a_required_section_8_member_is_refused() {
    for (name, raw) in FIXTURES {
        for m in ["manifest_digest_alg", "thought_manifests_digest"] {
            let mut v: Value = serde_json::from_str(raw).unwrap();
            data_of(&mut v, "ACTION_RESULT").remove(m);
            assert!(check(&v).is_err(), "{name}: without {m} must be refused");
        }
    }
}

#[test]
fn the_call_digest_list_takes_none_and_refuses_null_and_strangers() {
    let base: Value = serde_json::from_str(FIXTURES[0].1).unwrap();

    let mut none = base.clone();
    data_of(&mut none, "ACTION_RESULT")
        .insert("call_manifest_digests".into(), serde_json::json!(["none"]));
    check(&none).unwrap_or_else(|e| panic!("a \"none\" item is admitted: {e}"));

    let mut null_item = base.clone();
    data_of(&mut null_item, "ACTION_RESULT")
        .insert("call_manifest_digests".into(), serde_json::json!([null]));
    assert!(check(&null_item).is_err(), "a null item is refused");

    let mut stranger = base.clone();
    data_of(&mut stranger, "ACTION_RESULT")
        .insert("not_a_section_8_member".into(), serde_json::json!(1));
    assert!(check(&stranger).is_err(), "an unknown member is refused");

    let mut stage = base;
    data_of(&mut stage, "CONSCIENCE_RESULT").insert(
        "verdict_read_stages".into(),
        serde_json::json!(["elsewhere"]),
    );
    assert!(
        check(&stage).is_err(),
        "a stage outside the four is refused"
    );
}
