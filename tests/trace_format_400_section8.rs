//! v62.0.5 — trace format 4.0.0 at blob a678e501 (CIRISAgent@f20bbe087, the
//! file RATCHET locked in crc-v1e §8). Fixtures are the agent's own detailed
//! traces from a 0.6 node (agent head 186fdd7f7, schema blob unchanged),
//! egress-filtered and null-stripped. Each passes the gate; each with a §8
//! member removed or malformed is refused.
//!
//! v62.1.0 (crc-v1e §10; CIRISPersist#1308) — 4.0.0 was re-cut before it
//! shipped (CIRISAgent@d2b65ab8, blob 3a8ccc32): ACTION_RESULT REQUIRES the
//! three manifest digests and `profile_in_force_status`, and may carry
//! `profile_in_force_sha256`. The fixtures predate the re-cut, so as they
//! are they are the REFUSAL witness; `recut` adds the §10 members (synthetic
//! values, no agent has sealed a trace with them yet) and that copy is what
//! the §8 tests read. Replace `recut` with the agent's own sealed set when
//! it exists.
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

/// A fixture with the §10 members a re-cut 4.0.0 ACTION_RESULT requires.
fn recut(raw: &str) -> Value {
    let mut v: Value = serde_json::from_str(raw).unwrap();
    let ar = data_of(&mut v, "ACTION_RESULT");
    ar.insert("accord_manifest_sha256".into(), "a1".repeat(32).into());
    ar.insert("template_manifest_sha256".into(), "b2".repeat(32).into());
    ar.insert("reasoning_manifest_sha256".into(), "c3".repeat(32).into());
    ar.insert("profile_in_force_status".into(), "unanchored".into());
    v
}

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
        "7de4dfd5b7d8cd1423e1aa78e5bb32cd732cacb2ae99be3661804837daf5327e"
    );
}

/// §10: a 4.0.0 trace sealed before the re-cut states none of the required
/// members and is refused; with them it passes; without any one of them, or
/// with one malformed, it is refused. The profile digest is optional.
#[test]
fn the_section_10_members_are_required_and_closed() {
    for (name, raw) in FIXTURES {
        let before: Value = serde_json::from_str(raw).unwrap();
        assert!(
            check(&before).is_err(),
            "{name}: a trace sealed before the re-cut is refused"
        );
        let v = recut(raw);
        check(&v).unwrap_or_else(|e| panic!("{name}: with the §10 members: {e}"));
        for m in [
            "accord_manifest_sha256",
            "template_manifest_sha256",
            "reasoning_manifest_sha256",
            "profile_in_force_status",
        ] {
            let mut gone = v.clone();
            data_of(&mut gone, "ACTION_RESULT").remove(m);
            assert!(check(&gone).is_err(), "{name}: without {m} is refused");
        }
        for m in [
            "accord_manifest_sha256",
            "template_manifest_sha256",
            "reasoning_manifest_sha256",
            "profile_in_force_sha256",
        ] {
            for bad in ["A1".repeat(32), "a1".repeat(31), "a1".repeat(33)] {
                let mut wrong = v.clone();
                data_of(&mut wrong, "ACTION_RESULT").insert(m.into(), bad.clone().into());
                assert!(check(&wrong).is_err(), "{name}: {m} = {bad} is refused");
            }
        }
        // The profile digest: optional, and admitted when well formed.
        let mut with = v.clone();
        data_of(&mut with, "ACTION_RESULT")
            .insert("profile_in_force_sha256".into(), "d4".repeat(32).into());
        check(&with).unwrap_or_else(|e| panic!("{name}: with the profile digest: {e}"));
        // The status is a closed token.
        for ok in [
            "verified",
            "contested",
            "unanchored",
            "mismatch",
            "not_loaded",
        ] {
            let mut s = v.clone();
            data_of(&mut s, "ACTION_RESULT").insert("profile_in_force_status".into(), ok.into());
            check(&s).unwrap_or_else(|e| panic!("{name}: status {ok}: {e}"));
        }
        let mut s = v.clone();
        data_of(&mut s, "ACTION_RESULT").insert("profile_in_force_status".into(), "fine".into());
        assert!(
            check(&s).is_err(),
            "{name}: a status outside the five is refused"
        );
    }
}

#[test]
fn the_agents_3_0_traces_pass_and_carry_section_8() {
    for (name, raw) in FIXTURES {
        let mut v = recut(raw);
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
    let mut first = recut(FIXTURES[0].1);
    let cr = data_of(&mut first, "CONSCIENCE_RESULT");
    for m in ["verdict_read_calls", "verdict_read_stages"] {
        assert!(cr.contains_key(m), "first fixture: CONSCIENCE_RESULT {m}");
    }
    let mut closing = recut(FIXTURES[1].1);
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
            let mut v = recut(raw);
            data_of(&mut v, "ACTION_RESULT").remove(m);
            assert!(check(&v).is_err(), "{name}: without {m} must be refused");
        }
    }
}

#[test]
fn the_call_digest_list_takes_none_and_refuses_null_and_strangers() {
    let base = recut(FIXTURES[0].1);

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

/// CIRISPersist#1363 — an integer past `f64` in a component's `data` is an
/// answer of the format gate, never a panic. The gate runs while a batch is
/// parsed, before any signature is checked, so anyone could send one.
#[test]
fn an_integer_past_f64_is_answered_and_not_a_panic() {
    for (name, raw) in FIXTURES {
        let batch = |tokens: &str| {
            let mut t = recut(raw);
            data_of(&mut t, "ACTION_RESULT").insert(
                "tokens_input".into(),
                serde_json::from_str(tokens).expect("a number"),
            );
            let level = t["trace_level"].clone();
            let body = serde_json::json!({
                "events": [{"event_type": "complete_trace", "trace_level": level, "trace": t}],
                "batch_timestamp": "2026-12-23T00:00:00+00:00",
                "consent_timestamp": "2025-01-01T00:00:00Z",
                "trace_level": level,
                "trace_schema_version": "4.0.0",
            });
            ciris_persist::schema::BatchEnvelope::from_json(&serde_json::to_vec(&body).unwrap())
        };
        batch("7").unwrap_or_else(|e| panic!("{name}: the trace is taken: {e}"));
        assert!(batch("7.5").is_err(), "{name}: the gate reads the member");
        // 309 digits fit an `f64`, 310 do not: one answer for both.
        for n in [309, 310, 4_000] {
            batch(&"1".repeat(n)).unwrap_or_else(|e| panic!("{name}: {n} digits: {e}"));
        }
    }
}
