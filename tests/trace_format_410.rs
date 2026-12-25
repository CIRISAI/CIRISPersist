//! v63.5.0 — `trace_format` 4.1.0 against two traces the agent made and sealed
//! itself (a mock model, invented content): they validate, the scrub leaves every
//! keyed value alone, they are sealed for sharing, and with a key or a mark taken
//! wrong they are not.

#![cfg(all(feature = "scrub", feature = "sqlite"))]

use ciris_persist::ingest::{prepare_trace_row, scrubbed_trace_blob};
use ciris_persist::schema::trace_format::{check_trace_format, TRACE_FORMAT_V4_1_0};
use ciris_persist::schema::{CompleteTrace, TraceLevel};
use serde_json::Value;

const SAMPLES: [(&str, TraceLevel, &str); 2] = [
    (
        "generic",
        TraceLevel::Generic,
        include_str!("fixtures/trace_format/agent_4_1_0/generic-01.json"),
    ),
    (
        "detailed",
        TraceLevel::Detailed,
        include_str!("fixtures/trace_format/agent_4_1_0/detailed-01.json"),
    ),
];

fn check(v: &Value) -> Result<(), String> {
    let t: CompleteTrace = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
    check_trace_format(&t).map_err(|e| e.to_string())
}

/// Every keyed value in `v`, in order.
fn keyed(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if s.starts_with("hmac:") => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| keyed(x, out)),
        Value::Object(m) => m.values().for_each(|x| keyed(x, out)),
        _ => {}
    }
}

fn first<'a>(v: &'a mut Value, event: &str) -> &'a mut serde_json::Map<String, Value> {
    v["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["event_type"] == event)
        .unwrap_or_else(|| panic!("a {event}"))["data"]
        .as_object_mut()
        .unwrap()
}

#[test]
fn the_agents_own_traces_are_valid_and_sealed_with_their_keyed_names() {
    for (name, level, raw) in SAMPLES {
        let v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(v["trace_schema_version"], TRACE_FORMAT_V4_1_0);
        check(&v).unwrap_or_else(|e| panic!("{name}: {e}"));
        let blob = scrubbed_trace_blob(&v, level).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let out: Value = serde_json::from_slice(&blob).unwrap();
        check(&out).unwrap_or_else(|e| panic!("{name}, scrubbed: {e}"));
        let (mut before, mut after) = (Vec::new(), Vec::new());
        keyed(&v, &mut before);
        keyed(&out, &mut after);
        before.sort();
        after.sort();
        assert!(!before.is_empty(), "{name}: it holds keyed names");
        assert_eq!(before, after, "{name}: the scrub leaves them");
        prepare_trace_row(&v, level, "urn:ietf:params:oauth:ckt:sha-256:x")
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
}

#[test]
fn a_plain_name_or_the_key_is_not_shared_below_full() {
    let digest = "ab".repeat(32);
    for (name, level, raw) in SAMPLES {
        let good: Value = serde_json::from_str(raw).unwrap();
        for (what, event, member, value) in [
            (
                "a plain digest",
                "ACTION_RESULT",
                "executed_action_sha256",
                Value::from(digest.clone()),
            ),
            (
                "a plain call id",
                "CONSCIENCE_RESULT",
                "verdict_read_calls",
                serde_json::json!(["ab".repeat(16)]),
            ),
            (
                "the key",
                "ACTION_RESULT",
                "digest_key",
                Value::from(digest.clone()),
            ),
        ] {
            let mut v = good.clone();
            first(&mut v, event).insert(member.into(), value);
            check(&v).unwrap_or_else(|e| panic!("{name}, {what}: the file takes it: {e}"));
            let e = scrubbed_trace_blob(&v, level).expect_err(what);
            let e = format!("{e:?}");
            assert!(
                e.contains("trace_plain_digest_of_written_text") && e.contains(member),
                "{name}, {what}: {e}"
            );
        }
        let mut v = good.clone();
        first(&mut v, "LLM_CALL").remove("model_location");
        assert!(check(&v).is_err(), "{name}: where the model runs is stated");
    }
}

/// CC 3.1.5: the room a thought was in is on no list surface, as the requester is
/// not.
#[test]
fn no_summary_carries_the_room() {
    let contract = include_str!("../src/trace_summary_contract.rs");
    let summary = include_str!("../src/ceg/list/traces.rs");
    for (file, text) in [("contract", contract), ("summary", summary)] {
        for member in ["channel_id", "requester_id", "digest_key"] {
            assert!(
                !text.lines().any(|l| {
                    let l = l.trim_start();
                    !l.starts_with("//") && l.contains(member)
                }),
                "{file} names {member}"
            );
        }
    }
}
