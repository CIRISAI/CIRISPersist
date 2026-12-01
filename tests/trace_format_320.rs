//! v62.0.2 — `trace_format` 3.2.0, against a REAL sealed trace.
//!
//! The fixture is the trace blob of Server 0.6's sealed pairing batch
//! (`feat/0.6-traces`, sealed through its LensClient), decoded. It was
//! scrubbed at `detailed` by persist 62.0.0, whose year-identifier rule
//! rewrote `identity_profile_sha256` to `[IDENTIFIER]`: the one violation the
//! agent found against the pinned file.

use ciris_persist::schema::trace_format::{check_trace_format, TRACE_FORMAT_V3_2_0};
use ciris_persist::schema::CompleteTrace;
use serde_json::Value;

const SEALED: &str = include_str!("fixtures/trace_format/server_sealed_3_2_0.json");
const DIGEST: &str = "60eb83e03e68471a30276c1a73db53d33189ddf964bd5e7a11715bd868a0f989";

fn sealed() -> Value {
    serde_json::from_str(SEALED).unwrap()
}

fn restored() -> Value {
    let mut v = sealed();
    v["components"][0]["data"]["identity_profile_sha256"] = Value::from(DIGEST);
    v
}

fn check(v: &Value) -> Result<(), ciris_persist::schema::Error> {
    let t: CompleteTrace = serde_json::from_value(v.clone()).expect("a CompleteTrace");
    check_trace_format(&t)
}

#[test]
fn the_sealed_trace_declares_3_2_0() {
    let v = sealed();
    assert_eq!(v["trace_schema_version"], TRACE_FORMAT_V3_2_0);
    assert_eq!(
        v["deployment_profile"]["trace_format_version"],
        TRACE_FORMAT_V3_2_0
    );
}

#[test]
fn the_62_0_0_scrub_placeholder_is_refused_by_name_at_its_member() {
    let e = check(&sealed()).expect_err("a bracketed placeholder in a digest member");
    assert_eq!(e.kind(), "schema_trace_format_violation", "{e}");
    let detail = e.detail().unwrap();
    assert!(
        detail.starts_with("3.2.0:/components/0/data/identity_profile_sha256"),
        "{detail}"
    );
}

#[test]
fn the_sealed_trace_validates_round_tripped_through_complete_trace() {
    check(&restored()).expect("Server's sealed 0.6 trace is a valid 3.2.0 trace");
}

#[test]
fn run_kind_is_read_from_the_components_signed_data() {
    let t: CompleteTrace = serde_json::from_value(restored()).unwrap();
    let want = restored()["components"][0]["data"]["run_kind"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(t.signed_run_kind(), Some(want.as_str()));
}

#[test]
fn components_that_disagree_on_run_kind_are_refused() {
    let mut v = restored();
    let other = if v["components"][0]["data"]["run_kind"] == "qa" {
        "battery"
    } else {
        "qa"
    };
    let last = v["components"].as_array().unwrap().len() - 1;
    v["components"][last]["data"]["run_kind"] = Value::from(other);
    let e = check(&v).expect_err("disagreeing components");
    assert_eq!(e.kind(), "schema_run_kind_conflict", "{e}");
}

#[test]
fn a_new_member_outside_the_format_is_refused() {
    let mut v = restored();
    v["components"][0]["data"]["not_in_the_format"] = Value::from(1);
    let e = check(&v).expect_err("component data is closed per event type");
    assert_eq!(e.kind(), "schema_trace_format_violation", "{e}");
}

#[test]
fn a_withdrawn_2_8_0_declaration_is_refused_by_name() {
    let mut v = restored();
    v["deployment_profile"]["trace_format_version"] = Value::from("2.8.0");
    let e = check(&v).expect_err("2.8.0 is withdrawn");
    assert_eq!(e.kind(), "schema_unsupported_trace_format", "{e}");
}

/// The federation copy: persist's detailed scrub (62.0.1's digest rule)
/// leaves the 3.2.0 trace valid against the pinned file.
#[cfg(feature = "scrub")]
#[test]
fn the_detailed_scrub_keeps_a_3_2_0_trace_valid() {
    use ciris_persist::pipeline::scrub::scrub_trace;
    use ciris_persist::schema::TraceLevel;
    let out = scrub_trace(restored(), TraceLevel::Detailed)
        .expect("the detailed scrub")
        .value;
    check(&out).expect("the scrubbed copy is still a valid 3.2.0 trace");
}
