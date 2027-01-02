//! v62.0.1 — the detailed-level regex scrub passes a hash digest or a UUID
//! untouched, and still scrubs the text beside it.
//!
//! A 64-hex digest is one `\w` run, so `year_identifier` matched any 4-digit
//! window in 1700–2023 beside a hex letter and replaced the WHOLE digest with
//! `[IDENTIFIER]`. Server measured 25.9% of random sha256 digests and 6.7% of
//! uuid4s destroyed. The three digests below are Server's measured examples.

#![cfg(feature = "scrub")]

use ciris_persist::pipeline::scrub::scrub_trace;
use ciris_persist::schema::TraceLevel;
use serde_json::{json, Value};

const DIGESTS: [&str; 3] = [
    "60eb83e03e68471a30276c1a73db53d33189ddf964bd5e7a11715bd868a0f989",
    "48e0cc917b63f93c81666d2653b517659c6211335ea15837dc36472e6fa37526",
    "1edea46dd1da044c522226354bb26e9cfa9d61090c176824f78ce216e070cdff",
];

fn scrubbed(v: Value) -> Value {
    scrub_trace(v, TraceLevel::Detailed)
        .expect("the detailed scrub succeeds")
        .value
}

#[test]
fn a_digest_passes_the_detailed_scrub_untouched() {
    for d in DIGESTS {
        let out = scrubbed(json!({ "data": { "policy_sha256": d, "text": d } }));
        assert_eq!(out["data"]["policy_sha256"], json!(d), "{out}");
        assert_eq!(out["data"]["text"], json!(d), "{out}");
    }
    let upper = DIGESTS[0].to_ascii_uppercase();
    let out = scrubbed(json!({ "data": { "text": upper } }));
    assert_eq!(out["data"]["text"], json!(upper), "{out}");
}

#[test]
fn a_uuid_passes_the_detailed_scrub_untouched() {
    // Its last group holds `1989` beside hex letters: the year sweep's shape.
    let u = "3f2a9c1e-7b4d-4e8a-9c2f-ab1989cdef01";
    let out = scrubbed(json!({ "data": { "id": u, "text": u } }));
    assert_eq!(out["data"]["id"], json!(u), "{out}");
    assert_eq!(out["data"]["text"], json!(u), "{out}");
}

#[test]
fn text_beside_a_digest_is_still_scrubbed() {
    let d = DIGESTS[0];
    let out = scrubbed(json!({ "data": {
        "text": format!("{d} written in 1989"),
        "note": "source: foo_1989_bar",
    } }));
    let text = out["data"]["text"].as_str().unwrap();
    assert!(
        !text.contains("1989"),
        "a digest inside text is not exempt: {out}"
    );
    let note = out["data"]["note"].as_str().unwrap();
    assert!(note.contains("[IDENTIFIER]"), "{out}");
}

/// v62.0.2 — `trace_format` 3.2.0's identifier-kind members pass the scrub
/// untouched: a store id with a year-like window, a parameter source token,
/// a digest member whatever its value.
#[test]
fn identifier_members_pass_the_detailed_scrub_untouched() {
    let refs =
        json!([{ "kind": "ticket", "id": "PROP-E3C1989F09D85", "handed_sha256": DIGESTS[1] }]);
    let sources = json!({ "channel_id": "ctx_1999_thread", "content": "user" });
    let out = scrubbed(json!({ "data": {
        "effect_refs": refs,
        "parameter_sources": sources,
        "runtime_instance_id": "rt_2019abc",
        "approved_sha256": "pending_1989x",
        "note": "source: foo_1989_bar",
    } }));
    assert_eq!(out["data"]["effect_refs"], refs, "{out}");
    assert_eq!(out["data"]["parameter_sources"], sources, "{out}");
    assert_eq!(
        out["data"]["runtime_instance_id"],
        json!("rt_2019abc"),
        "{out}"
    );
    assert_eq!(
        out["data"]["approved_sha256"],
        json!("pending_1989x"),
        "{out}"
    );
    assert!(out["data"]["note"]
        .as_str()
        .unwrap()
        .contains("[IDENTIFIER]"));
}

/// v62.0.5 — the trace's own ids pass the scrub untouched: a `grant_id`
/// carrying a POSIX instant (a year-like window every time), a thought id
/// whose hex holds one. Text beside them is still scrubbed.
#[test]
fn trace_id_members_pass_the_detailed_scrub_untouched() {
    let ids = json!({
        "trace_id": "trace-th_1999abcd-20261205",
        "thought_id": "th_followup_ab1987cd_e5f6",
        "task_id": "task_2001_x",
        "agent_id_hash": "agent_1993f",
        "follow_up_thought_id": "th_std_c1989d",
        "parent_thought_id": "th_seed_b1776a",
        "task_thought_ids": ["th_a1999b", "th_c2005d"],
        "grant_id": "defer_8d44c350-3d58-4a5d-94ff-b0c313ee747c_1796371421.07844",
        "call_id": "call_1999x",
        "subject_id": "subj_1984a",
        "requester_id": "req_1985b",
        "authorizer_id": "auth_1986c",
        "attestation_ids": ["att_1987d"],
        "audit_entry_id": "audit_1988e",
        "discharge_ids": ["dis_1989f"],
        "veto_id": "veto_1990g",
    });
    let mut data = ids.clone();
    data["note"] = json!("source: foo_1989_bar");
    let out = scrubbed(json!({ "data": data }));
    for (k, v) in ids.as_object().unwrap() {
        assert_eq!(&out["data"][k], v, "{k}: {out}");
    }
    assert!(out["data"]["note"]
        .as_str()
        .unwrap()
        .contains("[IDENTIFIER]"));
}

/// #1314 — what ties an action to the agent's audit log passes untouched: a digest with its kind
/// before it that holds `2010`, and one in base64 that holds `1844`. A digest of that form passes
/// under any name, and another text with a year in it does not.
#[test]
fn the_digests_of_the_audit_log_pass_the_scrub() {
    let signature = "sha256:f5c6803a08b32202508d5e8776a3b74c6bee85e32010747c4d612ef0c4a6e2c9";
    let hash = "bXeGQMQSHpo81844iAkgvJSKSLLC8NPo/nOGRcO7Acc=";
    let trace = serde_json::json!({
        "trace_level": "detailed",
        "components": [{"event_type": "ACTION_RESULT", "data": {
            "audit_signature": signature,
            "audit_entry_hash": hash,
            "another": signature,
            "a_text": "born1984x",
        }}],
    });
    let out = ciris_persist::pipeline::scrub::scrub_trace(
        trace,
        ciris_persist::schema::TraceLevel::Detailed,
    );
    let out = out.expect("scrub").value;
    let data = &out["components"][0]["data"];
    assert_eq!(data["audit_signature"], signature);
    assert_eq!(data["audit_entry_hash"], hash);
    assert_eq!(data["another"], signature);
    assert_ne!(data["a_text"], "born1984x", "the scrub runs at all");
}
