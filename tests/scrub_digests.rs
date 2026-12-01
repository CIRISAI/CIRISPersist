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
