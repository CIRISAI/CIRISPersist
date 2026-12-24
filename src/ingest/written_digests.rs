//! v63.5.0 (CC 3.1.5) -- **a shared trace carries no plain digest of text that
//! a person or the agent wrote.** Below `full_traces` the text itself is not in
//! the trace, and a plain digest of a short text gives it away to whoever
//! guesses it. The published texts a call was assembled from (an instruction, a
//! schema, the accord, the agent's template, an amendment) keep their digests:
//! they are there to be checked.
//!
//! Asked where a trace is sealed for sharing. A trace that carries such a digest
//! is refused by name and stays local; nothing is rewritten.
//!
//! Format 4.1.0 KEYS what names written words, and says so: the value begins with
//! `hmac:`. So a value without the mark is a plain one, there as in every earlier
//! format. From 4.1.0 the mark is asked of a call's id and a room's name too,
//! which an earlier format does not tell apart; and the key itself
//! (`digest_key`) goes with nothing but the whole trace.

use serde_json::Value;

/// The refusal's token.
pub const TRACE_PLAIN_DIGEST: &str = "trace_plain_digest_of_written_text";

/// Members that are always over written text, or over a call or an act that
/// holds some.
const WRITTEN: &[&str] = &[
    "messages_sha256",
    "prompt_hash",
    "handed_sha256",
    "selected_action_sha256",
    "judged_action_sha256",
    "final_action_sha256",
    "executed_action_sha256",
];

/// The segment kinds that are published text (the agent's closed vocabulary).
/// Any other kind, one not known here included, is read as written text.
const PUBLISHED_KINDS: &[&str] = &[
    "stage_instruction",
    "schema_instruction",
    "accord",
    "guidance",
    "identity_base",
    "pipeline_position",
    "amendment",
];

/// The instructions that are not published text as they stand: one carries a Wise
/// Authority's own words, one the id of the person an action serves.
const FILLED_IN: &[&str] = &["instr:wa_approval", "instr:action_under_review"];

/// The maps whose keys are names (a tool's parameter, a service) and no members:
/// a parameter called `channel_id` is no room.
const NAMED: &[&str] = &[
    "parameter_sources",
    "service_health",
    "circuit_breaker_status",
];

/// The mark of a keyed value.
const KEYED: &str = "hmac:";

/// The words `output_of` holds beside call ids.
const NO_CALL: &[&str] = &["engine", "unknown"];

/// The runs whose room keeps its name.
const TEST_RUNS: &[&str] = &["qa", "battery", "mock"];

/// Does `v` state a value, and one that is not keyed?
fn stated(v: Option<&Value>) -> bool {
    v.is_some_and(|v| match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty() && !s.starts_with(KEYED),
        _ => true,
    })
}

/// Is this segment published text, by what it states of itself?
fn published(segment: &Value) -> bool {
    let text = |k: &str| segment.get(k).and_then(Value::as_str);
    let own = segment
        .get("derived_from")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let kind = match text("kind") {
        Some("rule") => text("provenance") == Some("amendment"),
        Some(k) => PUBLISHED_KINDS.contains(&k),
        None => false,
    };
    own && kind && !text("segment_id").is_some_and(|id| FILLED_IN.contains(&id))
}

/// The first plain digest of written text in `v`, by its path.
fn find(v: &Value, path: &str) -> Option<String> {
    match v {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(i, x)| find(x, &format!("{path}/{i}"))),
        Value::Object(m) => {
            if let Some(k) = WRITTEN.iter().find(|k| stated(m.get(**k))) {
                return Some(format!("{path}/{k}"));
            }
            m.iter().find_map(|(k, x)| {
                let at = format!("{path}/{k}");
                match (k.as_str(), x) {
                    ("segments", Value::Array(segments)) => {
                        segments.iter().enumerate().find_map(|(i, s)| {
                            let at = format!("{at}/{i}");
                            let of = |member: &str, inner: &str| {
                                stated(s.get(member).and_then(|x| x.get(inner)))
                                    .then(|| format!("{at}/{member}/{inner}"))
                            };
                            if !published(s) {
                                for k in ["sha256", "withheld_sha256"] {
                                    if stated(s.get(k)) {
                                        return Some(format!("{at}/{k}"));
                                    }
                                }
                                let grant =
                                    of("authz", "text_sha256").or(of("authz", "approved_sha256"));
                                if grant.is_some() {
                                    return grant;
                                }
                            }
                            // The first digits of the withheld text's digest.
                            of("stub", "digest").or_else(|| find(s, &at))
                        })
                    }
                    ("egress_alterations", Value::Array(cut)) => cut
                        .iter()
                        .position(|c| stated(c.get("sha256")))
                        .map(|i| format!("{at}/{i}/sha256")),
                    (k, _) if NAMED.contains(&k) => None,
                    _ => find(x, &at),
                }
            })
        }
        _ => None,
    }
}

/// The first call id, room name or key in `v` that a trace of 4.1.0 or later may
/// not show below `full_traces`.
fn find_unkeyed(v: &Value, path: &str) -> Option<String> {
    match v {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(i, x)| find_unkeyed(x, &format!("{path}/{i}"))),
        Value::Object(m) => {
            let run = m.get("run_kind").and_then(Value::as_str).unwrap_or("");
            m.iter().find_map(|(k, x)| {
                let at = format!("{path}/{k}");
                let shown = match k.as_str() {
                    "digest_key" => !x.is_null(),
                    "call_id" => stated(Some(x)),
                    "output_of" | "verdict_read_calls" => x.as_array().is_some_and(|a| {
                        a.iter().any(|c| {
                            stated(Some(c)) && !c.as_str().is_some_and(|c| NO_CALL.contains(&c))
                        })
                    }),
                    "channel_id" => stated(Some(x)) && !TEST_RUNS.contains(&run),
                    k if NAMED.contains(&k) => false,
                    _ => return find_unkeyed(x, &at),
                };
                shown.then_some(at)
            })
        }
        _ => None,
    }
}

/// Does this trace's format mark what it keys? From 4.1.0.
fn marks(trace: &Value) -> bool {
    let version = trace
        .get("deployment_profile")
        .and_then(|p| p.get("trace_format_version"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (4, 1)
}

/// Where `trace` names written words without a key, by the member's path; `None`
/// where it does not. For a trace below `full_traces`.
#[must_use]
pub fn plain_digest_of_written_text(trace: &Value) -> Option<String> {
    let components = trace.get("components")?;
    find(components, "/components").or_else(|| {
        marks(trace)
            .then(|| find_unkeyed(components, "/components"))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const D: &str = "60eb83e03e68471a30276c1a73db53d33189ddf964bd5e7a11715bd868a0f989";

    fn trace(data: Value) -> Value {
        json!({
            "deployment_profile": { "trace_format_version": "4.0.0" },
            "components": [{ "data": data }],
        })
    }

    fn segment(s: Value) -> Value {
        trace(json!({ "context_manifest": { "segments": [s] } }))
    }

    #[test]
    fn a_published_text_keeps_its_digest() {
        for kind in PUBLISHED_KINDS {
            let t = segment(json!({ "kind": kind, "segment_id": "s", "sha256": D }));
            assert_eq!(plain_digest_of_written_text(&t), None, "{kind}");
        }
        let t = segment(json!({
            "kind": "rule", "provenance": "amendment", "sha256": D,
            "authz": { "text_sha256": D, "approved_sha256": D },
        }));
        assert_eq!(plain_digest_of_written_text(&t), None, "an amendment");
        let t = trace(json!({
            "context_manifest": { "policy_sha256": D, "reasoning_manifest_sha256": D },
            "accord_manifest_sha256": D, "template_manifest_sha256": D,
            "identity_profile_sha256": D, "messages_sha256": null, "prompt_hash": "",
        }));
        assert_eq!(plain_digest_of_written_text(&t), None, "the context set");
    }

    #[test]
    fn a_written_text_does_not() {
        for kind in [
            "request",
            "history",
            "display_name",
            "action_record",
            "draft",
            "dma_output",
            "conscience_feedback",
            "tool_output",
            "wa_guidance",
            "a_kind_of_tomorrow",
        ] {
            let t = segment(json!({ "kind": kind, "sha256": D }));
            assert!(plain_digest_of_written_text(&t).is_some(), "{kind}");
        }
        for (what, s) in [
            ("no kind", json!({ "sha256": D })),
            (
                "a rule for one task",
                json!({ "kind": "rule", "provenance": "signed_guidance", "sha256": D }),
            ),
            (
                "its grant",
                json!({ "kind": "rule", "provenance": "signed_guidance",
                     "authz": { "text_sha256": D } }),
            ),
            (
                "the approval block",
                json!({ "kind": "stage_instruction", "segment_id": FILLED_IN[0], "sha256": D }),
            ),
            (
                "the action under review",
                json!({ "kind": "stage_instruction", "segment_id": FILLED_IN[1], "sha256": D }),
            ),
            (
                "an instruction with a person's words in it",
                json!({ "kind": "stage_instruction", "derived_from": ["req"], "sha256": D }),
            ),
            (
                "a withheld text",
                json!({ "kind": "request", "withheld_sha256": D }),
            ),
            (
                "a withheld text, shortened",
                json!({ "kind": "request", "stub": { "digest": "60eb83e03e68" } }),
            ),
        ] {
            assert!(
                plain_digest_of_written_text(&segment(s)).is_some(),
                "{what}"
            );
        }
        for member in WRITTEN {
            let t = trace(json!({ *member: D }));
            assert_eq!(
                plain_digest_of_written_text(&t),
                Some(format!("/components/0/data/{member}"))
            );
        }
        let t = trace(json!({ "effect_refs": [{ "handed_sha256": D }] }));
        assert!(plain_digest_of_written_text(&t).is_some(), "an effect");
        let t = trace(json!({ "egress_alterations": [{ "sha256": D }] }));
        assert!(plain_digest_of_written_text(&t).is_some(), "a cut value");
    }

    #[test]
    fn a_keyed_value_says_so() {
        let keyed = format!("hmac:{D}");
        for member in WRITTEN {
            let t = trace(json!({ *member: keyed }));
            assert_eq!(plain_digest_of_written_text(&t), None, "{member}");
        }
        let t = segment(json!({ "kind": "request", "sha256": keyed, "withheld_sha256": keyed }));
        assert_eq!(plain_digest_of_written_text(&t), None);
    }

    #[test]
    fn from_4_1_0_a_call_and_a_room_are_keyed_too() {
        let id = "ab".repeat(16);
        let keyed = format!("hmac:{id}");
        let at = |version: &str, data: Value| {
            let mut t = trace(data);
            t["deployment_profile"]["trace_format_version"] = json!(version);
            plain_digest_of_written_text(&t)
        };
        for (what, plain, good) in [
            (
                "a call",
                json!({ "call_id": id }),
                json!({ "call_id": keyed }),
            ),
            (
                "whose output",
                json!({ "output_of": ["engine", id] }),
                json!({ "output_of": ["engine", "unknown", keyed] }),
            ),
            (
                "what a verdict read",
                json!({ "verdict_read_calls": [id] }),
                json!({ "verdict_read_calls": [keyed] }),
            ),
            (
                "a room",
                json!({ "channel_id": "a room", "run_kind": "production" }),
                json!({ "channel_id": keyed, "run_kind": "production" }),
            ),
        ] {
            assert!(at("4.1.0", plain.clone()).is_some(), "{what}");
            assert_eq!(at("4.1.0", good), None, "{what}, keyed");
            assert_eq!(at("4.0.0", plain), None, "{what}: 4.0.0 has no mark");
        }
        for map in NAMED {
            let t =
                json!({ *map: { "channel_id": "drafter", "call_id": "a", "prompt_hash": "b" } });
            assert_eq!(at("4.1.0", t), None, "{map} holds names");
        }
        for run in TEST_RUNS {
            let t = json!({ "channel_id": "a room", "run_kind": run });
            assert_eq!(at("4.1.0", t), None, "{run}");
        }
        assert!(
            at("4.1.0", json!({ "digest_key": D })).is_some(),
            "the key itself"
        );
    }
}
