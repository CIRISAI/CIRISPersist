//! v63.5.0 (CC 3.1.5) -- **a shared trace carries no plain digest of text that
//! a person or the agent wrote.** Below `full_traces` the text itself is not in
//! the trace, and a plain digest of a short text gives it away to whoever
//! guesses it. The published texts a call was assembled from (an instruction, a
//! schema, the accord, the agent's template, an amendment) keep their digests:
//! they are there to be checked.
//!
//! Asked where a trace is sealed for sharing. A trace that carries such a digest
//! is refused by name and stays local; nothing is rewritten. From format 4.1.0 a
//! digest of written text is keyed, so the question is asked of earlier ones.

use serde_json::Value;

/// The refusal's token.
pub const TRACE_PLAIN_DIGEST: &str = "trace_plain_digest_of_written_text";

/// Members that are always over written text, or over a call or an act that
/// holds some.
const WRITTEN: &[&str] = &[
    "messages_sha256",
    "prompt_hash",
    "withheld_sha256",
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

/// The one instruction that carries a Wise Authority's own words.
const APPROVAL_BLOCK: &str = "instr:wa_approval";

fn stated(v: Option<&Value>) -> bool {
    v.is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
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
    own && kind && text("segment_id") != Some(APPROVAL_BLOCK)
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
                                if stated(s.get("sha256")) {
                                    return Some(format!("{at}/sha256"));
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
                    _ => find(x, &at),
                }
            })
        }
        _ => None,
    }
}

/// Is a digest of written text keyed in this trace's format? From 4.1.0.
fn keyed_format(trace: &Value) -> bool {
    let version = trace
        .get("deployment_profile")
        .and_then(|p| p.get("trace_format_version"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (4, 1)
}

/// Where `trace` carries a plain digest of written text, by its path; `None`
/// where it carries none, or its format keys them.
#[must_use]
pub fn plain_digest_of_written_text(trace: &Value) -> Option<String> {
    if keyed_format(trace) {
        return None;
    }
    find(trace.get("components")?, "/components")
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
                json!({ "kind": "stage_instruction", "segment_id": APPROVAL_BLOCK, "sha256": D }),
            ),
            (
                "an instruction with a person's words in it",
                json!({ "kind": "stage_instruction", "derived_from": ["req"], "sha256": D }),
            ),
            (
                "a withheld text",
                json!({ "kind": "accord", "withheld_sha256": D }),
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
    fn a_format_that_keys_them_is_not_asked() {
        let mut t = trace(json!({ "messages_sha256": D }));
        assert!(plain_digest_of_written_text(&t).is_some());
        for v in ["4.1.0", "4.2.0", "5.0.0"] {
            t["deployment_profile"]["trace_format_version"] = json!(v);
            assert_eq!(plain_digest_of_written_text(&t), None, "{v}");
        }
        t.as_object_mut().unwrap().remove("deployment_profile");
        assert!(plain_digest_of_written_text(&t).is_some(), "no format");
    }
}
