//! v63.3.0 — **the records of a study** (CIRISStudy's `ciris/study/0`; the
//! draft entry for CC 3.1.12, CIRISStudy `design/CC_ENTRY.md` at 77074cf).
//!
//! A study row (`study:statement`, `study:comparison`, `study:link`,
//! `study:use`; type `scores`, dimension the family with `:v1`) says that its
//! signer ran the Study format's checks on one record and they held (+1) or
//! did not (-1). The record is an unsigned blob, hashed as its stored bytes
//! with SHA-256. This module checks both halves, and they are not alike (CC
//! on 3.1.12, 2026-12-20, after CC 3.1.11):
//!
//! - [`check_row`]: the row's OWN members, which refuse the row: a study
//!   family's `:v1`, a score of +1 or -1, `spec` and `record` (1 to 128
//!   bytes), `evidence_refs` led by a `[-16, digest]`, and `refs` naming
//!   only `prev`, `further_prev`, `target` and `also.cites`. The blob is not
//!   read: a study row never waits for it.
//! - [`check_record`] and [`check_blob`]: a held blob is one JSON record that
//!   the vendored schema ([`STUDY_0_PIN`]) takes, that breaks none of the
//!   record's own rules (`format/study.py`'s, by their names, and the rules
//!   the six additions bring), and that is the blob its row names (digest,
//!   type, id). A REPORT beside the row, never a refusal of it and never a
//!   reason to store nothing: a -1 row says its signer found the checks did
//!   not hold, and the format is a draft, so two nodes on two versions of it
//!   must still take the same row. Rules that read other records (what a
//!   `rests_on` names, a record resting on itself, one rule scored twice)
//!   are a reader's.
//!
//! **The vendored schema.** `study_0.schema.json` is CIRISStudy's
//! `format/study.schema.json` at 77074cf with the six additions of
//! CIRISHolon#513 (`study/proposal/PROPOSAL.md`): an owed test (`owed`, on an
//! open question), `decided_by` (on an open or wagered statement), the ground
//! role `replay`, the `sealed_by` form (a freeze, an audit and the reads, on a
//! comparison sealed before), the link relation `replaces`, and `paper`. Each
//! is optional, so a record the base schema takes is taken here. Pinned by
//! one constant: its file name, SHA-256 and source, with the bytes
//! `include_str!`-ed from that file name.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use ciris_verify_core::cde::Value;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

/// The record format a study row's blob is written in.
pub const STUDY_SPEC: &str = "ciris/study/0";

/// The longest record id a row may name (CC 3.1.12 draft: "text of at most
/// 128 bytes").
pub const MAX_RECORD_ID_BYTES: usize = 128;

/// The four study families with the record type each carries.
pub const STUDY_FAMILIES: [(&str, &str); 4] = [
    ("study:statement", "statement"),
    ("study:comparison", "comparison"),
    ("study:link", "link"),
    ("study:use", "use"),
];

/// A study row's score: the signer says the checks held.
pub const SCORE_HELD: i64 = 1_000_000;

/// One vendored study schema.
#[derive(Debug, Clone, Copy)]
pub struct VendoredStudySchema {
    /// The record format it checks.
    pub spec: &'static str,
    /// The vendored file's name, beside this module.
    pub file: &'static str,
    /// SHA-256 of the file's bytes (lowercase hex).
    pub sha256: &'static str,
    /// Where it was built from.
    pub source: &'static str,
    /// The file's bytes.
    pub schema: &'static str,
}

/// THE `ciris/study/0` pin.
pub const STUDY_0_PIN: VendoredStudySchema = VendoredStudySchema {
    spec: STUDY_SPEC,
    file: "study_0.schema.json",
    sha256: "5cfa42371012c68b013bade2a063f8882c75172860c02d007ebd2714b681cf26",
    source: "CIRISAI/CIRISStudy@77074cff:format/study.schema.json \
             + CIRISAI/CIRISHolon#513:study/proposal/PROPOSAL.md (the six additions)",
    schema: include_str!("study_0.schema.json"),
};

/// Why a study blob or row is refused. `reason` is one of the constants below;
/// `detail` names the paths or rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StudyRefusal {
    /// The refusal token.
    pub reason: &'static str,
    /// What failed.
    pub detail: String,
}

/// The blob is not one JSON object.
pub const STUDY_RECORD_NOT_JSON: &str = "study_record_not_json";
/// The record is not one the schema takes.
pub const STUDY_RECORD_SCHEMA: &str = "study_record_schema";
/// The record breaks one of its own rules (`detail` lists them by name).
pub const STUDY_RECORD_FAILS: &str = "study_record_fails";
/// The row is of no study family, or of one that is not the record's type.
pub const STUDY_ROW_FAMILY: &str = "study_row_family";
/// The row's score is neither +1 nor -1.
pub const STUDY_ROW_SCORE: &str = "study_row_score";
/// The row's `spec` or `record` is not the blob's.
pub const STUDY_ROW_RECORD: &str = "study_row_record";
/// The row's `evidence_refs` is not led by the blob's digest.
pub const STUDY_ROW_EVIDENCE: &str = "study_row_evidence";
/// The row's `refs` names a role a study row may not: anything but `prev`,
/// `further_prev`, `target` and `also.cites` (CC 3.1.12: "no head and no
/// other role").
pub const STUDY_ROW_REFS: &str = "study_row_refs";
/// The row's `spec` is a format this build has no schema for: a finding
/// beside the row, never a refusal.
pub const STUDY_SPEC_NOT_VENDORED: &str = "study_spec_not_vendored";

/// The kind of record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StudyType {
    /// A `statement`.
    Statement,
    /// A `comparison`.
    Comparison,
    /// A `link`.
    Link,
    /// A `use`.
    Use,
}

impl StudyType {
    fn of(t: &str) -> Option<Self> {
        Some(match t {
            "statement" => Self::Statement,
            "comparison" => Self::Comparison,
            "link" => Self::Link,
            "use" => Self::Use,
            _ => return None,
        })
    }
}

/// A record that passed [`check_record`].
#[derive(Debug, Clone)]
pub struct StudyRecord {
    /// Its `id`.
    pub id: String,
    /// Its `type`.
    pub kind: StudyType,
    /// SHA-256 of the blob's bytes.
    pub digest: [u8; 32],
    /// The record.
    pub value: Json,
}

fn refuse(reason: &'static str, detail: impl Into<String>) -> StudyRefusal {
    StudyRefusal {
        reason,
        detail: detail.into(),
    }
}

fn validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let schema: Json = serde_json::from_str(STUDY_0_PIN.schema)
            .expect("the vendored study schema is JSON (pinned test)");
        jsonschema::validator_for(&schema)
            .expect("the vendored study schema compiles (pinned test)")
    })
}

/// The longest `detail` a schema refusal carries.
const MAX_DETAIL: usize = 512;

/// **Check one study record blob.**
///
/// # Errors
/// [`STUDY_RECORD_NOT_JSON`], [`STUDY_RECORD_SCHEMA`] (the failing paths) or
/// [`STUDY_RECORD_FAILS`] (the rules, by name, sorted).
pub fn check_record(blob: &[u8]) -> Result<StudyRecord, StudyRefusal> {
    let value: Json =
        serde_json::from_slice(blob).map_err(|e| refuse(STUDY_RECORD_NOT_JSON, e.to_string()))?;
    if !value.is_object() {
        return Err(refuse(STUDY_RECORD_NOT_JSON, "not an object"));
    }
    let v = validator();
    if !v.is_valid(&value) {
        let mut paths: Vec<String> = v
            .iter_errors(&value)
            .map(|e| format!("{}", e.instance_path()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        paths.truncate(8);
        let mut detail = paths.join(", ");
        if detail.is_empty() {
            detail.push('/');
        }
        detail.truncate(MAX_DETAIL);
        return Err(refuse(STUDY_RECORD_SCHEMA, detail));
    }
    let kind = value
        .get("type")
        .and_then(Json::as_str)
        .and_then(StudyType::of)
        .ok_or_else(|| refuse(STUDY_RECORD_SCHEMA, "/type"))?;
    let fails = match kind {
        StudyType::Statement => statement_fails(&value),
        StudyType::Comparison => comparison_fails(&value),
        StudyType::Link => BTreeSet::new(),
        StudyType::Use => names_a_statement(&value),
    };
    if !fails.is_empty() {
        return Err(refuse(
            STUDY_RECORD_FAILS,
            fails.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }
    let id = value
        .get("id")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(StudyRecord {
        id,
        kind,
        digest: Sha256::digest(blob).into(),
        value,
    })
}

fn s<'a>(r: &'a Json, k: &str) -> Option<&'a str> {
    r.get(k).and_then(Json::as_str)
}

fn has(r: &Json, k: &str) -> bool {
    r.get(k).is_some()
}

/// `format/study.py`'s `statement`, less the rules that read other records,
/// and the rules of the additions.
fn statement_fails(r: &Json) -> BTreeSet<&'static str> {
    let mut bad = BTreeSet::new();
    let kind = s(r, "kind").unwrap_or_default();
    let strength = s(r, "strength");
    let held = s(r, "held").unwrap_or_default();
    let grounds: &[Json] = r
        .get("grounds")
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice);
    let roles: BTreeSet<&str> = grounds.iter().filter_map(|g| s(g, "role")).collect();
    let fits = match kind {
        "proof" => strength == Some("proved"),
        "fact" => strength == Some("measured"),
        "question" => strength == Some("open"),
        "definition" | "choice" | "lesson" => strength.is_none(),
        "conclusion" => matches!(strength, Some("measured" | "open" | "wager")),
        _ => false,
    };
    if !fits {
        bad.insert("strength_does_not_fit_kind");
    }
    if has(r, "lesson") != (kind == "lesson") {
        bad.insert("lesson_parts");
    }
    if held == "reported" && !roles.contains("source") {
        bad.insert("reported_without_source");
    }
    if held == "asserted" {
        if kind != "definition" && !has(r, "wrong_if") {
            bad.insert("nothing_could_prove_it_wrong");
        }
        if grounds.iter().any(|g| {
            s(g, "role") != Some("mentions") && g.get("ref").is_some_and(|x| has(x, "place"))
        }) {
            bad.insert("ground_not_pinned");
        }
        if strength == Some("proved") && !roles.contains("proof") {
            bad.insert("proved_without_proof");
        }
        if strength == Some("measured")
            && !roles
                .iter()
                .any(|r| matches!(*r, "run" | "rests_on" | "replay"))
        {
            bad.insert("measured_without_run");
        }
    }
    for g in grounds {
        if matches!(s(g, "role"), Some("rests_on" | "case_of"))
            && !g
                .get("ref")
                .is_some_and(|x| has(x, "record") || has(x, "row"))
        {
            bad.insert("must_name_a_record");
        }
    }
    for d in r
        .get("reads")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let n = d
            .get("readers")
            .and_then(Json::as_array)
            .map_or(0, Vec::len);
        if (s(d, "joint") == Some("single")) != (n == 1) {
            bad.insert("joint_does_not_fit_readers");
        }
    }
    // The additions (CIRISHolon#513).
    if has(r, "decided_by") && !matches!(strength, Some("open" | "wager")) {
        bad.insert("decided_by_needs_open_or_wager");
    }
    if has(r, "owed") {
        if kind != "question" {
            bad.insert("owed_test_is_a_question");
        }
        if !has(r, "decided_by") {
            bad.insert("owed_test_without_decided_by");
        }
    }
    bad
}

/// `format/study.py`'s `comparison`, less "scored twice under one rule",
/// which reads other records.
fn comparison_fails(r: &Json) -> BTreeSet<&'static str> {
    let mut bad = names_a_statement(r);
    let scored = s(r, "state") == Some("scored");
    if !scored && (has(r, "match") || has(r, "effect")) {
        bad.insert("match_does_not_fit_state");
    }
    if scored && !has(r, "match") && !(has(r, "verdict") && has(r, "why")) {
        bad.insert("match_does_not_fit_state");
    }
    if !scored && !has(r, "why") {
        bad.insert("gap_without_reason");
    }
    let sealed = s(r, "sealed").unwrap_or_default();
    if sealed != "unknown" && !has(r, "sealed_by") {
        bad.insert("sealed_without_evidence");
    }
    if r.get("sealed_by").is_some_and(Json::is_object) && sealed != "before" {
        bad.insert("sealed_form_is_for_before");
    }
    if let Some(n) = r.get("runs").filter(|n| has(n, "planned")) {
        let (p, f) = (
            n.get("planned").and_then(Json::as_u64).unwrap_or(0),
            n.get("finished").and_then(Json::as_u64).unwrap_or(0),
        );
        if scored && f < p && !has(r, "why") {
            bad.insert("runs_missing_without_reason");
        }
        if scored && f == 0 {
            bad.insert("scored_without_a_run");
        }
    }
    bad
}

/// A comparison or a use names its statement as a record or a row.
fn names_a_statement(r: &Json) -> BTreeSet<&'static str> {
    let mut bad = BTreeSet::new();
    if !r
        .get("statement")
        .is_some_and(|x| has(x, "record") || has(x, "row"))
    {
        bad.insert("must_name_a_statement");
    }
    bad
}

/// A study row's own members, as [`check_row`] read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StudyRow {
    /// The family (`study:statement`, ...).
    pub family: &'static str,
    /// The record type the family carries.
    pub record_type: StudyType,
    /// `spec`: the format whose checks the signer ran.
    pub spec: String,
    /// `record`: the record's id.
    pub record: String,
    /// The digest `evidence_refs` leads with: the record blob's.
    pub blob: [u8; 32],
    /// `score`, fixed six: +1 000 000 or -1 000 000.
    pub score: i64,
}

/// **Check a study row's own members** (CC 3.1.12, the study rules of
/// `family_payloads_v2.cddl` at CIRISConstitution 5134916d): `dimension` is a
/// study family's `:v1`; `score` is +1 or -1 (fixed six); `spec` and
/// `record` are text of 1 to 128 bytes; `evidence_refs` is led by a
/// `[-16, digest]`; `refs`, when present, names only `prev`, `further_prev`,
/// `target` and `also.cites` ("no head and no other role"). A study row has
/// no `confidence`; nothing here reads or wants one. These are the row's own
/// members, so a row that breaks one is refused. Nothing here reads the
/// blob: a study row never waits for it, and its content is no reason to
/// refuse the row.
///
/// # Errors
/// [`STUDY_ROW_FAMILY`], [`STUDY_ROW_SCORE`], [`STUDY_ROW_RECORD`] or
/// [`STUDY_ROW_EVIDENCE`].
pub fn check_row(dimension: &str, payload: &Value) -> Result<StudyRow, StudyRefusal> {
    let family = dimension
        .strip_suffix(":v1")
        .and_then(|f| STUDY_FAMILIES.iter().find(|(x, _)| *x == f))
        .ok_or_else(|| {
            refuse(
                STUDY_ROW_FAMILY,
                format!("{dimension:?} is no study family"),
            )
        })?;
    let score = match payload.get_text("score") {
        Some(Value::Uint(u)) => i64::try_from(*u).ok(),
        Some(Value::Nint(n)) => i64::try_from(*n).ok().map(|n| -1 - n),
        _ => None,
    };
    let score = match score {
        Some(x) if x == SCORE_HELD || x == -SCORE_HELD => x,
        other => return Err(refuse(STUDY_ROW_SCORE, format!("{other:?}"))),
    };
    let text = |k: &str| payload.get_text(k).and_then(Value::as_text);
    let spec = match text("spec") {
        Some(x) if !x.is_empty() && x.len() <= MAX_RECORD_ID_BYTES => x.to_owned(),
        other => return Err(refuse(STUDY_ROW_RECORD, format!("spec {other:?}"))),
    };
    if let Some(refs) = payload.get_text("refs") {
        let roles = refs
            .as_map()
            .ok_or_else(|| refuse(STUDY_ROW_REFS, "refs is not a map"))?;
        for (k, v) in roles {
            match k.as_text() {
                Some("prev" | "further_prev" | "target") => {}
                Some("also") => {
                    let also = v
                        .as_map()
                        .ok_or_else(|| refuse(STUDY_ROW_REFS, "also is not a map"))?;
                    for (role, _) in also {
                        if role.as_text() != Some("cites") {
                            return Err(refuse(
                                STUDY_ROW_REFS,
                                format!("also.{:?}", role.as_text()),
                            ));
                        }
                    }
                }
                other => return Err(refuse(STUDY_ROW_REFS, format!("{other:?}"))),
            }
        }
    }
    let record = match text("record") {
        Some(id) if !id.is_empty() && id.len() <= MAX_RECORD_ID_BYTES => id.to_owned(),
        other => return Err(refuse(STUDY_ROW_RECORD, format!("record {other:?}"))),
    };
    let first = payload
        .get_text("evidence_refs")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_array);
    let blob = match first {
        Some([alg, d]) if alg.as_i64() == Some(-16) => d
            .as_bytes()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| refuse(STUDY_ROW_EVIDENCE, "the lead digest is not 32 bytes"))?,
        _ => {
            return Err(refuse(
                STUDY_ROW_EVIDENCE,
                "evidence_refs is not led by [-16, digest]",
            ))
        }
    };
    let record_type = StudyType::of(family.1).unwrap_or(StudyType::Statement);
    Ok(StudyRow {
        family: family.0,
        record_type,
        spec,
        record,
        blob,
        score,
    })
}

/// The blob held is not the one its row names: its digest, its type or its
/// id differ from the row's.
pub const STUDY_BLOB_NOT_THE_ROWS: &str = "study_blob_not_the_rows";

/// **Check a held blob against its row**: [`check_record`], then that the
/// blob is the row's (its digest is the one `evidence_refs` leads with, its
/// type the family's, its id the row's `record`). A REPORT beside the row,
/// never a refusal of it: a -1 row over a record that fails is a valid row,
/// and a +1 row over one is worth reporting (CC on 3.1.12, 2026-12-20).
///
/// # Errors
/// The finding: [`STUDY_SPEC_NOT_VENDORED`], [`STUDY_RECORD_NOT_JSON`], [`STUDY_RECORD_SCHEMA`],
/// [`STUDY_RECORD_FAILS`] or [`STUDY_BLOB_NOT_THE_ROWS`].
pub fn check_blob(row: &StudyRow, blob: &[u8]) -> Result<StudyRecord, StudyRefusal> {
    if row.spec != STUDY_SPEC {
        return Err(refuse(STUDY_SPEC_NOT_VENDORED, row.spec.clone()));
    }
    let digest: [u8; 32] = Sha256::digest(blob).into();
    if digest != row.blob {
        return Err(refuse(
            STUDY_BLOB_NOT_THE_ROWS,
            format!("the blob hashes to {}", hex::encode(digest)),
        ));
    }
    let rec = check_record(blob)?;
    if rec.kind != row.record_type {
        return Err(refuse(
            STUDY_BLOB_NOT_THE_ROWS,
            format!("{} carries a {:?} record", row.family, rec.kind),
        ));
    }
    if rec.id != row.record {
        return Err(refuse(
            STUDY_BLOB_NOT_THE_ROWS,
            format!("the record's id is {:?}", rec.id),
        ));
    }
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_pin_is_the_files_bytes() {
        assert_eq!(
            hex::encode(Sha256::digest(STUDY_0_PIN.schema.as_bytes())),
            STUDY_0_PIN.sha256
        );
        let _ = validator();
    }

    fn proof() -> Json {
        json!({
            "spec": STUDY_SPEC, "type": "statement", "id": "a.proof", "author": "a",
            "held": "asserted", "kind": "proof", "says": "It holds.",
            "about": {"what": "model", "name": "m"}, "when": "always",
            "strength": "proved", "wrong_if": "a counterexample",
            "grounds": [{"role": "proof", "ref": {"file": {"alg": "sha-256", "value": "0".repeat(64)}}}]
        })
    }

    fn bytes(v: &Json) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    fn reason(v: &Json) -> Result<(), (&'static str, String)> {
        check_record(&bytes(v))
            .map(|_| ())
            .map_err(|e| (e.reason, e.detail))
    }

    #[test]
    fn a_base_record_is_taken() {
        assert_eq!(reason(&proof()), Ok(()));
    }

    #[test]
    fn not_json_and_off_schema_are_refused() {
        assert_eq!(
            check_record(b"nope").unwrap_err().reason,
            STUDY_RECORD_NOT_JSON
        );
        assert_eq!(
            check_record(b"[1]").unwrap_err().reason,
            STUDY_RECORD_NOT_JSON
        );
        let mut v = proof();
        v["colour"] = json!("red");
        assert_eq!(reason(&v).unwrap_err().0, STUDY_RECORD_SCHEMA);
        let mut v = proof();
        v["id"] = json!("Not An Id");
        assert_eq!(reason(&v).unwrap_err().0, STUDY_RECORD_SCHEMA);
    }

    #[test]
    fn the_records_own_rules_refuse_by_name() {
        let mut v = proof();
        v["strength"] = json!("measured");
        let e = reason(&v).unwrap_err();
        assert_eq!(e.0, STUDY_RECORD_FAILS);
        assert!(e.1.contains("strength_does_not_fit_kind"), "{e:?}");
        assert!(e.1.contains("measured_without_run"), "{e:?}");
        let mut v = proof();
        v.as_object_mut().unwrap().remove("wrong_if");
        assert_eq!(
            reason(&v),
            Err((STUDY_RECORD_FAILS, "nothing_could_prove_it_wrong".into()))
        );
    }

    fn question() -> Json {
        json!({
            "spec": STUDY_SPEC, "type": "statement", "id": "a.owed", "author": "a",
            "held": "reported", "kind": "question", "says": "Owed: a proof.",
            "about": {"what": "model", "name": "the test of C.6"}, "when": "now",
            "strength": "open",
            "decided_by": "a Lean proof or refutation",
            "owed": {"what": "prove it", "confirms": "proved as stated", "kills": "refuted",
                     "registered": "A9B_ENCOUNTER1_STAKE", "group": "math", "state": "registered"},
            "paper": {"ref": {"record": "paper.clean"}, "number": "C.6", "mark": "open"},
            "grounds": [
                {"role": "source", "ref": {"record": "paper.clean.comp.c_6"}},
                {"role": "replay", "ref": {"record": "run.a"}, "how": "byte-equal (cmp)"}
            ]
        })
    }

    #[test]
    fn the_additions_are_taken() {
        assert_eq!(reason(&question()), Ok(()));
        let link = json!({"spec": STUDY_SPEC, "type": "link", "id": "a.replaces", "author": "a",
            "from": {"record": "draft.2"}, "relation": "replaces", "to": {"record": "draft.1"},
            "because": "the frozen registration replaced the draft"});
        assert_eq!(reason(&link), Ok(()));
        let cmp = json!({"spec": STUDY_SPEC, "type": "comparison", "id": "a.cmp", "author": "a",
            "statement": {"record": "a.owed"}, "stake": {"record": "a.stake"}, "clause": "rule 1",
            "expected": "met", "chance": "0.5", "sealed": "before",
            "sealed_by": {"freeze": {"place": {"repo": "CIRISAI/CIRISHolon",
                "commit": "2082dcf2".repeat(5), "path": "stake.md"}},
                "audit": {"record": "run.freeze_check"},
                "reads": [{"by": "reader 1", "model": "m", "verdict": "no holes"}]},
            "runs": {"planned": 1, "finished": 1}, "state": "scored", "match": "met"});
        assert_eq!(reason(&cmp), Ok(()));
    }

    #[test]
    fn the_additions_rules_refuse() {
        let mut v = question();
        v.as_object_mut().unwrap().remove("decided_by");
        assert_eq!(
            reason(&v),
            Err((STUDY_RECORD_FAILS, "owed_test_without_decided_by".into()))
        );
        let mut v = proof();
        v["decided_by"] = json!("a measurement");
        assert_eq!(
            reason(&v),
            Err((STUDY_RECORD_FAILS, "decided_by_needs_open_or_wager".into()))
        );
        let mut v = question();
        v["owed"]["group"] = json!("vibes");
        assert_eq!(reason(&v).unwrap_err().0, STUDY_RECORD_SCHEMA);
        let mut v = question();
        v["paper"]["mark"] = json!("maybe");
        assert_eq!(reason(&v).unwrap_err().0, STUDY_RECORD_SCHEMA);
    }

    fn payload(rec: &Json, score: i64, lead: [u8; 32]) -> Value {
        let t = |s: &str| Value::Text(s.to_owned());
        let sc = if score >= 0 {
            Value::Uint(score.unsigned_abs())
        } else {
            Value::Nint(score.unsigned_abs() - 1)
        };
        Value::Map(vec![
            (t("dimension"), t("study:statement:v1")),
            (t("score"), sc),
            (t("spec"), t(STUDY_SPEC)),
            (t("record"), t(rec["id"].as_str().unwrap())),
            (
                t("evidence_refs"),
                Value::Array(vec![Value::Array(vec![
                    Value::Nint(15),
                    Value::Bytes(lead.to_vec()),
                ])]),
            ),
        ])
    }

    #[test]
    fn a_row_is_checked_by_its_own_members() {
        let rec = proof();
        let blob = bytes(&rec);
        let d: [u8; 32] = Sha256::digest(&blob).into();
        let row = check_row("study:statement:v1", &payload(&rec, SCORE_HELD, d)).expect("row");
        assert_eq!(
            (row.record.as_str(), row.blob, row.score),
            ("a.proof", d, SCORE_HELD)
        );
        assert!(check_row("study:statement:v1", &payload(&rec, -SCORE_HELD, d)).is_ok());
        // The row's own members are checked without the blob: any digest leads.
        assert!(check_row("study:statement:v1", &payload(&rec, SCORE_HELD, [7; 32])).is_ok());
        let r = |dim: &str, p: &Value| check_row(dim, p).unwrap_err().reason;
        assert_eq!(
            r("chat:general:v1", &payload(&rec, SCORE_HELD, d)),
            STUDY_ROW_FAMILY
        );
        assert_eq!(
            r("study:statement:v2", &payload(&rec, SCORE_HELD, d)),
            STUDY_ROW_FAMILY
        );
        assert_eq!(
            r("study:statement:v1", &payload(&rec, 500_000, d)),
            STUDY_ROW_SCORE
        );
        let mut long = rec.clone();
        long["id"] = json!("a".repeat(MAX_RECORD_ID_BYTES + 1));
        assert_eq!(
            r("study:statement:v1", &payload(&long, SCORE_HELD, d)),
            STUDY_ROW_RECORD
        );
        let t = |s: &str| Value::Text(s.to_owned());
        let with = |k: &str, v: Value| {
            let mut p = payload(&rec, SCORE_HELD, d);
            if let Value::Map(m) = &mut p {
                m.retain(|(x, _)| x.as_text() != Some(k));
                m.push((t(k), v));
            }
            p
        };
        let rr = Value::Array(vec![]);
        let ok = Value::Map(vec![
            (t("prev"), rr.clone()),
            (t("further_prev"), rr.clone()),
            (t("target"), rr.clone()),
            (t("also"), Value::Map(vec![(t("cites"), rr.clone())])),
        ]);
        assert!(check_row("study:statement:v1", &with("refs", ok)).is_ok());
        for bad in [
            Value::Map(vec![(t("head"), rr.clone())]),
            Value::Map(vec![(t("answers"), rr.clone())]),
            Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("stands_on"), rr.clone())]),
            )]),
        ] {
            assert_eq!(r("study:statement:v1", &with("refs", bad)), STUDY_ROW_REFS);
        }
        // Another format's spec is a row that stands; its blob is not read.
        let row1 = check_row("study:statement:v1", &with("spec", t("ciris/study/1")))
            .expect("a later spec stands");
        assert_eq!(
            check_blob(&row1, &blob).unwrap_err().reason,
            STUDY_SPEC_NOT_VENDORED
        );
    }

    #[test]
    fn a_held_blob_is_reported_against_its_row() {
        let rec = proof();
        let blob = bytes(&rec);
        let d: [u8; 32] = Sha256::digest(&blob).into();
        let row = check_row("study:statement:v1", &payload(&rec, SCORE_HELD, d)).expect("row");
        assert!(check_blob(&row, &blob).is_ok());
        let f = |row: &StudyRow, b: &[u8]| check_blob(row, b).unwrap_err().reason;
        // Another blob than the one the row names.
        assert_eq!(f(&row, b"{}"), STUDY_BLOB_NOT_THE_ROWS);
        // The row's blob, under the wrong family or id.
        let as_link = check_row("study:link:v1", &payload(&rec, SCORE_HELD, d)).expect("row");
        assert_eq!(f(&as_link, &blob), STUDY_BLOB_NOT_THE_ROWS);
        let mut other = rec.clone();
        other["id"] = json!("another.id");
        let wrong_id =
            check_row("study:statement:v1", &payload(&other, SCORE_HELD, d)).expect("row");
        assert_eq!(f(&wrong_id, &blob), STUDY_BLOB_NOT_THE_ROWS);
        // A blob that is the row's and fails the format: a finding, at -1 too.
        let mut bad = rec.clone();
        bad.as_object_mut().unwrap().remove("wrong_if");
        let bb = bytes(&bad);
        let bd: [u8; 32] = Sha256::digest(&bb).into();
        let row = check_row("study:statement:v1", &payload(&bad, -SCORE_HELD, bd))
            .expect("the row stands");
        assert_eq!(f(&row, &bb), STUDY_RECORD_FAILS);
    }
}
