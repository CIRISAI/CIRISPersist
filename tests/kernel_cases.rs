//! Door replay of Kernel's minted seat cases (candidate vectors in
//! `tests/vectors/kernel_cases/`). Stage 1: admit every statement of each
//! case through persist's public edition-2 door and PRINT what the door did.
//! It asserts only that the files load, every hex decodes, and that the ids
//! of the statements persist admits equal the vector's. It does NOT assert
//! that everything admits: the printed table is the finding.
//! Stage 2 (scaffold): the question dispatcher, `Unsupported` everywhere.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::genesis::put_genesis_bundle;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/kernel_cases")
}

fn load(name: &str) -> Value {
    let p = dir().join(name);
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}")))
        .unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "kernel-cases-replay".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("construct engine")
}

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"));
    v.try_into().unwrap_or_else(|_| panic!("not 32 bytes: {s}"))
}

#[derive(Debug, Clone, PartialEq)]
enum Verdict {
    Admitted,
    Held(String),
    Refused(String, String),
}

struct Stmt {
    label: String,
    bytes: Vec<u8>,
    statement_id: [u8; 32],
    row_id: Option<[u8; 32]>,
    object_id: Option<[u8; 32]>,
}

fn statements_of(case: &Value, pools: &BTreeMap<String, String>) -> Vec<Stmt> {
    case["statements"]
        .as_array()
        .expect("statements")
        .iter()
        .map(|s| {
            let key = s["statement"].as_str().expect("pool key");
            let h = pools
                .get(key)
                .unwrap_or_else(|| panic!("pool key {key} not in any pool"));
            Stmt {
                label: s["label"].as_str().unwrap().to_owned(),
                bytes: hex::decode(h).unwrap_or_else(|e| panic!("hex of {key}: {e}")),
                statement_id: hex32(s["statement_id_hex"].as_str().unwrap()),
                row_id: s["row_id_hex"].as_str().map(hex32),
                object_id: s["object_id_hex"].as_str().map(hex32),
            }
        })
        .collect()
}

fn fam(bytes: &[u8]) -> String {
    family_of_statement(bytes)
        .map(|(f, t)| format!("{f} / {t}"))
        .unwrap_or_else(|| "(undecodable)".into())
}

// ---- stage 2 scaffold: the question dispatcher -----------------------------

#[derive(Debug)]
#[allow(dead_code)]
enum Answer {
    Unsupported(String),
}

/// Subject decoding: a key is named by its key name through `keys`; a row or
/// object by its label through `names`. Returns a printable description.
fn describe_subject(case: &Value, subject: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(k) = subject["key"].as_str() {
        let id = case["keys"][k]["identity"].as_str().unwrap_or("?");
        parts.push(format!("key {k} = {id}"));
    }
    if let Some(o) = subject.get("obj") {
        let label = o["label"].as_str().unwrap_or("?");
        let kind = o["id"].as_str().unwrap_or("?");
        let hexid = case["names"][label]
            .get("row_id_hex")
            .or_else(|| case["names"][label].get("object_id_hex"))
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        parts.push(format!("{kind} {label} = {hexid}"));
    }
    if let Some(s) = subject["scope"].as_str() {
        parts.push(format!("scope {s}"));
    }
    parts.join(", ")
}

fn answer(case: &Value, q: &Value) -> Answer {
    let subject = describe_subject(case, &q["subject"]);
    match q["fn"].as_str().unwrap_or("") {
        "seat::Seats::stands"
        | "seat::Seats::holders"
        | "seat::Seats::roster"
        | "seat::Seats::dissolved"
        | "layers::conclude" => Answer::Unsupported(format!("{} [{subject}]", q["fn"])),
        other => Answer::Unsupported(format!("unknown fn {other} [{subject}]")),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_cases_door_replay() {
    let index = load("seats_minted.json");
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let cases = index["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 18, "eighteen cases");
    let mut total = 0;
    for c in cases {
        total += statements_of(c, &pools).len();
    }
    assert_eq!(total, 329, "329 statements");

    let mut table = Vec::new();
    let mut lines = Vec::new();
    let mut all_admitted: Vec<String> = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap().to_owned();
        let stmts = statements_of(case, &pools);
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let mut verdicts: Vec<Verdict> = vec![Verdict::Held("not reached".into()); stmts.len()];
        let mut i = 0;
        while i < stmts.len() {
            let s = &stmts[i];
            if let Some(oid) = s.object_id {
                // A bundle object: its voices go through the object door together.
                let group: Vec<usize> = (i..stmts.len())
                    .filter(|j| stmts[*j].object_id == Some(oid))
                    .collect();
                let voices: Vec<Vec<u8>> = group.iter().map(|j| stmts[*j].bytes.clone()).collect();
                let res = put_genesis_bundle(dirc.as_ref(), &voices, None).await;
                for j in &group {
                    verdicts[*j] = match &res {
                        Ok(a) if !a.placed.is_empty() && a.not_placed.is_empty() => {
                            Verdict::Admitted
                        }
                        Ok(a) if !a.not_placed.is_empty() => {
                            let n = &a.not_placed[0];
                            let m = format!("{:?} refused={:?}", n.detail, n.refused);
                            if n.waiting {
                                Verdict::Held(format!("{}: {m}", n.token))
                            } else {
                                Verdict::Refused(n.token.to_owned(), m)
                            }
                        }
                        Ok(a) => Verdict::Refused(
                            "no_placement".into(),
                            format!("placed 0, not_placed 0, unreadable {:?}", a.unreadable),
                        ),
                        Err(e) => Verdict::Refused(e.kind().to_owned(), e.to_string()),
                    };
                }
                // The group is judged together: skip its remaining members.
                i += 1;
                while i < stmts.len() && stmts[i].object_id == Some(oid) {
                    i += 1;
                }
                continue;
            }
            verdicts[i] = match engine.put_edition2_statement(&s.bytes, None).await {
                Ok(StatementOutcome::Pending { .. }) => {
                    Verdict::Held("pending (counted row, short of its protocol)".into())
                }
                Ok(o) => {
                    let rid = match &o {
                        StatementOutcome::KeyPlane { row_id, .. }
                        | StatementOutcome::Voice { row_id, .. }
                        | StatementOutcome::Row { row_id, .. } => Some(row_id.0),
                        _ => None,
                    };
                    // The ids persist computed must equal the vector's.
                    if let (Some(r), Some(want)) = (rid, s.row_id) {
                        assert_eq!(r, want, "{id} {}: row id differs from the vector", s.label);
                    }
                    assert_eq!(
                        statement_id_of(&s.bytes),
                        Some(s.statement_id),
                        "{id} {}: statement id differs from the vector",
                        s.label
                    );
                    let held = dirc.edition2_statement(&s.statement_id).await;
                    match held {
                        Ok(Some(b)) => {
                            assert_eq!(b, s.bytes, "{id} {}: stored bytes differ", s.label)
                        }
                        other => {
                            lines.push(format!(
                                "{id}\t{}\tstatement id not readable back: {other:?}",
                                s.label
                            ));
                        }
                    }
                    Verdict::Admitted
                }
                Err(e) => Verdict::Refused(e.kind().to_owned(), e.to_string()),
            };
            i += 1;
        }
        let (mut a, mut h, mut r) = (0, 0, 0);
        for (s, v) in stmts.iter().zip(&verdicts) {
            match v {
                Verdict::Admitted => a += 1,
                Verdict::Held(m) => {
                    h += 1;
                    lines.push(format!(
                        "HELD    {id} | {} | {} | {m}",
                        s.label,
                        fam(&s.bytes)
                    ));
                }
                Verdict::Refused(t, m) => {
                    r += 1;
                    lines.push(format!(
                        "REFUSED {id} | {} | {} | {t} | {m}",
                        s.label,
                        fam(&s.bytes)
                    ));
                }
            }
        }
        if h == 0 && r == 0 {
            all_admitted.push(id.clone());
        }
        table.push(format!("{id:<48} {:>4} {a:>4} {h:>4} {r:>4}", stmts.len()));
    }
    println!(
        "\n{:<48} {:>4} {:>4} {:>4} {:>4}",
        "case", "stmt", "adm", "held", "ref"
    );
    for t in &table {
        println!("{t}");
    }
    println!("\n-- refusals and holds --");
    for l in &lines {
        println!("{l}");
    }
    println!("\nfully admitted cases: {all_admitted:?}");

    // Stage 2 scaffold: decode every question's subject; every answer is Unsupported.
    let mut nq = 0;
    for case in cases {
        for q in case["questions"].as_array().expect("questions") {
            assert!(matches!(answer(case, q), Answer::Unsupported(_)));
            nq += 1;
        }
    }
    println!("questions decoded: {nq}");
}
