//! The new statement door (`ciris_persist::ask::admit`) replayed over the
//! sixteen minted seat cases (`tests/vectors/kernel_cases/`). Every statement
//! is valid at CIRISVerify's door, so the new door must keep every one:
//! (a) none is refused, (b) the computed ids equal the vector's, (c) every
//! stored statement reads back byte-identical, (d) at the end of a case
//! nothing is still held, (e) `ids_of` agrees with the vector.
//!
//! Bundle objects (cases r8 to r10) go through the object door with the
//! case reader's anchor (`reader.anchor.bundle` = the object id of `b0`).
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::admit::{
    admit, admit_object, held_for_identity, ids_of, lacks, recheck, recheck_asking_always,
    statement_outcome, waiting_on, Admitted, ConcludedOccurrences, NothingConcluded,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::genesis::Anchor;
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{verify_row_statement, Verdict};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// The clock the hand-built tests pass to the door: after every instant they use.
const NOW_MS: u64 = 1_000_000;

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
        "door-admit-replay".into(),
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

struct Stmt {
    label: String,
    bytes: Vec<u8>,
    statement_id: [u8; 32],
    row_id: Option<[u8; 32]>,
    object_id: Option<[u8; 32]>,
    outside_record: bool,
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
                outside_record: s["outside_record"].as_bool().unwrap_or(false),
            }
        })
        .collect()
}

/// The cases whose bundle objects need the object door, the reader's anchor
/// and the minter's MOCK attestation root for the custody gate. The root is
/// registered through `genesis::add_test_attestation_root`, which exists only
/// with the cargo feature `test-anchor` and acts only when Verify's test mode
/// is active (`CIRIS_TESTING_MODE=true`, set below). Without the feature the
/// custody gate cannot be satisfied: these cases are printed, not asserted.
const ROOT_CASES: [&str; 5] = [
    "seat.root.r8_grant_seats_grantee",
    "seat.root.r8_acceptance_by_grantee_not_seated",
    "seat.root.r8_person_grantee_not_seated",
    "seat.root.r9_hop_not_accepted",
    "seat.root.r10_depth_cap",
];
const ROOT_CASES_ASSERTED: bool = cfg!(feature = "test-anchor");

/// Asserted to BE Held at the end (nothing else may be added):
/// - key.end.rotation_without_old_signature qB/B: the case leaves out the old
///   key's statement.
/// - key.end.rotation_at_old_end qB/B: a definite No by held bytes (a held
///   rotation of B under A names A's record, which does not cover the
///   rotation's instant); CIRISVerify v23.8.0 cannot tell it from the
///   unproven kind, so it is held; Verify's next release answers Invalid and
///   a door may then refuse it.
const EXPECTED_HELD_AT_END: [(&str, &str); 4] = [
    ("key.end.rotation_without_old_signature", "qB/B"),
    ("key.end.rotation_at_old_end", "qB/B"),
    // k2 is added to two persons' lists (k1's and t1's): its own record is
    // never proven of either, and waits (Verify's expected file: `waiting`).
    ("persons.two_persons_two_records", "rec.k2/k2"),
    ("persons.two_persons_key_kept", "rec.k2/k2"),
];

/// TEST STAND-IN for the rule crate's conclusion of the self-roster add (the
/// lead's ask layer supplies the real one). It concludes an occurrence row
/// once ALL of that row's statements listed in the case have been admitted as
/// Kept (Valid), which is the one-key-roster case only.
#[derive(Default)]
struct TestConcluded(std::sync::Mutex<std::collections::BTreeSet<RowId>>);

#[async_trait::async_trait]
impl ConcludedOccurrences for TestConcluded {
    async fn is_concluded(&self, row: &RowId) -> bool {
        self.0.lock().expect("lock").contains(row)
    }
}

/// Conclude every occurrence row of the case whose statements are all kept.
/// Returns whether any row was newly concluded.
fn conclude(
    stmts: &[Stmt],
    kept: &std::collections::BTreeSet<usize>,
    concl: &TestConcluded,
) -> bool {
    let mut changed = false;
    for (i, s) in stmts.iter().enumerate() {
        let Some(rid) = s.row_id else { continue };
        let is_occurrence =
            ciris_persist::federation::edition2::emit::family_of_statement(&s.bytes)
                .is_some_and(|(f, _)| f == "identity:occurrence");
        if !is_occurrence || !kept.contains(&i) {
            continue;
        }
        let all = stmts
            .iter()
            .enumerate()
            .filter(|(_, o)| o.row_id == Some(rid))
            .all(|(j, _)| kept.contains(&j));
        if all && concl.0.lock().expect("lock").insert(RowId(rid)) {
            changed = true;
        }
    }
    changed
}

/// A statement's CWT `iss`.
fn iss_of(bytes: &[u8]) -> String {
    use ciris_verify_core::cde::{decode, Value};
    (|| {
        let Value::Tag(18, inner) = decode(bytes).ok()? else {
            return None;
        };
        let protected = decode(inner.as_array()?.first()?.as_bytes()?).ok()?;
        protected
            .get_int(15)?
            .get_int(1)?
            .as_text()
            .map(str::to_owned)
    })()
    .unwrap_or_default()
}

/// A statement described for a report: family / row type, `iss`, `kid`.
fn describe(bytes: &[u8]) -> String {
    use ciris_verify_core::cde::{decode, Value};
    let parts = (|| {
        let Value::Tag(18, inner) = decode(bytes).ok()? else {
            return None;
        };
        let protected = decode(inner.as_array()?.first()?.as_bytes()?).ok()?;
        let text = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned);
        let claims = protected.get_int(15)?;
        Some(format!(
            "family {} / type {} / iss {} / sub {} / kid {}",
            text(protected.get_int(-70002)).unwrap_or_default(),
            text(protected.get_int(-70001)).unwrap_or_default(),
            text(claims.get_int(1)).unwrap_or_default(),
            text(claims.get_int(2)).unwrap_or_default(),
            hex::encode(protected.get_int(4)?.as_bytes()?),
        ))
    })();
    parts.unwrap_or_else(|| "(undecodable)".into())
}

#[tokio::test(flavor = "multi_thread")]
async fn door_admit_replays_the_minted_cases() {
    #[cfg(feature = "test-anchor")]
    {
        std::env::set_var("CIRIS_TESTING_MODE", "true");
        let root = load("seats_minted.json")["mock_attestation_root_der_hex"]
            .as_str()
            .expect("mock root")
            .to_owned();
        ciris_persist::federation::edition2::genesis::add_test_attestation_root(
            hex::decode(root).expect("root hex"),
        );
    }
    let mut failures: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut table: Vec<String> = Vec::new();
    for (file, n_cases) in [
        ("seats_minted.json", 18usize),
        ("keyview_minted.json", 12),
        ("persons_081_minted.json", 28),
        ("voices_minted.json", 7),
    ] {
        replay(file, n_cases, &mut failures, &mut notes, &mut table).await;
    }
    println!("\n-- door_admit table --");
    for t in &table {
        println!("{t}");
    }
    println!("\n-- notes --");
    for n in &notes {
        println!("{n}");
    }
    println!("\n-- failures --");
    for f in &failures {
        println!("{f}");
    }
    assert!(
        failures.is_empty(),
        "{} problems (listed above)",
        failures.len()
    );
}

/// The sha256 of Verify's expected-verdict files, copied unchanged from
/// CIRISVerify v23.11.0 (a51f237d); the persons file from CIRISVerify
/// main at 1aebd746 (PR #398: kernel-v0.8.1's persons cases).
const EXPECTED_SHA256: [(&str, &str); 3] = [
    (
        "keyview_expected.txt",
        "0f83263be29a35c37b1c1bbd5548269fd729dec13d9134c600ab917807699026",
    ),
    (
        "persons_081_expected.txt",
        "3b19b876eaf12eeb236c2af4e2a07eb55383fe7316a013ce47ef6523cb1164eb",
    ),
    (
        "voices_expected.txt",
        "7a0bb1396026f779b94c8d86cc3d02a819bdce4ceb26c6ce45ca5000ecd273a9",
    ),
];

/// Verify's expected verdict per statement: `(case, label) -> verdict`
/// (`valid`, `waiting`, `invalid:<token>`, `family:<token>`), or None for a set
/// with no expected file (seats are all Valid).
fn expected_verdicts(file: &str) -> Option<BTreeMap<(String, String), String>> {
    use sha2::{Digest, Sha256};
    let name = format!("{}_expected.txt", file.strip_suffix("_minted.json")?);
    let path = dir().join(&name);
    let bytes = std::fs::read(&path).ok()?;
    let want = EXPECTED_SHA256.iter().find(|(n, _)| *n == name)?.1;
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name}: pinned sha256"
    );
    let mut m = BTreeMap::new();
    for line in String::from_utf8(bytes).expect("utf8").lines() {
        let mut it = line.split_whitespace();
        if let (Some(c), Some(l), Some(v)) = (it.next(), it.next(), it.next()) {
            m.insert((c.to_owned(), l.to_owned()), v.to_owned());
        }
    }
    Some(m)
}

async fn replay(
    file: &str,
    n_cases: usize,
    failures: &mut Vec<String>,
    notes: &mut Vec<String>,
    table: &mut Vec<String>,
) {
    let index = load(file);
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let expected = expected_verdicts(file);
    let cases = index["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), n_cases, "{file}: case count");

    for case in cases {
        let id = case["id"].as_str().unwrap().to_owned();
        let asserted = !ROOT_CASES.contains(&id.as_str()) || ROOT_CASES_ASSERTED;
        let stmts = statements_of(case, &pools);
        // The clock passed to the door for this case: its latest `asserted_at`.
        let now_ms = stmts
            .iter()
            .filter_map(|s| ciris_persist::ask::admit::asserted_at_of(&s.bytes))
            .max()
            .unwrap_or(0);
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let d = dirc.as_ref();
        let mut case_failures: Vec<String> = Vec::new();
        let (mut kept, mut held) = (0usize, 0usize);
        let mut held_stmts: Vec<usize> = Vec::new();
        let mut kept_set: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        let concl = TestConcluded::default();
        let mut arrival: BTreeMap<String, String> = BTreeMap::new();

        let mut i = 0;
        while i < stmts.len() {
            let s = &stmts[i];
            // (e) `ids_of` against the vector, for every statement.
            match ids_of(&s.bytes) {
                Ok((sid, rid)) => {
                    if sid != s.statement_id {
                        case_failures
                            .push(format!("{id} {}: ids_of statement id differs", s.label));
                    }
                    if let Some(want) = s.row_id {
                        if rid.0 != want {
                            case_failures.push(format!("{id} {}: ids_of row id differs", s.label));
                        }
                    }
                }
                Err(e) => {
                    // An object voice is not a row statement: its object id is
                    // the vector's `object_id_hex`, read by the object door.
                    if s.object_id.is_none() {
                        case_failures.push(format!("{id} {}: ids_of refused: {e}", s.label));
                    }
                }
            }
            if let Some(oid) = s.object_id {
                let group: Vec<usize> = (i..stmts.len())
                    .filter(|j| stmts[*j].object_id == Some(oid))
                    .collect();
                let voices: Vec<Vec<u8>> = group.iter().map(|j| stmts[*j].bytes.clone()).collect();
                let anchor = case["reader"]["anchor"]["bundle"]["label"]
                    .as_str()
                    .and_then(|l| case["names"][l]["object_id_hex"].as_str())
                    .map(|h| Anchor::ObjectId(hex32(h)));
                match admit_object(d, &voices, anchor.as_ref()).await {
                    Ok(a) if !a.placed.is_empty() && a.not_placed.is_empty() => {
                        kept += group.len();
                    }
                    Ok(a) => case_failures.push(format!(
                        "{id} {}: object door placed {} not_placed {:?} unreadable {:?}",
                        s.label,
                        a.placed.len(),
                        a.not_placed
                            .iter()
                            .map(|n| format!("{} {:?}", n.token, n.detail))
                            .collect::<Vec<_>>(),
                        a.unreadable
                    )),
                    Err(e) => case_failures.push(format!(
                        "{id} {}: object door refused: {} {e}",
                        s.label,
                        e.kind()
                    )),
                }
                i += 1;
                while i < stmts.len() && stmts[i].object_id == Some(oid) {
                    i += 1;
                }
                continue;
            }
            match admit(d, &s.bytes, s.row_id.as_ref(), &concl, now_ms).await {
                Ok(a) => {
                    // (b) the computed ids equal the vector's.
                    if a.statement_id() != s.statement_id {
                        case_failures.push(format!("{id} {}: statement id differs", s.label));
                    }
                    if let Some(want) = s.row_id {
                        if a.row_id().0 != want {
                            case_failures.push(format!("{id} {}: row id differs", s.label));
                        }
                    }
                    match &a {
                        Admitted::Kept { .. } => {
                            kept += 1;
                            kept_set.insert(i);
                            if s.outside_record {
                                case_failures.push(format!(
                                    "{id} {}: outside its record, expected HELD, got Kept",
                                    s.label
                                ));
                            }
                        }
                        Admitted::Held {
                            lacks,
                            waits_on_key,
                            undetermined_authorship,
                            key_not_yet_of_iss,
                            key_walk_truncated,
                            ..
                        } => {
                            arrival.insert(
                                s.label.clone(),
                                format!(
                                    "lacks {} waits {} undetermined {} key_not_yet_of_iss {} \
                                     truncated {}",
                                    lacks.len(),
                                    waits_on_key.is_some(),
                                    undetermined_authorship,
                                    key_not_yet_of_iss.is_some(),
                                    key_walk_truncated
                                ),
                            );
                            held += 1;
                            if !s.outside_record {
                                held_stmts.push(i);
                            }
                            notes.push(format!(
                                "HELD at arrival {id} | {} | lacks {} | waits {waits_on_key:?} \
                                 | undetermined {undetermined_authorship} | outside_record {}",
                                s.label,
                                lacks.len(),
                                s.outside_record
                            ));
                        }
                        Admitted::Dropped { .. } => {
                            case_failures.push(format!(
                                "{id} {}: no vector row is an erased file row, got Dropped",
                                s.label
                            ));
                        }
                    }
                    // (c) byte-identical read-back.
                    match d.edition2_statement(&s.statement_id).await {
                        Ok(Some(b)) if b == s.bytes => {}
                        other => case_failures.push(format!(
                            "{id} {}: stored bytes differ or are not held ({})",
                            s.label,
                            match other {
                                Ok(Some(_)) => "differ".to_owned(),
                                Ok(None) => "not held".to_owned(),
                                Err(e) => e.to_string(),
                            }
                        )),
                    }
                    // A second admit of the same bytes is idempotent.
                    match admit(d, &s.bytes, None, &concl, now_ms).await {
                        Ok(b)
                            if !b.is_new()
                                && std::mem::discriminant(&b) == std::mem::discriminant(&a) => {}
                        Ok(_) => case_failures.push(format!(
                            "{id} {}: second admit reported new or a different verdict",
                            s.label
                        )),
                        Err(e) => case_failures
                            .push(format!("{id} {}: second admit refused: {e}", s.label)),
                    }
                }
                // (a) no statement is refused.
                Err(e) => case_failures.push(format!(
                    "REFUSED {id} | {} | {} | {e} | {}",
                    s.label,
                    e.kind(),
                    describe(&s.bytes)
                )),
            }
            // The ask layer's duty, driven here: when a key record or an
            // occurrence lands, read again every statement still held, until
            // nothing changes.
            let family = ciris_persist::federation::edition2::emit::family_of_statement(&s.bytes)
                .map(|(f, _)| f);
            if matches!(
                family.as_deref(),
                Some("key:record" | "identity:occurrence")
            ) {
                loop {
                    let mut changed = conclude(&stmts, &kept_set, &concl);
                    for j in held_stmts.clone() {
                        match recheck(d, &stmts[j].statement_id, &concl, now_ms).await {
                            Ok(Admitted::Kept { .. }) => {
                                held_stmts.retain(|x| *x != j);
                                kept_set.insert(j);
                                changed = true;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                held_stmts.retain(|x| *x != j);
                                changed = true;
                                case_failures.push(format!(
                                    "{id} {}: refused on recheck: {} {e}",
                                    stmts[j].label,
                                    e.kind()
                                ));
                            }
                        }
                    }
                    if !changed {
                        break;
                    }
                }
            }
            i += 1;
        }

        // Fail-open guard: every statement the door KEPT must read Valid at
        // Verify over a reference directory built by a FULL scan of every
        // held key record (and the concluded occurrences), not by the door's walk.
        for j in &kept_set {
            let s = &stmts[*j];
            if s.object_id.is_some() {
                continue;
            }
            let at = ciris_persist::ask::admit::asserted_at_of(&s.bytes);
            match reference_directory(d, &concl, at).await {
                Ok(reference) => match verify_row_statement(&s.bytes, &reference) {
                    Verdict::Valid(_) => {}
                    other => case_failures.push(format!(
                        "{id} {}: KEPT by the door, but Verify over every held key record reads {:?}",
                        s.label,
                        std::mem::discriminant(&other)
                    )),
                },
                Err(e) => case_failures.push(format!("{id} {}: reference scan failed: {e}", s.label)),
            }
        }

        // Asking the trait only when Verify did not read Valid without any
        // occurrence changes no answer: every statement reads the same when
        // the trait is asked about every occurrence found.
        for s in &stmts {
            if s.object_id.is_some() {
                continue;
            }
            let lazy = recheck(d, &s.statement_id, &concl, now_ms).await;
            let always = recheck_asking_always(d, &s.statement_id, &concl, now_ms).await;
            if format!("{lazy:?}") != format!("{always:?}") {
                case_failures.push(format!(
                    "{id} {}: lazy asking reads {lazy:?}, always asking reads {always:?}",
                    s.label
                ));
            }
        }

        // The oracle: Verify's expected verdict per statement against the
        // door's reading at the end of the case, and the door's arrival Holds
        // where Verify says Valid (printed: each should be the device-add
        // order and nothing else).
        if let Some(exp) = &expected {
            for s in &stmts {
                if s.object_id.is_some() {
                    continue;
                }
                let Some(v) = exp.get(&(id.clone(), s.label.clone())) else {
                    case_failures.push(format!(
                        "{id} {}: no expected verdict in Verify's file",
                        s.label
                    ));
                    continue;
                };
                if v == "valid" {
                    if let Some(why) = arrival.get(&s.label) {
                        notes.push(format!(
                            "STRICTER than Verify (Held at arrival) {id} | {} | {why}",
                            s.label
                        ));
                    }
                }
                let now = recheck(d, &s.statement_id, &concl, now_ms).await;
                let ok = match (v.as_str(), &now) {
                    ("valid", Ok(Admitted::Kept { .. })) => true,
                    ("waiting", Ok(Admitted::Held { .. })) => true,
                    (
                        "invalid:kid_not_of_iss",
                        Ok(Admitted::Held {
                            key_not_yet_of_iss: Some(_),
                            ..
                        }),
                    ) => true,
                    (x, Err(e)) if x.starts_with("invalid:") || x.starts_with("family:") => {
                        e.to_string().contains(x.split(':').nth(1).unwrap_or("?"))
                    }
                    _ => false,
                };
                if !ok {
                    case_failures.push(format!(
                        "ORACLE {id} {}: Verify expects {v}, the door reads {}",
                        s.label,
                        match &now {
                            Ok(a) =>
                                format!("{:?}", std::mem::discriminant(a))
                                    + &format!(
                                        " {}",
                                        match a {
                                            Admitted::Kept { .. } => "Kept",
                                            Admitted::Held { .. } => "Held",
                                            Admitted::Dropped { .. } => "Dropped",
                                        }
                                    ),
                            Err(e) => format!("refused {e}"),
                        }
                    ));
                }
            }
        }

        // (d) at the end of the case nothing is still held: every statement
        // that was held at arrival, admitted again, is Kept; and no row lacks
        // a name.
        for j in &held_stmts {
            let s = &stmts[*j];
            match admit(d, &s.bytes, None, &concl, now_ms).await {
                Ok(Admitted::Kept { .. })
                    if EXPECTED_HELD_AT_END.contains(&(id.as_str(), s.label.as_str())) =>
                {
                    case_failures.push(format!(
                        "{id} {}: expected still HELD by the case's design, got Kept",
                        s.label
                    ));
                }
                Ok(Admitted::Kept { .. }) => {}
                Ok(Admitted::Held { .. })
                    if EXPECTED_HELD_AT_END.contains(&(id.as_str(), s.label.as_str())) =>
                {
                    // `held_for_identity` lists it.
                    let iss = iss_of(&s.bytes);
                    match held_for_identity(d, &iss, &concl, now_ms).await {
                        Ok(v) if v.contains(&s.statement_id) => {
                            notes.push(format!("EXPECTED HELD AT END {id} {}", s.label));
                        }
                        other => case_failures.push(format!(
                            "{id} {}: held_for_identity({iss}, now_ms) misses it: {other:?}",
                            s.label
                        )),
                    }
                }
                Ok(Admitted::Held {
                    lacks,
                    waits_on_key,
                    undetermined_authorship,
                    key_not_yet_of_iss,
                    ..
                }) => case_failures.push(format!(
                    "{id} {}: still HELD at the end: lacks {:?} waits {waits_on_key:?} \
                     undetermined {undetermined_authorship} not_yet_of_iss \
                     {key_not_yet_of_iss:?} | {}",
                    s.label,
                    lacks.iter().map(RowId::hex).collect::<Vec<_>>(),
                    describe(&s.bytes)
                )),
                Ok(Admitted::Dropped { .. }) => case_failures.push(format!(
                    "{id} {}: no vector row is an erased file row, got Dropped",
                    s.label
                )),
                Err(e) => case_failures.push(format!(
                    "{id} {}: refused at the end: {} {e}",
                    s.label,
                    e.kind()
                )),
            }
        }
        for s in &stmts {
            if s.object_id.is_some() || s.outside_record {
                continue;
            }
            if let Some(rid) = s.row_id {
                match lacks(d, &RowId(rid)).await {
                    Ok(l) if l.is_empty() => {}
                    Ok(l) => case_failures.push(format!(
                        "{id} {}: row lacks {:?} at the end",
                        s.label,
                        l.iter().map(RowId::hex).collect::<Vec<_>>()
                    )),
                    Err(e) => case_failures.push(format!("{id} {}: lacks failed: {e}", s.label)),
                }
            }
        }

        // `waiting_on` finds a row by an `also:voice` / `also:cites` name:
        // g/m1 names rec.m1's row under both.
        if id == "seat.private.removed_room_key_not_reseated" {
            let rid = |l: &str| stmts.iter().find(|s| s.label == l).and_then(|s| s.row_id);
            if let (Some(named), Some(by)) = (rid("rec.m1/m1"), rid("g/m1")) {
                match waiting_on(d, &RowId(named)).await {
                    Ok(v) if v.contains(&RowId(by)) => {}
                    other => case_failures
                        .push(format!("{id}: waiting_on(rec.m1) misses g/m1: {other:?}")),
                }
            } else {
                case_failures.push(format!("{id}: labels for the waiting_on check missing"));
            }
        }
        table.push(format!(
            "{id:<48} stmts {:>3} kept {kept:>3} held-at-arrival {held:>3} problems {:>3}",
            stmts.len(),
            case_failures.len()
        ));
        if asserted {
            failures.extend(case_failures);
        } else {
            for f in case_failures {
                notes.push(format!("(not asserted: root case) {f}"));
            }
        }
    }
}

/// The SAFETY TEST (ruling, 2026-11-29): a device's key record is held and
/// its occurrence is NOT concluded: the device's statement under the PERSON's
/// `iss` (its key record, on another row) stays Held (`kid_not_of_iss`), and
/// the occurrence's own two statements are Valid by role/possession. Once the
/// occurrence is concluded, the record is Kept. Case persons.device_not_yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_is_not_the_persons_before_its_occurrence_is_concluded() {
    let index = load("persons_081_minted.json");
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let case = index["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "persons.device_not_yet")
        .expect("case");
    let stmts = statements_of(case, &pools);
    let by = |l: &str| {
        stmts
            .iter()
            .find(|s| s.label == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let engine = engine().await;
    let dirc = engine.federation_directory();
    let d = dirc.as_ref();
    let none = NothingConcluded;
    // The person's own record, then the device's record: held, unproven.
    admit(d, &by("S/k1").bytes, None, &none, NOW_MS)
        .await
        .expect("S/k1");
    let rec = admit(d, &by("rec.k2/k2").bytes, None, &none, NOW_MS)
        .await
        .expect("rec.k2");
    println!("(b) rec.k2/k2 with no occurrence: {rec:?}");
    assert!(
        matches!(
            &rec,
            Admitted::Held {
                key_not_yet_of_iss: Some(_),
                ..
            }
        ),
        "the device's record under the person's iss must be Held: {rec:?}"
    );
    // (b) the occurrence's two statements, directory = every held record, no occurrence.
    let a1 = admit(d, &by("a2/k1").bytes, None, &none, NOW_MS).await;
    let a2 = admit(d, &by("a2/k2").bytes, None, &none, NOW_MS).await;
    println!("(b) a2/k1 (the person's key): {a1:?}");
    println!("(b) a2/k2 (the device, by possession): {a2:?}");
    assert!(matches!(a1, Ok(Admitted::Kept { .. })), "a2/k1: {a1:?}");
    assert!(matches!(a2, Ok(Admitted::Kept { .. })), "a2/k2: {a2:?}");
    // Still not concluded: re-read the record; it must STAY Held.
    let again = recheck(d, &by("rec.k2/k2").statement_id, &none, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        matches!(
            &again,
            Admitted::Held {
                key_not_yet_of_iss: Some(_),
                ..
            }
        ),
        "an unconcluded occurrence must not make the device the person's: {again:?}"
    );
    // Concluded: now it is the person's.
    let concl = TestConcluded::default();
    concl
        .0
        .lock()
        .unwrap()
        .insert(RowId(by("a2/k1").row_id.expect("row id")));
    let now = recheck(d, &by("rec.k2/k2").statement_id, &concl, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        matches!(now, Admitted::Kept { .. }),
        "after the conclusion: {now:?}"
    );
    // Contract: an occurrence that stops being concluded (an evicted device)
    // ends the belonging; what is already stored is not touched.
    concl.0.lock().unwrap().clear();
    let flipped = recheck(d, &by("rec.k2/k2").statement_id, &concl, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        matches!(
            &flipped,
            Admitted::Held {
                key_not_yet_of_iss: Some(_),
                ..
            }
        ),
        "an occurrence no longer concluded must not bind: {flipped:?}"
    );
    for l in ["rec.k2/k2", "a2/k1", "a2/k2"] {
        assert_eq!(
            d.edition2_statement(&by(l).statement_id)
                .await
                .expect("read"),
            Some(by(l).bytes.clone()),
            "{l} must stay stored, unchanged"
        );
    }
}

/// The size cap: the old door's constant and error, before any decode.
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_over_the_cap_is_refused_before_any_decode() {
    let engine = engine().await;
    let dirc = engine.federation_directory();
    let big = vec![0xd2; ciris_persist::federation::edition2::door::MAX_STATEMENT_BYTES + 1];
    let e = admit(dirc.as_ref(), &big, None, &NothingConcluded, NOW_MS)
        .await
        .expect_err("over the cap");
    assert!(
        matches!(e, ciris_persist::federation::Error::EnvelopeTooLarge { .. }),
        "{e:?}"
    );
}

/// A renewal: original [0,100), renewal [100,200), both held; statements
/// signed by the key at 50 and at 150 read Kept at admit and at recheck, in
/// either arrival order of the two records.
#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_reads_the_same_at_admit_and_at_recheck() {
    use ciris_persist::federation::edition2::fixture_switch::{key_record_with, KeyRecordOptions};
    // Six key seeds vary the statement-id (hash) order of the two records;
    // both arrival orders are tried for each.
    for variant in 0..6 {
        let rec = |from: u64, until: u64, prev: Option<[u8; 32]>| {
            key_record_with(
                &format!("renew-k{variant}"),
                &["node"],
                &KeyRecordOptions {
                    asserted_at_ms: Some(from),
                    valid_until_ms: Some(until),
                    prev,
                    ..Default::default()
                },
            )
        };
        let original = rec(0, 100, None);
        let renewal = rec(100, 200, Some(ids_of(&original).expect("ids").1 .0));
        let at = |seed: &str, ms: u64| {
            key_record_with(
                seed,
                &["node"],
                &KeyRecordOptions {
                    asserted_at_ms: Some(ms),
                    signer: Some(format!("renew-k{variant}")),
                    ..Default::default()
                },
            )
        };
        let (s50, s150) = (
            at(&format!("renew-m50{variant}"), 50),
            at(&format!("renew-m150{variant}"), 150),
        );
        for first_original in [true, false] {
            let engine = engine().await;
            let dirc = engine.federation_directory();
            let d = dirc.as_ref();
            let order = if first_original {
                [&original, &renewal]
            } else {
                [&renewal, &original]
            };
            for r in order {
                let o = admit(d, r, None, &NothingConcluded, NOW_MS).await;
                println!("renewal setup: {o:?}");
            }
            for (label, st) in [("s50", &s50), ("s150", &s150)] {
                let a = admit(d, st, None, &NothingConcluded, NOW_MS)
                    .await
                    .expect(label);
                assert!(
                    matches!(a, Admitted::Kept { .. }),
                    "{label} admit (original first {first_original}): {a:?}"
                );
                let r = recheck(d, &ids_of(st).expect("ids").0, &NothingConcluded, NOW_MS)
                    .await
                    .expect(label);
                assert!(
                    matches!(r, Admitted::Kept { .. }),
                    "{label} recheck (original first {first_original}): {r:?}"
                );
            }
        }
    }
}

/// A reference directory: EVERY held key record (scanned, not walked), the
/// concluded occurrences, no revocation. Same insert order rule as the door.
async fn reference_directory(
    d: &dyn ciris_persist::federation::FederationDirectory,
    concl: &TestConcluded,
    at: Option<u64>,
) -> Result<KeyRecordDirectory, ciris_persist::federation::Error> {
    use ciris_persist::federation::edition2::emit::family_of_statement;
    type Rec = (Option<[u8; 32]>, u64, [u8; 32], Vec<u8>, Option<u64>);
    let mut recs: Vec<Rec> = Vec::new();
    let mut occ: Vec<Vec<u8>> = Vec::new();
    let mut cursor = None;
    loop {
        let page = d.edition2_statements_since(cursor.as_ref(), 1000).await?;
        let Some(last) = page.last() else { break };
        let next = last.cursor;
        for st in &page {
            let Some((family, _)) = family_of_statement(&st.bytes) else {
                continue;
            };
            let Some(row) = RowId::of_statement(&st.bytes) else {
                continue;
            };
            if family == "identity:occurrence" {
                if concl.is_concluded(&row).await {
                    occ.push(st.bytes.clone());
                }
            } else if family == "key:record" {
                let payload = ciris_persist::ask::admit::payload_u64s(&st.bytes);
                recs.push((
                    ciris_persist::ask::admit::recorded_key_of(&st.bytes),
                    payload.0,
                    row.0,
                    st.bytes.clone(),
                    payload.1,
                ));
            }
        }
        cursor = Some(next);
    }
    recs.sort_by_key(|a| (a.0, a.1, a.2));
    let mut kd = KeyRecordDirectory::new();
    let mut i = 0;
    while i < recs.len() {
        let mut j = i;
        while j < recs.len() && recs[j].0 == recs[i].0 {
            j += 1;
        }
        let mut group: Vec<_> = recs[i..j].to_vec();
        if let Some(at) = at {
            if let Some(k) = group
                .iter()
                .rposition(|r| r.1 <= at && r.4.is_none_or(|u| at < u))
            {
                let c = group.remove(k);
                group.push(c);
            }
        }
        for r in group {
            kd.insert(r.3);
        }
        i = j;
    }
    for o in occ {
        kd.insert_occurrence(o);
    }
    // The rows a Valid genesis bundle places (CC 2.6.1.11): a holder's record
    // states no `cohort_scope`, and a statement its key signs reads Valid only
    // where the record is placed.
    let g = ciris_persist::federation::edition2::genesis::genesis_in_force(d).await?;
    for p in &g.valid {
        kd.hold_genesis_placed_rows(p.placing_rows());
    }
    Ok(kd)
}

// ---------------------------------------------------------------------------
// Round 10: hand-built, REALLY SIGNED statements (the fixture signer).
// ---------------------------------------------------------------------------

#[cfg(feature = "test-anchor")]
mod built {
    use super::*;
    use ciris_persist::ask::admit::identity_types_of;
    use ciris_persist::federation::edition2::fixture_occurrence::{
        occurrence_bind_voices, BindOptions,
    };
    use ciris_persist::federation::edition2::fixture_switch::{
        key_record_with, kid, signing_key, KeyRecordOptions,
    };
    use ciris_persist::federation::FederationDirectory;
    use ciris_verify_core::cde::{decode, Value as V};
    use ciris_verify_core::edition2::sign_row_statement;

    /// The same payload and header as `template`, signed by `seed`'s key
    /// under the template's own `iss` (a co-voice of the row, or a statement
    /// by a key speaking as the template's identity).
    pub fn voice(template: &[u8], seed: &str) -> Vec<u8> {
        let V::Tag(18, inner) = decode(template).expect("cbor") else {
            panic!("not cose")
        };
        let parts = inner.as_array().expect("parts");
        let protected = decode(parts[0].as_bytes().expect("p")).expect("protected");
        let payload = decode(parts[2].as_bytes().expect("pl")).expect("payload");
        let text = |v: Option<&V>| v.and_then(V::as_text).expect("text").to_owned();
        let claims = protected.get_int(15).expect("claims");
        sign_row_statement(
            &signing_key(seed),
            &text(claims.get_int(1)),
            &text(claims.get_int(2)),
            &text(protected.get_int(-70001)),
            &text(protected.get_int(-70002)),
            &payload,
            vec![],
        )
        .expect("sign")
    }

    fn rec(seed: &str, signer: Option<&str>, prev: Option<[u8; 32]>, at: u64) -> Vec<u8> {
        key_record_with(
            seed,
            &["user"],
            &KeyRecordOptions {
                asserted_at_ms: Some(at),
                signer: signer.map(str::to_owned),
                prev,
                ..Default::default()
            },
        )
    }

    fn row_of(st: &[u8]) -> [u8; 32] {
        ids_of(st).expect("ids").1 .0
    }

    async fn put_all(d: &dyn FederationDirectory, all: &[&Vec<u8>]) {
        for st in all {
            let _ = admit(d, st, None, &NothingConcluded, NOW_MS).await;
        }
    }

    /// What Verify says over a directory holding EVERY held key record.
    async fn verify_over_all(
        d: &dyn FederationDirectory,
        st: &[u8],
    ) -> ciris_verify_core::edition2::Verdict {
        let dir = reference_directory(
            d,
            &TestConcluded::default(),
            ciris_persist::ask::admit::asserted_at_of(st),
        )
        .await
        .expect("scan");
        verify_row_statement(st, &dir)
    }

    fn held_not_of_iss(a: &Admitted) -> bool {
        matches!(
            a,
            Admitted::Held {
                key_not_yet_of_iss: Some(_),
                ..
            }
        )
    }

    /// (a) A rival rotation. P's record rP; rotation P->K (rK, voices P and K);
    /// rival rotation P->K' (rK', voices P and K'). A statement by K under iss
    /// P: with BOTH rotations held, two rotations of one record hand on
    /// nothing, so Verify over every held key record answers
    /// `kid_not_of_iss` (No), and the door must give the same: Held,
    /// `key_not_yet_of_iss`. Without the rival (the control) K is P's key and
    /// the statement is Kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rival_rotation_makes_the_door_answer_what_verify_answers() {
        let rp = rec("rv-p", None, None, 0);
        let rk_p = rec("rv-k", Some("rv-p"), Some(row_of(&rp)), 10);
        let rk_k = voice(&rk_p, "rv-k");
        let rk2_p = rec("rv-k2", Some("rv-p"), Some(row_of(&rp)), 10);
        let rk2_k = voice(&rk2_p, "rv-k2");
        let s = voice(&rec("rv-x", Some("rv-p"), None, 20), "rv-k");
        // Control: no rival.
        {
            let engine = engine().await;
            let dirc = engine.federation_directory();
            put_all(dirc.as_ref(), &[&rp, &rk_p, &rk_k]).await;
            let a = admit(dirc.as_ref(), &s, None, &NothingConcluded, NOW_MS)
                .await
                .expect("control");
            assert!(matches!(a, Admitted::Kept { .. }), "control: {a:?}");
        }
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let d = dirc.as_ref();
        put_all(d, &[&rp, &rk_p, &rk_k, &rk2_p, &rk2_k]).await;
        let a = admit(d, &s, None, &NothingConcluded, NOW_MS)
            .await
            .expect("admit");
        let v = verify_over_all(d, &s).await;
        assert!(
            matches!(
                v,
                ciris_verify_core::edition2::Verdict::Invalid(
                    ciris_verify_core::edition2::Invalid::KidNotOfIss
                )
            ),
            "Verify over every held record: {:?}",
            std::mem::discriminant(&v)
        );
        assert!(
            held_not_of_iss(&a),
            "the door must agree with Verify: {a:?}"
        );
    }

    /// (b) The same two hops down: P->K, then K->M and the rival K->M'. A
    /// statement by M under iss P reads No at Verify over every record, so the
    /// door holds it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rival_two_hops_down_is_seen_too() {
        let rp = rec("rw-p", None, None, 0);
        let rk_p = rec("rw-k", Some("rw-p"), Some(row_of(&rp)), 10);
        let rk_k = voice(&rk_p, "rw-k");
        let rm_p = rec("rw-m", Some("rw-p"), Some(row_of(&rk_p)), 20);
        let rm_k = voice(&rm_p, "rw-k");
        let rm_m = voice(&rm_p, "rw-m");
        let rn_p = rec("rw-n", Some("rw-p"), Some(row_of(&rk_p)), 20);
        let rn_k = voice(&rn_p, "rw-k");
        let rn_n = voice(&rn_p, "rw-n");
        let s = voice(&rec("rw-x", Some("rw-p"), None, 30), "rw-m");
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let d = dirc.as_ref();
        put_all(
            d,
            &[&rp, &rk_p, &rk_k, &rm_p, &rm_k, &rm_m, &rn_p, &rn_k, &rn_n],
        )
        .await;
        let a = admit(d, &s, None, &NothingConcluded, NOW_MS)
            .await
            .expect("admit");
        let v = verify_over_all(d, &s).await;
        assert!(
            matches!(
                v,
                ciris_verify_core::edition2::Verdict::Invalid(
                    ciris_verify_core::edition2::Invalid::KidNotOfIss
                )
            ),
            "Verify over every held record: {:?}",
            std::mem::discriminant(&v)
        );
        assert!(held_not_of_iss(&a), "{a:?}");
    }

    fn many_keys(n: usize) -> V {
        V::Array(
            (0..n)
                .map(|i| V::Text(kid(&format!("bound-filler-{i}"))))
                .collect(),
        )
    }

    /// N1: the directory of a statement reads the keys that statement needs,
    /// and no key a payload only names: (a) the statement's own payload
    /// naming 70 keys and (b) a stored record about the signer naming them
    /// leave the statement Kept. A walk that reaches its bound still never
    /// Keeps: (c) a rotation chain of 66 keys below the signer is Held,
    /// `key_walk_truncated`, and (d) a chain inside the bound is Kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_row_names_keys_without_spending_the_walk_and_a_long_chain_is_held() {
        let big = |seed: &str| {
            key_record_with(
                seed,
                &["user"],
                &KeyRecordOptions {
                    asserted_at_ms: Some(0),
                    extra: vec![("members".to_owned(), many_keys(70))],
                    ..Default::default()
                },
            )
        };
        // (a) the statement's own payload.
        let e = engine().await;
        let dirc = e.federation_directory();
        let a = admit(
            dirc.as_ref(),
            &big("bound-b"),
            None,
            &NothingConcluded,
            NOW_MS,
        )
        .await
        .expect("own payload");
        assert!(
            matches!(a, Admitted::Kept { .. }),
            "own payload naming 70 keys: {a:?}"
        );
        // (b) a stored record about the signer names them.
        let e = engine().await;
        let dirc = e.federation_directory();
        let d = dirc.as_ref();
        let _ = admit(d, &big("bound-c"), None, &NothingConcluded, NOW_MS).await;
        let s = key_record_with(
            "bound-d",
            &["user"],
            &KeyRecordOptions {
                asserted_at_ms: Some(1),
                signer: Some("bound-c".to_owned()),
                ..Default::default()
            },
        );
        let a = admit(d, &s, None, &NothingConcluded, NOW_MS)
            .await
            .expect("stored record");
        assert!(
            matches!(a, Admitted::Kept { .. }),
            "a stored record naming 70 keys: {a:?}"
        );
        // (c), (d) a rotation chain: key 0, then each key renewing the one
        // before, every link voiced by both keys.
        let chain = |n: usize| {
            let mut rows: Vec<Vec<u8>> = vec![rec("ch-0", None, None, 0)];
            let mut prev = row_of(&rows[0]);
            for i in 1..=n {
                // The renewal states the first key's issuer; the new key and
                // the key it renews both voice it.
                let t = rec(
                    &format!("ch-{i}"),
                    Some("ch-0"),
                    Some(prev),
                    u64::try_from(i).unwrap() * 10,
                );
                prev = row_of(&t);
                rows.push(voice(&t, &format!("ch-{i}")));
                rows.push(voice(&t, &format!("ch-{}", i - 1)));
            }
            rows
        };
        for (n, kept) in [(2usize, true), (66, false)] {
            let e = engine().await;
            let dirc = e.federation_directory();
            let d = dirc.as_ref();
            let rows = chain(n);
            for st in &rows {
                let _ = admit(d, st, None, &NothingConcluded, NOW_MS).await;
            }
            let s = voice(
                &rec("ch-x", Some("ch-0"), None, 100_000),
                &format!("ch-{n}"),
            );
            let a = admit(d, &s, None, &NothingConcluded, NOW_MS)
                .await
                .expect("chain statement");
            if kept {
                assert!(matches!(a, Admitted::Kept { .. }), "chain of {n}: {a:?}");
            } else {
                match a {
                    Admitted::Held {
                        key_walk_truncated, ..
                    } => assert!(key_walk_truncated, "chain of {n}"),
                    other => panic!("a chain of {n} keys must be Held, truncated: {other:?}"),
                }
            }
        }
    }

    /// N2: the identity type comes from a record of the identity itself that
    /// verifies; a forged record (signed by another key) with a LOWER
    /// statement id and another type changes nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forged_record_does_not_set_the_identity_type() {
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let d = dirc.as_ref();
        let truth = rec("it-d", None, None, 0);
        let (truth_sid, _) = ids_of(&truth).expect("ids");
        let forged = (1u64..400)
            .map(|at| {
                key_record_with(
                    "it-d",
                    &["pseudonym"],
                    &KeyRecordOptions {
                        asserted_at_ms: Some(at),
                        signer: Some("it-z".to_owned()),
                        ..Default::default()
                    },
                )
            })
            .find(|f| ids_of(f).expect("ids").0 < truth_sid)
            .expect("a forged record with a lower statement id");
        let _ = admit(d, &forged, None, &NothingConcluded, NOW_MS).await;
        let _ = admit(d, &truth, None, &NothingConcluded, NOW_MS).await;
        let got = identity_types_of(d, &kid("it-d")).await.expect("read");
        assert_eq!(got, Some(vec!["user".to_owned()]));
    }

    /// (c) The occurrence contract with a LATER statement: person P, device
    /// D (self record), D's occurrence (both voices). A new statement by D
    /// speaking as P is Held before the occurrence is concluded, Kept once it
    /// is, and a further new statement is Held again when it stops being.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_later_statement_by_the_device_follows_the_concluded_set() {
        let engine = engine().await;
        let dirc = engine.federation_directory();
        let d = dirc.as_ref();
        let p = rec("oc-p", None, None, 0);
        let dev = rec("oc-d", None, None, 0);
        put_all(d, &[&p, &dev]).await;
        let opts = BindOptions {
            asserted_at_ms: 5,
            head: Some(ciris_persist::federation::edition2::names::RowId(row_of(
                &p,
            ))),
            ..BindOptions::default()
        };
        let voices = occurrence_bind_voices("oc-p", "oc-p", "oc-d", "phone", &opts);
        for v in &voices {
            let _ = admit(d, v, None, &NothingConcluded, NOW_MS).await;
        }
        let occ_row = RowId(row_of(&voices[0]));
        let speak = |n: &str| voice(&rec(n, Some("oc-p"), None, 20), "oc-d");
        let s1 = speak("oc-x1");
        let a = admit(d, &s1, None, &NothingConcluded, NOW_MS)
            .await
            .expect("s1");
        assert!(held_not_of_iss(&a), "before the conclusion: {a:?}");
        let concl = TestConcluded::default();
        concl.0.lock().unwrap().insert(occ_row);
        let a = admit(d, &s1, None, &concl, NOW_MS).await.expect("s1 again");
        assert!(matches!(a, Admitted::Kept { .. }), "concluded: {a:?}");
        concl.0.lock().unwrap().clear();
        let s2 = speak("oc-x2");
        let a = admit(d, &s2, None, &concl, NOW_MS).await.expect("s2");
        assert!(held_not_of_iss(&a), "no longer concluded: {a:?}");
        assert_eq!(
            d.edition2_statement(&ids_of(&s1).expect("ids").0)
                .await
                .expect("read"),
            Some(s1),
            "an earlier Kept statement is not touched"
        );
    }
}

// ---------------------------------------------------------------------------
// Switch step 1: the clock, the lazy question, the outcome mapping.
// ---------------------------------------------------------------------------

/// A stand-in that counts the questions it is asked.
struct Counting(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl ConcludedOccurrences for Counting {
    async fn is_concluded(&self, _: &RowId) -> bool {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        false
    }
}

/// The 300 s rule (CC 2.6.7): 299 s ahead is admitted, 301 s refused with the
/// existing `federation_clock_skew_violation`, and the same row offered again
/// when the clock has caught up is admitted (it converges).
#[cfg(feature = "test-anchor")]
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_over_300_seconds_ahead_is_refused_and_converges() {
    use ciris_persist::federation::edition2::fixture_switch::{key_record_with, KeyRecordOptions};
    let now_ms: u64 = 10_000_000;
    let at = |ahead_s: u64| {
        key_record_with(
            "skew-k",
            &["user"],
            &KeyRecordOptions {
                asserted_at_ms: Some(now_ms + ahead_s * 1000),
                ..Default::default()
            },
        )
    };
    let e = engine().await;
    let dirc = e.federation_directory();
    let d = dirc.as_ref();
    let ok = admit(d, &at(299), None, &NothingConcluded, now_ms).await;
    assert!(matches!(ok, Ok(Admitted::Kept { .. })), "299 s: {ok:?}");
    let e2 = engine().await;
    let dirc2 = e2.federation_directory();
    let d2 = dirc2.as_ref();
    let late = at(301);
    let err = admit(d2, &late, None, &NothingConcluded, now_ms)
        .await
        .expect_err("301 s ahead");
    assert_eq!(err.kind(), "federation_clock_skew_violation", "{err:?}");
    assert_eq!(
        d2.edition2_statement(&ids_of(&late).expect("ids").0)
            .await
            .expect("read"),
        None,
        "a refused statement is not stored"
    );
    // Later, the clock has passed it: the same bytes are admitted.
    let again = admit(d2, &late, None, &NothingConcluded, now_ms + 2_000).await;
    assert!(matches!(again, Ok(Admitted::Kept { .. })), "{again:?}");
}

/// A statement that verifies without any occurrence costs no question; one
/// that needs one asks (and only then).
#[tokio::test(flavor = "multi_thread")]
async fn the_trait_is_asked_only_when_an_occurrence_could_matter() {
    let index = load("persons_081_minted.json");
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let case = index["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "persons.device_added")
        .expect("case");
    let stmts = statements_of(case, &pools);
    let by = |l: &str| {
        stmts
            .iter()
            .find(|s| s.label == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let e = engine().await;
    let dirc = e.federation_directory();
    let d = dirc.as_ref();
    let counting = Counting(std::sync::atomic::AtomicUsize::new(0));
    // The person's own first record: Valid with no occurrence.
    let a = admit(d, &by("S/k1").bytes, None, &counting, NOW_MS)
        .await
        .expect("S/k1");
    assert!(matches!(a, Admitted::Kept { .. }), "{a:?}");
    assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    // The device's record under the person: held; the occurrence row exists
    // only after it, so there is still nothing to ask about.
    let _ = admit(d, &by("rec.k2/k2").bytes, None, &counting, NOW_MS).await;
    // The occurrence's two statements, then the device record again: now an
    // occurrence could make it belong, so the trait is asked.
    for l in ["a2/k1", "a2/k2"] {
        let _ = admit(d, &by(l).bytes, None, &counting, NOW_MS).await;
    }
    let before = counting.0.load(std::sync::atomic::Ordering::SeqCst);
    let again = recheck(d, &by("rec.k2/k2").statement_id, &counting, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        counting.0.load(std::sync::atomic::Ordering::SeqCst) > before,
        "a Held statement with an occurrence about its key asks: {again:?}"
    );
    // A Kept statement asks nothing more.
    let before = counting.0.load(std::sync::atomic::Ordering::SeqCst);
    let kept = recheck(d, &by("S/k1").statement_id, &counting, NOW_MS)
        .await
        .expect("recheck");
    assert!(matches!(kept, Admitted::Kept { .. }));
    assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), before);
}

/// The mapping onto the existing outcome type (see its doc for what it loses).
#[test]
fn statement_outcome_maps_kept_and_held() {
    use ciris_persist::federation::edition2::ingest::StatementOutcome as O;
    let row = RowId([7; 32]);
    let kept = Admitted::Kept {
        row_id: row,
        statement_id: [1; 32],
        new: true,
    };
    let held = Admitted::Held {
        row_id: row,
        statement_id: [1; 32],
        new: false,
        lacks: vec![RowId([9; 32])],
        waits_on_key: None,
        undetermined_authorship: false,
        key_not_yet_of_iss: None,
        key_walk_truncated: false,
    };
    assert_eq!(
        statement_outcome(&kept, "key:record"),
        O::KeyPlane {
            row_id: row,
            new: true
        }
    );
    assert_eq!(
        statement_outcome(&kept, "key:revocation"),
        O::KeyPlane {
            row_id: row,
            new: true
        }
    );
    assert_eq!(
        statement_outcome(&kept, "group:roster"),
        O::Row {
            row_id: row,
            new: true
        }
    );
    assert_eq!(
        statement_outcome(&held, "key:record"),
        O::Pending {
            row_id: row,
            new: false
        }
    );
}

// ---------------------------------------------------------------------------
// SeatsConcluded: the kernel's own answer, no test stand-in.
// ---------------------------------------------------------------------------

async fn persons_case(id: &str) -> (Vec<Stmt>, Engine) {
    let index = load("persons_081_minted.json");
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let case = index["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .expect("case");
    (statements_of(case, &pools), engine().await)
}

/// `persons.device_added`: with the person's record, the device's record and
/// the occurrence's two statements held, the kernel concludes the add, so the
/// device's own record (under the person's iss) ends Kept, with no stand-in.
#[tokio::test(flavor = "multi_thread")]
async fn seats_concluded_keeps_the_device_record_once_the_add_is_counted() {
    let (stmts, e) = persons_case("persons.device_added").await;
    let by = |l: &str| {
        stmts
            .iter()
            .find(|s| s.label == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let dirc = e.federation_directory();
    let d = dirc.as_ref();
    let seats = ciris_persist::ask::concluded::SeatsConcluded::new(d);
    for l in ["S/k1", "rec.k2/k2", "a2/k1", "a2/k2"] {
        let a = admit(d, &by(l).bytes, None, &seats, NOW_MS).await.expect(l);
        println!("device_added {l}: {a:?}");
    }
    let rec = recheck(d, &by("rec.k2/k2").statement_id, &seats, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        matches!(rec, Admitted::Kept { .. }),
        "the device's record: {rec:?}"
    );
}

/// `persons.device_not_yet`: the same keys at a point whose past lacks the
/// add: the occurrence is not held, so the kernel concludes nothing and the
/// device's record stays Held (`key_not_yet_of_iss`).
#[tokio::test(flavor = "multi_thread")]
async fn seats_concluded_holds_the_device_record_without_the_add() {
    let (stmts, e) = persons_case("persons.device_not_yet").await;
    let by = |l: &str| {
        stmts
            .iter()
            .find(|s| s.label == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let dirc = e.federation_directory();
    let d = dirc.as_ref();
    let seats = ciris_persist::ask::concluded::SeatsConcluded::new(d);
    for l in ["S/k1", "rec.k2/k2"] {
        let _ = admit(d, &by(l).bytes, None, &seats, NOW_MS).await.expect(l);
    }
    let rec = recheck(d, &by("rec.k2/k2").statement_id, &seats, NOW_MS)
        .await
        .expect("recheck");
    assert!(
        matches!(
            &rec,
            Admitted::Held {
                key_not_yet_of_iss: Some(_),
                ..
            }
        ),
        "no add held: {rec:?}"
    );
}
