//! Seat answers over held rows (`ciris_persist::ask::seats`), asked of a
//! store holding Kernel's minted cases (`tests/vectors/kernel_cases/`).
//!
//! ORACLE FIRST. Each minted case is written into a fresh in-memory engine
//! exactly as `tests/ask_rows.rs` does (no door: each row statement is
//! decoded and `put_edition2_statement`ed; signed objects are not stored).
//! Then ONLY a directory handle and the question go to the function under
//! test, and the answer must equal the crate's expected answer for that
//! case. The expected answers are the crate's own vector files, vendored
//! unchanged in `tests/vectors/kernel_expected/`:
//!
//! - `seats.json`: `crates/ciris-kernel/tests/vectors/seats.json` at
//!   CIRISKernel `bc59fff12c29e8b0e0ef2cf09381bac677851be2` (the 0.5.2
//!   candidate pinned in `Cargo.toml`), sha256 `f59a3896...a11611`. Matched by
//!   case `id` and by question (`fn`, `subject`).
//! - `key_person.json`: `crates/ciris-kernel/tests/fixtures/key_person.json`
//!   at the same commit, sha256 `9705d5a9...ce38`. Its `cases` (`key`,
//!   `person`: `seat::person_at`) and `person_keys` (`person`, `keys`) match a
//!   minted persons case by the case's `source.case` text and the question's
//!   key.
//! - the voices and persons cases: `kernel_cases/kernel_voices_69bcd6a.json` and
//!   `kernel_persons_0_7_4.json` (sha256 pinned in the first test).
//!
//! Where the crate's file does not hold a question (the persons set's
//! abstract file is not in the crate's tree), the minted file's `expected`
//! (carried untouched from Kernel's case file, `minted_from.file_sha256`) is
//! the oracle, and a question the crate's file DOES hold must agree with it.
//!
//! These tests compile and lint clean and have NOT been run by their author.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::{
    concluded_room, devices_of, group_view, occurrence_concluded, pending_of, person_at,
    person_keys, person_of_key, room_member, room_removals, rooms_of, roster_change, roster_heads,
    row_concluded, wrap_set, AskError, Member,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::k5::seat::{Obj, RosterChange};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn load_in(dir: &str, name: &str) -> Value {
    let p = root().join(dir).join(name);
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}")))
        .unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn sha256_of(dir: &str, name: &str) -> String {
    let p = root().join(dir).join(name);
    let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    hex::encode(Sha256::digest(b))
}

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-seats".into(),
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

// ---------------------------------------------------------------------------
// The minted cases
// ---------------------------------------------------------------------------

struct Stmt {
    label: String,
    bytes: Vec<u8>,
    statement_id: [u8; 32],
    row_id: Option<RowId>,
}

struct Case {
    id: String,
    source: String,
    stmts: Vec<Stmt>,
    /// Row labels (`names`) to row ids; objects are not rows and are left out.
    names: BTreeMap<String, RowId>,
    /// Key names to their identity references, read off the statements.
    key_ref: BTreeMap<String, String>,
    questions: Vec<Value>,
}

impl Case {
    fn name_of(&self, key: &str) -> String {
        self.key_ref
            .iter()
            .find(|(_, r)| r.as_str() == key)
            .map_or_else(|| key.to_owned(), |(n, _)| n.clone())
    }
    fn key(&self, name: &str) -> String {
        self.key_ref
            .get(name)
            .unwrap_or_else(|| panic!("{}: no key named {name}", self.id))
            .clone()
    }
    fn row(&self, label: &str) -> RowId {
        *self
            .names
            .get(label)
            .unwrap_or_else(|| panic!("{}: no row labelled {label}", self.id))
    }
    fn thumbprint(&self, name: &str) -> [u8; 32] {
        identity_ref_thumbprint(&self.key(name)).expect("an identity reference")
    }
}

fn cases_of(file: &str) -> Vec<Case> {
    let index = load_in("kernel_cases", file);
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load_in("kernel_cases", f.as_str().unwrap())
            .as_object()
            .expect("pool object")
        {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    index["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            let mut seen = BTreeSet::new();
            let mut stmts = Vec::new();
            let mut key_ref = BTreeMap::new();
            for s in c["statements"].as_array().expect("statements") {
                let pool_key = s["statement"].as_str().expect("pool key");
                let bytes = hex::decode(pools.get(pool_key).expect("pooled")).expect("hex");
                let statement_id = hex32(s["statement_id_hex"].as_str().unwrap());
                if !seen.insert(statement_id) {
                    continue; // one statement given twice is one voice
                }
                let row_id = s["row_id_hex"].as_str().map(|h| RowId(hex32(h)));
                if row_id.is_some() {
                    let a = decode_statement(&bytes).expect("decode");
                    if let Some(k) = s["key"].as_str() {
                        key_ref
                            .entry(k.to_owned())
                            .or_insert_with(|| identity_ref(&a.kid));
                    }
                }
                stmts.push(Stmt {
                    label: s["label"].as_str().unwrap().to_owned(),
                    bytes,
                    statement_id,
                    row_id,
                });
            }
            let names = c["names"]
                .as_object()
                .expect("names")
                .iter()
                .filter_map(|(l, v)| Some((l.clone(), RowId(hex32(v["row_id_hex"].as_str()?)))))
                .collect();
            Case {
                id: c["id"].as_str().unwrap().to_owned(),
                source: c["source"]["case"].as_str().unwrap_or_default().to_owned(),
                stmts,
                names,
                key_ref,
                questions: c["questions"].as_array().expect("questions").clone(),
            }
        })
        .collect()
}

fn all_cases() -> Vec<Case> {
    [
        "seats_minted.json",
        "persons_074_minted.json",
        "voices_minted.json",
    ]
    .iter()
    .flat_map(|f| cases_of(f))
    .collect()
}

fn case(id: &str) -> Case {
    all_cases()
        .into_iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no case {id}"))
}

/// Store every row statement of the case except those whose label is in
/// `withhold`. Signed objects (bundles) are not stored.
async fn store(dir: &dyn FederationDirectory, c: &Case, withhold: &[&str]) {
    for s in &c.stmts {
        if s.row_id.is_none() || withhold.contains(&s.label.as_str()) {
            continue;
        }
        let a = decode_statement(&s.bytes).expect("decode");
        assert_eq!(a.statement_id, s.statement_id, "{}: statement id", s.label);
        dir.put_edition2_statement(&a).await.expect("put statement");
    }
}

async fn stored(id: &str, withhold: &[&str]) -> (Engine, Case) {
    let c = case(id);
    let eng = engine().await;
    store(eng.federation_directory().as_ref(), &c, withhold).await;
    (eng, c)
}

// ---------------------------------------------------------------------------
// Asking a question of a case
// ---------------------------------------------------------------------------

/// The cases this lane does not answer, by name, with the reason. The test
/// asserts the skipped set equals this list.
const NOT_ANSWERED: [(&str, &str); 7] = [
    ("seat.root.r8_grant_seats_grantee", "the root lane: the case names a genesis bundle (a signed object, not a row) and trust:confers rows; the ask answers Waiting or Undecided, never over fewer rows"),
    ("seat.root.r9_hop_not_accepted", "the root lane, as above"),
    ("seat.root.r10_depth_cap", "the root lane, as above"),
    ("persons.nodes_two_bound", "asks seat::nodes_of / Seats::owner: the node set is not one of this lane's asks"),
    ("persons.nodes_rebound_new_owner", "nodes_of / Seats::owner, as above"),
    ("persons.nodes_rebound_old_owner", "nodes_of / Seats::owner, as above"),
    ("persons.nodes_two_owners", "nodes_of / Seats::owner, as above"),
];

/// Questions this lane does not answer the crate's way, each as the exact
/// failure line. The oracle asserts the differing set equals this list: a
/// new difference fails, and so does a fixed one (remove it here).
///
/// Since the Kernel 0.6.12 mint (Verify v23.12.0, 2026-12-02): in
/// `persons.device_evicted` and `persons.others_keep_person` the reader's
/// position `at` is an `act:ack` naming TWO acts (the assent and the
/// eviction). The seat lane reads a receipt of one act (`SeatRow::of` is one
/// id) and refuses a row that would need several crate rows under one id
/// (`SeatPresentError::SplitNotReadable`), so `seat::person_at` at that row
/// answers Undecided: never a different answer. Open with Kernel (a receipt
/// over several acts); remove these when the crate reads one.
const OPEN_DISAGREEMENTS: [&str; 6] = [
    r#"persons.device_evicted: {"args":{"at":{"id":"row","label":"at"}},"expected":"k1","fn":"seat::person_at","subject":{"key":"k1"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
    r#"persons.device_evicted: {"args":{"at":{"id":"row","label":"at"}},"expected":"k1","fn":"seat::person_at","subject":{"key":"k2"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
    r#"persons.device_evicted: {"args":{"at":{"id":"row","label":"at"}},"expected":null,"fn":"seat::person_at","subject":{"key":"k3"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
    r#"persons.others_keep_person: {"args":{"at":{"id":"row","label":"at"}},"expected":"k1","fn":"seat::person_at","subject":{"key":"k1"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
    r#"persons.others_keep_person: {"args":{"at":{"id":"row","label":"at"}},"expected":"k1","fn":"seat::person_at","subject":{"key":"k2"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
    r#"persons.others_keep_person: {"args":{"at":{"id":"row","label":"at"}},"expected":null,"fn":"seat::person_at","subject":{"key":"k3"}}: refused undecided at RowId(d7dacb21dbae): one wire row yields several crate rows under one id and the crate keeps only the first (graph.rs): how split rows are presented is asked of Kernel"#,
];

/// A question about a DUTY seat in a case that confers duties by an authored
/// `self:delegates_to`: that row is presented as a seat offer only with
/// `SeatCtx::under_offer` (the `Live.offer` of the signer's one live seat,
/// from `Seats::recs`) or `signer_founds_room`, and this lane produces the
/// second only. Such a question is NOT ASKED and is named in the output.
fn duty_scope(q: &Value) -> bool {
    let s = q["subject"]["scope"].as_str().unwrap_or_default();
    matches!(s, "moderate" | "review" | "duty" | "slash" | "takedown") || s.starts_with("infra")
}

fn has_delegations(c: &Case) -> bool {
    c.stmts.iter().any(|s| {
        s.row_id.is_some()
            && decode_statement(&s.bytes).is_ok_and(|a| a.family == "self:delegates_to")
    })
}

enum Outcome {
    Answer(Value),
    Refused(AskError),
    Unsupported(String),
}

fn names_array(c: &Case, keys: impl IntoIterator<Item = String>) -> Value {
    let mut v: Vec<String> = keys.into_iter().map(|k| c.name_of(&k)).collect();
    v.sort();
    Value::Array(v.into_iter().map(Value::String).collect())
}

async fn ask(d: &dyn FederationDirectory, c: &Case, q: &Value) -> Outcome {
    let f = q["fn"].as_str().unwrap_or_default();
    let subject = &q["subject"];
    let key = || c.key(subject["key"].as_str().expect("a key subject"));
    let obj_row = || c.row(subject["obj"]["label"].as_str().expect("an obj subject"));
    let row_label = || c.row(subject["label"].as_str().expect("a row subject"));
    macro_rules! tried {
        ($e:expr) => {
            match $e.await {
                Ok(v) => v,
                Err(e) => return Outcome::Refused(e),
            }
        };
    }
    match f {
        "seat::person_keys" => {
            let ks = tried!(person_keys(d, &key()));
            Outcome::Answer(names_array(c, ks))
        }
        "seat::person_at" => {
            let at = c.row(q["args"]["at"]["label"].as_str().expect("an at row"));
            let got = tried!(person_at(d, &key(), &at));
            Outcome::Answer(match got {
                Some(Obj::Key(k)) => Value::String(c.name_of(&k)),
                Some(Obj::Row(_)) => Value::String("a row object".into()),
                None => Value::Null,
            })
        }
        "seat::conclude" | "layers::conclude" => {
            Outcome::Answer(Value::Bool(tried!(row_concluded(d, &row_label()))))
        }
        "seat::Seats::roster" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            Outcome::Answer(names_array(c, cr.roster().iter().cloned()))
        }
        "seat::Seats::stands" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            let scope = subject["scope"].as_str().expect("a scope");
            let k = key();
            Outcome::Answer(Value::Bool(cr.read(|s, _| s.stands(&k, scope, &obj, None))))
        }
        "seat::Seats::holders" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            let scope = subject["scope"].as_str().expect("a scope");
            Outcome::Answer(names_array(c, cr.read(|s, _| s.holders(scope, &obj, None))))
        }
        "seat::Seats::dissolved" => {
            let cr = tried!(concluded_room(d, &obj_row().0));
            let obj = Obj::Row(obj_row());
            Outcome::Answer(Value::Bool(cr.read(|s, _| s.dissolved(&obj))))
        }
        other => Outcome::Unsupported(other.to_owned()),
    }
}

fn norm(v: &Value) -> Value {
    match v {
        Value::Array(a) => {
            let mut s: Vec<String> = a
                .iter()
                .map(|x| x.as_str().unwrap_or("?").to_owned())
                .collect();
            s.sort();
            Value::Array(s.into_iter().map(Value::String).collect())
        }
        o => o.clone(),
    }
}

/// The crate's own expected answer for a minted question, where its vendored
/// file holds the question.
fn crate_expected(c: &Case, q: &Value, seats: &Value, key_person: &Value) -> Option<Value> {
    for file in ["kernel_voices_69bcd6a.json", "kernel_persons_0_7_4.json"] {
        let kc = load_in("kernel_cases", file);
        if let Some(vc) = kc["cases"]
            .as_array()?
            .iter()
            .find(|x| x["id"].as_str() == Some(c.id.as_str()))
        {
            return vc["questions"]
                .as_array()?
                .iter()
                .find(|x| {
                    x["fn"] == q["fn"] && x["subject"] == q["subject"] && x["args"] == q["args"]
                })
                .map(|x| x["expected"].clone());
        }
    }
    if let Some(sc) = seats["cases"]
        .as_array()?
        .iter()
        .find(|x| x["id"].as_str() == Some(c.id.as_str()))
    {
        return sc["questions"]
            .as_array()?
            .iter()
            .find(|x| x["fn"] == q["fn"] && x["subject"] == q["subject"])
            .map(|x| x["expected"].clone());
    }
    let key = q["subject"]["key"].as_str()?;
    match q["fn"].as_str()? {
        "seat::person_at" => key_person["cases"]
            .as_array()?
            .iter()
            .find(|x| {
                x["name"].as_str() == Some(c.source.as_str()) && x["key"].as_str() == Some(key)
            })
            .map(|x| x["person"].clone()),
        "seat::person_keys" => key_person["person_keys"]
            .as_array()?
            .iter()
            .find(|x| {
                x["name"].as_str() == Some(c.source.as_str()) && x["person"].as_str() == Some(key)
            })
            .map(|x| x["keys"].clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The vendored files are the crate's, unchanged
// ---------------------------------------------------------------------------

#[test]
fn the_expected_answer_files_are_the_pinned_ones() {
    assert_eq!(
        sha256_of("kernel_expected", "seats.json"),
        "831ea3cb0ab83c9175e07700fdb14870b7d1c5724c65c6dd75beee00531cb8e3"
    );
    assert_eq!(
        sha256_of("kernel_expected", "key_person.json"),
        "f35049657f5dc15bb64f446fab4bd42805c341c0c31a2993079c48978ca217a3"
    );
    assert_eq!(
        sha256_of("kernel_cases", "kernel_voices_69bcd6a.json"),
        "d073d26520599af7c89cb5ec5f1f504b6fe5bce28ab65c444435b1e13ed8a04e"
    );
    assert_eq!(
        sha256_of("kernel_cases", "kernel_persons_0_7_4.json"),
        "c426179af15f2dfae3d66280206e8795988d8ee64f264dd9191d9331a4e808ee"
    );
}

#[test]
fn a_minted_question_agrees_with_the_crates_own_file_where_it_holds_it() {
    let seats = load_in("kernel_expected", "seats.json");
    let key_person = load_in("kernel_expected", "key_person.json");
    let (mut checked, mut absent) = (0, 0);
    for c in all_cases() {
        for q in &c.questions {
            match crate_expected(&c, q, &seats, &key_person) {
                Some(e) => {
                    assert_eq!(norm(&e), norm(&q["expected"]), "{}: {q}", c.id);
                    checked += 1;
                }
                None => absent += 1,
            }
        }
    }
    println!(
        "minted questions the crate's file holds: {checked}; only in the minted file: {absent}"
    );
    assert!(checked > 0);
}

// ---------------------------------------------------------------------------
// ORACLE: every roster / person_keys / person_at / conclude question
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn oracle_every_answerable_question_equals_the_crates_expected_answer() {
    let seats = load_in("kernel_expected", "seats.json");
    let key_person = load_in("kernel_expected", "key_person.json");
    let mut skipped: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut not_asked: Vec<String> = Vec::new();
    let mut ran = 0usize;
    for c in all_cases() {
        if NOT_ANSWERED.iter().any(|(n, _)| *n == c.id) {
            skipped.push(c.id.clone());
            continue;
        }
        let eng = engine().await;
        let d = eng.federation_directory();
        store(d.as_ref(), &c, &[]).await;
        // The questions asked: every one but a duty-seat question under an
        // authored conferral.
        let mut asked: Vec<(&Value, Value)> = Vec::new();
        for q in &c.questions {
            if duty_scope(q) && has_delegations(&c) {
                not_asked.push(format!("{} {}", c.id, q["subject"]));
                continue;
            }
            let want =
                crate_expected(&c, q, &seats, &key_person).unwrap_or_else(|| q["expected"].clone());
            asked.push((q, want));
        }
        // Counted widenings take `cosigned_act` by their shape (section 32);
        // a case that does not reproduce is a failure listed with the function,
        // expected and got, for Kernel.
        for (q, want) in &asked {
            match ask(d.as_ref(), &c, q).await {
                Outcome::Answer(got) if norm(&got) == norm(want) => ran += 1,
                Outcome::Answer(got) => failures.push(format!(
                    "{}: {} {}: expected {want}, got {got}",
                    c.id, q["fn"], q["subject"]
                )),
                Outcome::Refused(e) => failures.push(format!("{}: {q}: refused {e}", c.id)),
                Outcome::Unsupported(f) => failures.push(format!("{}: {q}: no ask for {f}", c.id)),
            }
        }
    }
    for l in &not_asked {
        println!("NOT ASKED (duty seat under an authored conferral) {l}");
    }
    println!("answered {ran}");
    for f in &failures {
        println!("FAILURE {f}");
    }
    let mut open: Vec<&str> = OPEN_DISAGREEMENTS.to_vec();
    open.sort_unstable();
    let mut differ: Vec<&str> = failures.iter().map(String::as_str).collect();
    differ.sort_unstable();
    assert_eq!(
        differ, open,
        "the questions that differ are exactly the open list"
    );
    let mut want_skipped: Vec<String> = NOT_ANSWERED.iter().map(|(n, _)| (*n).to_owned()).collect();
    want_skipped.sort();
    skipped.sort();
    assert_eq!(
        skipped, want_skipped,
        "NOT_ANSWERED lists exactly what is skipped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_unanswered_case_is_refused_and_never_answered_over_fewer_rows() {
    for (id, why) in NOT_ANSWERED {
        let (eng, c) = stored(id, &[]).await;
        let d = eng.federation_directory();
        let (mut refused, mut unsupported, mut answered) = (0, 0, 0);
        for q in &c.questions {
            match ask(d.as_ref(), &c, q).await {
                Outcome::Refused(_) => refused += 1,
                Outcome::Unsupported(_) => unsupported += 1,
                Outcome::Answer(_) => answered += 1,
            }
        }
        println!("{id}: refused {refused}, no ask {unsupported}, answered {answered} ({why})");
        if id.starts_with("persons.nodes_") {
            assert_eq!(
                unsupported,
                c.questions.len(),
                "{id}: no ask is built for the node set (each question is asked once)"
            );
        } else {
            assert_eq!(answered, 0, "{id}: nothing is answered over fewer rows");
            assert!(refused > 0, "{id}");
        }
    }
}

// ---------------------------------------------------------------------------
// B: room_member, wrap_set, roster_change, room_removals, occurrence_concluded
// ---------------------------------------------------------------------------

const SPEAKS: &str = "persons.device_speaks_for_person";

fn key_bytes(c: &Case, record_label: &str) -> Vec<u8> {
    let s = c
        .stmts
        .iter()
        .find(|s| s.label.starts_with(&format!("{record_label}/")))
        .expect("the record statement");
    let a = decode_statement(&s.bytes).expect("decode");
    a.payload
        .get_text("key")
        .and_then(|k| k.get_int(-1))
        .and_then(|b| b.as_bytes())
        .expect("a key record carries its key")
        .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seated_persons_device_is_a_member_and_a_key_of_no_roster_is_not() {
    {
        let (eng, c) = stored(SPEAKS, &[]).await;
        let d = eng.federation_directory();
        let gid = c.row("gc").0;
        match room_member(
            d.as_ref(),
            &gid,
            c.thumbprint("p1b"),
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(Member::Member {
                identity,
                verifying_key,
                ..
            }) => {
                assert_eq!(identity, c.key("p1"), "the device belongs to its person");
                assert_eq!(
                    verifying_key,
                    key_bytes(&c, "rec.p1b"),
                    "as written in its record"
                );
            }
            other => panic!("p1b: {other:?}"),
        }
        // z was admitted by az (3 of the 4 persons, one through a device).
        assert!(
            matches!(
                room_member(
                    d.as_ref(),
                    &gid,
                    c.thumbprint("z"),
                    ciris_persist::ask::seats::Reader::Everyone
                )
                .await,
                Ok(Member::Member { .. })
            ),
            "z"
        );
        assert_eq!(
            room_member(
                d.as_ref(),
                &gid,
                [7u8; 32],
                ciris_persist::ask::seats::Reader::Everyone
            )
            .await
            .expect("answered"),
            Member::NotMember,
            "a key no roster seats"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_not_a_member_before_its_admission_concludes() {
    // az carries three voices; two of four persons do not meet either word.
    let (eng, c) = stored(SPEAKS, &["az/p3"]).await;
    let d = eng.federation_directory();
    let gid = c.row("gc").0;
    assert_eq!(
        room_member(
            d.as_ref(),
            &gid,
            c.thumbprint("z"),
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("answered"),
        Member::NotMember
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn over_changes_when_a_voice_is_added() {
    let gid = case(SPEAKS).row("gc").0;
    let before = {
        let (eng, c) = stored(SPEAKS, &["az/p3"]).await;
        match room_member(
            eng.federation_directory().as_ref(),
            &gid,
            c.thumbprint("p1b"),
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(Member::Member { over, .. }) => over,
            other => panic!("{other:?}"),
        }
    };
    let (eng, c) = stored(SPEAKS, &[]).await;
    let after = match room_member(
        eng.federation_directory().as_ref(),
        &gid,
        c.thumbprint("p1b"),
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(Member::Member { over, .. }) => over,
        other => panic!("{other:?}"),
    };
    assert_ne!(
        before, after,
        "a new voice on a held row changes the set the answer is over"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_row_is_waiting_never_an_answer_over_fewer_rows() {
    // gc cites a1b (the occurrence that adds p1b), so withholding it leaves
    // the founding row naming a row nothing holds.
    let (eng, c) = stored(SPEAKS, &["a1b/p1", "a1b/p1b"]).await;
    let d = eng.federation_directory();
    let gid = c.row("gc").0;
    match room_member(
        d.as_ref(),
        &gid,
        c.thumbprint("p2"),
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("answered")
    {
        Member::Waiting { lacks } => assert!(lacks.contains(&c.row("a1b")), "{lacks:?}"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        concluded_room(d.as_ref(), &gid).await,
        Err(AskError::Waiting { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wrap_set_is_every_live_key_of_every_seated_key() {
    // Expected: each person's `person_keys` answer (the case's own questions:
    // p1 {p1, p1b}, p2 {p2}, p3 {p3}, p4 {p4}) and z, whom az seats.
    let (eng, c) = stored(SPEAKS, &[]).await;
    let d = eng.federation_directory();
    let got: BTreeSet<String> = wrap_set(d.as_ref(), &c.row("gc").0)
        .await
        .expect("wrap set")
        .into_iter()
        .collect();
    let want: BTreeSet<String> = ["p1", "p1b", "p2", "p3", "p4", "z"]
        .iter()
        .map(|n| c.key(n))
        .collect();
    assert_eq!(got, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn roster_change_and_removals_are_the_crates_answers_as_they_are() {
    // seat::roster_change (seat.rs, "a founding row seats its signing founders;
    // a counted admission ... "): az seats z; gc seats its four founders.
    let (eng, c) = stored(SPEAKS, &[]).await;
    let d = eng.federation_directory();
    let gid = c.row("gc").0;
    let z: BTreeSet<String> = [c.key("z")].into();
    assert_eq!(
        roster_change(d.as_ref(), &gid, &c.row("az"))
            .await
            .expect("answered"),
        Some(RosterChange::Admission(z))
    );
    let founders: BTreeSet<String> = ["p1", "p2", "p3", "p4"].iter().map(|n| c.key(n)).collect();
    assert_eq!(
        roster_change(d.as_ref(), &gid, &c.row("gc"))
            .await
            .expect("answered"),
        Some(RosterChange::Admission(founders))
    );
    assert_eq!(
        room_removals(d.as_ref(), &gid).await.expect("answered"),
        Vec::<RowId>::new(),
        "no removal is held in this room"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_occurrence_is_concluded_while_its_seat_stands() {
    // persons.device_added: a2 adds k2 by the roster's count.
    let (eng, c) = stored("persons.device_added", &[]).await;
    assert!(
        occurrence_concluded(eng.federation_directory().as_ref(), &c.row("a2"))
            .await
            .expect("answered")
    );
    // persons.device_evicted: a2 adds k2 and stands; a3 adds k3, evicted by e3.
    let (eng, c) = stored("persons.device_evicted", &[]).await;
    let d = eng.federation_directory();
    assert!(occurrence_concluded(d.as_ref(), &c.row("a2"))
        .await
        .expect("answered"));
    assert!(
        !occurrence_concluded(d.as_ref(), &c.row("a3"))
            .await
            .expect("answered"),
        "the seat is ended"
    );
    // persons.occurrence_of_itself: an occurrence naming its own identity seats nothing.
    let (eng, c) = stored("persons.occurrence_of_itself", &[]).await;
    assert!(
        !occurrence_concluded(eng.federation_directory().as_ref(), &c.row("occ"))
            .await
            .expect("answered")
    );
    // persons.keys_device_revoked: a device that revoked itself has no live seat
    // (the re-minted revocation names the device).
    let (eng, c) = stored("persons.keys_device_revoked", &[]).await;
    assert!(
        !occurrence_concluded(eng.federation_directory().as_ref(), &c.row("a1b"))
            .await
            .expect("answered")
    );
}

/// A member out of the room by a count or by its own resignation: NotMember,
/// and out of the wrap set; the other members stay. The crate's expected
/// answer (`stands(D, member)` false, vendored `seats.json`) is asserted
/// first, then the ask.
async fn out_of_the_room(case_id: &str, who: &str, stays: &str) {
    let seats = load_in("kernel_expected", "seats.json");
    let sc = seats["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"].as_str() == Some(case_id))
        .expect("the crate's case");
    let q = sc["questions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| {
            x["subject"]["key"].as_str() == Some(who)
                && x["subject"]["scope"].as_str() == Some("member")
        })
        .expect("the crate's member question");
    assert_eq!(
        q["expected"],
        Value::Bool(false),
        "{case_id}: the crate says {who} is out"
    );
    {
        let (eng, c) = stored(case_id, &[]).await;
        let d = eng.federation_directory();
        let gid = c.row("g").0;
        assert_eq!(
            room_member(
                d.as_ref(),
                &gid,
                c.thumbprint(who),
                ciris_persist::ask::seats::Reader::Everyone
            )
            .await
            .expect("answered"),
            Member::NotMember,
            "{case_id}: {who}"
        );
        let wrap: BTreeSet<String> = wrap_set(d.as_ref(), &gid)
            .await
            .expect("wrap")
            .into_iter()
            .collect();
        assert!(
            !wrap.contains(&c.key(who)),
            "{case_id}: {who} is out of the wrap set"
        );
        assert!(wrap.contains(&c.key(stays)), "{case_id}: {stays} stays");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_removed_by_a_count_is_not_a_member_and_not_wrapped() {
    out_of_the_room("seat.duty.r6_removal_ends_duty_seats", "D", "A").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_resigned_is_not_a_member_and_not_wrapped() {
    out_of_the_room("seat.duty.r5_resignation_ends_duty_seats", "D", "A").await;
}

// No minted case holds a room together with an eviction from a person's
// roster of three or more keys, or with a revoked key: those shapes are
// witnessed at the person level (`persons.device_evicted`,
// `persons.keys_device_revoked`, `persons.keys_genesis_revoked` through the
// oracle and `occurrence_concluded`). There is no minted `window:*` row, so
// the lone path has no witness either; it is refused by construction.

// ---------------------------------------------------------------------------
// The reads a host asks by question
// ---------------------------------------------------------------------------

fn keyset(c: &Case, names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| c.key(n)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_of_gives_the_live_keys_and_the_history() {
    // persons.device_evicted: person_keys(k1) = {k1, k2} (the case's own
    // expected answer); a2 added k2 and stands, a3 added k3 and e3 evicted it.
    let (eng, c) = stored("persons.device_evicted", &[]).await;
    let d = eng.federation_directory();
    let live = devices_of(
        d.as_ref(),
        &c.key("k1"),
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("live");
    let got: BTreeSet<String> = live.iter().map(|x| x.key.clone()).collect();
    assert_eq!(got, keyset(&c, &["k1", "k2"]));
    let k2 = live.iter().find(|x| x.key == c.key("k2")).unwrap();
    assert_eq!(k2.occurrence_row, Some(c.row("a2")));
    assert!(live.iter().all(|x| x.live));
    let hist = devices_of(
        d.as_ref(),
        &c.key("k1"),
        true,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("history");
    let marks: BTreeMap<String, bool> = hist.iter().map(|x| (x.key.clone(), x.live)).collect();
    assert_eq!(
        marks,
        BTreeMap::from([(c.key("k2"), true), (c.key("k3"), false)])
    );
    // a voice: voices.room_key_is_voice, person_keys(rk:a0) = {rk:a0, rk:a1}
    let (eng, c) = stored("voices.room_key_is_voice", &[]).await;
    let v = devices_of(
        eng.federation_directory().as_ref(),
        &c.key("rk:a0"),
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("voice keys");
    let got: BTreeSet<String> = v.into_iter().map(|x| x.key).collect();
    assert_eq!(got, keyset(&c, &["rk:a0", "rk:a1"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn person_of_key_is_the_persons_identity_or_none() {
    let (eng, c) = stored("persons.device_evicted", &[]).await;
    let d = eng.federation_directory();
    assert_eq!(
        person_of_key(
            d.as_ref(),
            &c.key("k2"),
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("k2"),
        Some(c.key("k1"))
    );
    assert_eq!(
        person_of_key(
            d.as_ref(),
            &c.key("k1"),
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("k1"),
        Some(c.key("k1"))
    );
    assert_eq!(
        person_of_key(
            d.as_ref(),
            &c.key("k3"),
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("k3"),
        None,
        "evicted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rooms_of_lists_the_rooms_that_seat_the_identity() {
    let (eng, c) = stored(SPEAKS, &[]).await;
    let d = eng.federation_directory();
    let got = rooms_of(d.as_ref(), &c.key("p1")).await.expect("rooms");
    assert!(got.undecided.is_empty(), "{:?}", got.undecided);
    assert_eq!(
        got.rooms.iter().map(|r| r.room).collect::<Vec<_>>(),
        vec![c.row("gc")]
    );
    // WAITING: gc cites a1b; with it withheld the candidate is undecided, not dropped.
    let (eng, c) = stored(SPEAKS, &["a1b/p1", "a1b/p1b"]).await;
    let got = rooms_of(eng.federation_directory().as_ref(), &c.key("p1"))
        .await
        .expect("answered");
    assert!(got.rooms.is_empty());
    assert_eq!(got.undecided.len(), 1);
    assert!(matches!(got.undecided[0].1, AskError::Waiting { .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn group_view_is_the_record_as_held_and_the_active_roster() {
    let (eng, c) = stored(SPEAKS, &[]).await;
    let d = eng.federation_directory();
    let gid = c.row("gc").0;
    let v = group_view(d.as_ref(), &gid).await.expect("view");
    assert_eq!(v.room, c.row("gc"));
    assert_eq!(v.name.as_deref(), Some("gc"));
    assert_eq!(v.group_kind.as_deref(), Some("community"));
    assert_eq!(v.consensus_protocol.as_deref(), Some("majority"));
    // the roster after az: p1..p4 and z (the case's person_keys / stands answers)
    assert_eq!(v.roster, keyset(&c, &["p1", "p2", "p3", "p4", "z"]));
    assert!(matches!(
        v.is_member(d.as_ref(), c.thumbprint("p1b")).await,
        Ok(Member::Member { .. })
    ));
    // WAITING
    let (eng, c) = stored(SPEAKS, &["a1b/p1", "a1b/p1b"]).await;
    assert!(matches!(
        group_view(eng.federation_directory().as_ref(), &c.row("gc").0).await,
        Err(AskError::Waiting { .. })
    ));
    // a seats case with a widening and a removal: r6 removes D by a count.
    let (eng, c) = stored("seat.duty.r6_removal_ends_duty_seats", &[]).await;
    let v = group_view(eng.federation_directory().as_ref(), &c.row("g").0)
        .await
        .expect("view");
    assert!(
        !v.roster.contains(&c.key("D")),
        "the crate's stands(D, member) is false"
    );
    assert!(v.roster.contains(&c.key("A")));
}

#[tokio::test(flavor = "multi_thread")]
async fn roster_heads_and_the_stated_instant_of_the_latest_change() {
    let (eng, c) = stored(SPEAKS, &[]).await;
    let h = roster_heads(eng.federation_directory().as_ref(), &c.row("gc").0)
        .await
        .expect("heads");
    assert_eq!(
        h.heads,
        vec![c.row("az")],
        "az is the newest counted change over gc"
    );
    let (row, at) = h.latest_change.expect("a change");
    assert_eq!(row, c.row("az"), "az is the latest change");
    // The re-timed case (kernel-v0.6.2) states each row's own instant: az's
    // asserted_at is 10_000.
    assert_eq!(at, 10_000, "az's stated instant");
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_of_lists_a_widening_that_has_not_concluded() {
    let (eng, c) = stored(SPEAKS, &[]).await;
    let none = pending_of(eng.federation_directory().as_ref(), &c.row("gc").0)
        .await
        .expect("pending");
    assert!(none.is_empty());
    // az short of its third voice does not conclude (two of four persons).
    let (eng, c) = stored(SPEAKS, &["az/p3"]).await;
    let p = pending_of(eng.federation_directory().as_ref(), &c.row("gc").0)
        .await
        .expect("pending");
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].row, c.row("az"));
    assert_eq!(p[0].leaf, "widening");
    assert_eq!(p[0].voices.len(), 2);
    assert!(p[0].waiting_on.is_empty(), "its past is all held");
}

/// v62.0.3 (Kernel's ruling on Server's three-node room) — a member that does
/// not hold the proposal a pending widening cites reads the CONCLUDED room,
/// not "waiting": the widening (and the acceptance over the same proposal)
/// is left out, and `pending_of` lists the widening with what it waits on.
/// One stalled row never stalls the room.
#[tokio::test(flavor = "multi_thread")]
async fn a_widening_whose_proposal_is_not_held_does_not_stall_the_room() {
    let (eng, c) = stored(SPEAKS, &["prop.az/p1b"]).await;
    let d = eng.federation_directory();
    let v = group_view(d.as_ref(), &c.row("gc").0)
        .await
        .expect("the concluded room reads; it does not wait");
    assert!(v.roster.contains(&c.key("p1")));
    assert!(
        !v.roster.contains(&c.key("z")),
        "the pending widening seats nobody"
    );
    let p = pending_of(d.as_ref(), &c.row("gc").0)
        .await
        .expect("pending");
    let az = p
        .iter()
        .find(|x| x.row == c.row("az"))
        .expect("the widening is listed as pending");
    assert_eq!(az.leaf, "widening");
    assert!(
        az.waiting_on.contains(&c.row("prop.az")),
        "it names the proposal it waits on: {az:?}"
    );
}

/// v62.0.3 (Kernel 0.6.3, `SeatAct::Propose`) — while its widening is
/// pending, a `membership:proposal:v1` is owed to the room's members and to
/// its invitee: they must hold it to co-sign and to accept. Before 0.6.3 the
/// crate refused it (`named_outside_audience`) and `may_receive` answered
/// Undecided (Server's three-node capture).
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_proposal_is_owed_to_the_members_and_the_invitee() {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let (eng, c) = stored(SPEAKS, &["az/p3"]).await;
    let d = eng.federation_directory();
    for peer in ["p2", "p3", "z"] {
        let got = may_receive(d.as_ref(), &c.row("prop.az"), &c.key(peer))
            .await
            .expect("may_receive");
        assert_eq!(got, MayReceive::Yes, "prop.az to {peer}");
    }
}

/// v62.0.3 — a family is a room the crate reads as a family. Kernel's minted
/// `seat.dissolved.concluded` (three founders found a FAMILY, `group_kind`
/// `family`): its room's kind is `CommunityKind::Family` (`seat::kind_of`),
/// its roster is the three founders, `rooms_of` names the room with that
/// kind, and a founder's caller admission carries the room in its FAMILY
/// set and not in its community set. With the dissolution held the crate
/// answers the family dissolved.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn a_family_is_a_room_the_crate_reads_as_a_family() {
    use ciris_persist::present::k5::seat::CommunityKind;
    let (eng, c) = stored("seat.dissolved.concluded", &["d/A"]).await;
    let d = eng.federation_directory();
    let label = c.questions[0]["subject"]["obj"]["label"]
        .as_str()
        .expect("the case's room")
        .to_owned();
    let g = c.row(&label);
    let cr = concluded_room(d.as_ref(), &g.0).await.expect("the family");
    assert_eq!(cr.kind(), Some(CommunityKind::Family), "the crate's kind");
    assert_eq!(
        cr.roster().clone(),
        keyset(&c, &["A", "B", "C"]),
        "the three founders"
    );
    let a = c.key("A");
    let rooms = rooms_of(d.as_ref(), &a).await.expect("rooms of A");
    assert!(rooms.undecided.is_empty(), "{:?}", rooms.undecided);
    assert_eq!(rooms.rooms.len(), 1, "{:?}", rooms.rooms);
    assert_eq!(rooms.rooms[0].kind, Some(CommunityKind::Family));
    let adm = ciris_persist::scope::build_caller_admission(&eng, &a)
        .await
        .expect("admission");
    let family = ciris_persist::ask::seats::group_text(&rooms.rooms[0].group);
    assert!(
        adm.family_key_ids.contains(&family),
        "the family is in A's family set: {adm:?}"
    );
    assert!(
        adm.community_key_ids.is_empty(),
        "and in no community set: {adm:?}"
    );

    let (eng, _) = stored("seat.dissolved.concluded", &[]).await;
    let d = eng.federation_directory();
    let cr = concluded_room(d.as_ref(), &g.0).await.expect("the family");
    let obj = Obj::Row(g);
    assert!(
        cr.read(|s, _| s.dissolved(&obj)),
        "dissolved once d/A is held"
    );
}
