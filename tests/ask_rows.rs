//! Loading and gathering held rows (`ciris_persist::ask::rows`) over Kernel's
//! minted cases (`tests/vectors/kernel_cases/`: seats, keyview, persons;
//! candidates).
//!
//! The old door does not admit most of these statements, so no door is
//! used: each row statement is decoded with `rows::decode_statement` and
//! written with `FederationDirectory::put_edition2_statement`, the store-level
//! write the door itself ends in. Signed objects (genesis bundles) are not
//! stored; the rows that name them are expected to LACK them.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::rows::{
    decode_statement, first_held_known, key_lane_of, load_row, load_rows, over_object, past_of,
    rows_about, rows_about_in_family, rows_by_family, rows_by_signer, rows_naming,
    rows_naming_role, signed_by_over, Error, Loaded, Object, RowSet,
};
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::PresentError;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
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
        "ask-rows".into(),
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

/// One statement of a case.
struct Stmt {
    bytes: Vec<u8>,
    statement_id: [u8; 32],
    row_id: Option<RowId>,
    object_id: Option<[u8; 32]>,
}

const SETS: [&str; 3] = [
    "seats_minted.json",
    "keyview_minted.json",
    "persons_074_minted.json",
];

fn cases() -> Vec<(String, Vec<Stmt>)> {
    SETS.iter().flat_map(|f| cases_of(f)).collect()
}

/// Each case's key names and their identity references.
fn identities() -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for f in SETS {
        for c in load(f)["cases"].as_array().expect("cases") {
            let m = c["keys"]
                .as_object()
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v["identity"].as_str()?.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(c["id"].as_str().unwrap().to_owned(), m);
        }
    }
    out
}

/// Rows the review found unpresentable while two keys of the author voiced
/// one row. RULED (Kernel G2): the statement of least statement id among
/// those whose `iss` is the author presents; they present once. The rows are
/// DERIVED from the minted cases (a row with two statements of its author; a
/// key:record row is excluded: its presenter is the key the record is of), so
/// a re-mint moves no pin. At least this many are present.
const AMBIGUOUS_AT_LEAST: usize = 3;

/// The IDENTITY rows of a stored case that several statements voice, one at
/// least by the author's own key (`iss` is the author).
fn twice_by_author(rows: &[Option<AdmittedRow>]) -> BTreeSet<RowId> {
    let key_record = ciris_verify_core::namespace_match::family_id("key:record");
    let mut by: BTreeMap<RowId, (usize, bool)> = BTreeMap::new();
    for a in rows.iter().flatten() {
        if a.family != key_record && a.family.starts_with("identity:") && a.author.is_some() {
            let e = by.entry(a.row_id).or_default();
            e.0 += 1;
            e.1 |= a.author.as_ref() == Some(&a.iss);
        }
    }
    by.into_iter()
        .filter(|(_, (n, own))| *n >= 2 && *own)
        .map(|(r, _)| r)
        .collect()
}

fn short(id: &RowId) -> String {
    id.hex()[..10].to_owned()
}

fn cases_of(file: &str) -> Vec<(String, Vec<Stmt>)> {
    let index = load(file);
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for f in index["pools"].as_array().expect("pools") {
        for (k, v) in load(f.as_str().unwrap()).as_object().expect("pool object") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    index["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            let stmts: Vec<Stmt> = c["statements"]
                .as_array()
                .expect("statements")
                .iter()
                .map(|s| {
                    let key = s["statement"].as_str().expect("pool key");
                    let h = pools
                        .get(key)
                        .unwrap_or_else(|| panic!("pool key {key} not in any pool"));
                    Stmt {
                        bytes: hex::decode(h).unwrap_or_else(|e| panic!("hex of {key}: {e}")),
                        statement_id: hex32(s["statement_id_hex"].as_str().unwrap()),
                        row_id: s["row_id_hex"].as_str().map(|h| RowId(hex32(h))),
                        object_id: s["object_id_hex"].as_str().map(hex32),
                    }
                })
                .collect();
            // A case may repeat one statement (persons.keys_device_revoked):
            // it is one voice, so keep the first of each statement id.
            let mut seen = BTreeSet::new();
            let stmts: Vec<Stmt> = stmts
                .into_iter()
                .filter(|s: &Stmt| seen.insert(s.statement_id))
                .collect();
            (c["id"].as_str().unwrap().to_owned(), stmts)
        })
        .collect()
}

/// Decode a row statement and check it against the vector.
fn decoded(s: &Stmt) -> AdmittedRow {
    let a = decode_statement(&s.bytes).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(Some(a.row_id), s.row_id, "row id equals the vector's");
    assert_eq!(
        a.statement_id, s.statement_id,
        "statement id equals the vector's"
    );
    a
}

/// Store every row statement of the case except those whose index is in
/// `withhold`. Returns the decoded rows (all, withheld included).
async fn store(
    dir: &dyn FederationDirectory,
    stmts: &[Stmt],
    withhold: &BTreeSet<usize>,
) -> Vec<Option<AdmittedRow>> {
    let mut out = Vec::new();
    for (i, s) in stmts.iter().enumerate() {
        if s.row_id.is_none() {
            assert!(s.object_id.is_some(), "a statement is a row or an object");
            out.push(None);
            continue;
        }
        let a = decoded(s);
        if !withhold.contains(&i) {
            // Idempotent on the statement id (a case may repeat a statement,
            // and the baked genesis may already hold one), so `new` is not
            // asserted: the check that can fail is that the store now holds
            // exactly these bytes under the row.
            dir.put_edition2_statement(&a).await.expect("put statement");
            let held = dir.edition2_voices(&a.row_id).await.expect("voices");
            assert!(held.contains(&a.bytes), "the store holds the bytes put");
            assert_eq!(
                held.iter().filter(|b| **b == a.bytes).count(),
                1,
                "held once"
            );
        }
        out.push(Some(a));
    }
    out
}

fn row_ids(rows: &[Option<AdmittedRow>]) -> BTreeSet<RowId> {
    rows.iter().flatten().map(|a| a.row_id).collect()
}

fn object_ids(stmts: &[Stmt]) -> BTreeSet<RowId> {
    stmts
        .iter()
        .filter_map(|s| s.object_id)
        .map(RowId)
        .collect()
}

/// A selector's answer equals the case's rows that satisfy the predicate,
/// plus rows the STORE wrote itself (the baked genesis rows the engine
/// imports at boot, `import_baked_genesis_at_boot`): those are not in the vector, and each must be held, presentable
/// and satisfy the same predicate (checked through `load_row`, not through
/// the selector under test).
async fn agree(
    d: &dyn FederationDirectory,
    got: &BTreeSet<RowId>,
    expect: &BTreeSet<RowId>,
    case_ids: &BTreeSet<RowId>,
    pred: impl Fn(&ciris_persist::present::PRow) -> bool,
    what: &str,
) {
    assert!(
        expect.is_subset(got),
        "{what}: missing {:?}",
        expect.difference(got).collect::<Vec<_>>()
    );
    for id in got.difference(expect) {
        assert!(
            !case_ids.contains(id),
            "{what}: a case row that does not match: {id:?}"
        );
        match load_row(d, id).await.expect("load extra") {
            Loaded::Row(p) => assert!(pred(&p), "{what}: extra row {id:?} does not match"),
            other => panic!("{what}: extra row {id:?}: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_row_loads_with_its_voices() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let mut seen_named: BTreeSet<String> = BTreeSet::new();
        for (case, stmts) in cases() {
            let eng = engine().await;
            let d = eng.federation_directory();
            let rows = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
            let mut voices: BTreeMap<RowId, usize> = BTreeMap::new();
            let mut family: BTreeMap<RowId, String> = BTreeMap::new();
            for a in rows.iter().flatten() {
                *voices.entry(a.row_id).or_default() += 1;
                family.insert(a.row_id, a.family.clone());
            }
            let ids: Vec<RowId> = voices.keys().copied().collect();
            let named = twice_by_author(&rows);
            let loaded = load_rows(d.as_ref(), &ids).await.expect("load_rows");
            assert_eq!(loaded.len(), ids.len(), "{case}");
            for (id, l) in loaded {
                match l {
                    Loaded::Row(p) => {
                        assert_eq!(p.id, id, "{case}");
                        assert_eq!(p.voices.len(), voices[&id], "{case}: voice count");
                        let mine: Vec<&AdmittedRow> =
                            rows.iter().flatten().filter(|a| a.row_id == id).collect();
                        if named.contains(&id) {
                            seen_named.insert(short(&id));
                            // Signer: least statement id among iss == author.
                            let author = mine[0].author.clone().expect("authored");
                            let least = mine
                                .iter()
                                .filter(|a| a.iss == author)
                                .min_by_key(|a| a.statement_id)
                                .expect("an author statement");
                            assert_eq!(p.signer, identity_ref(&least.kid), "{case}: signer");
                            assert_eq!(p.voices[0].statement_id, least.statement_id, "{case}");
                            for m in &mine {
                                assert!(
                                    p.voices.iter().any(|v| v.statement_id == m.statement_id),
                                    "{case}: every other statement is a cosigner"
                                );
                            }
                        }
                    }
                    Loaded::NotPresentable {
                        error, statements, ..
                    } => {
                        assert_eq!(statements.len(), voices[&id], "{case}: statements held");
                        assert!(
                            family[&id].starts_with("ownership:")
                                && error == PresentError::Incomplete,
                            "{case}: only an incomplete owner binding may be unpresentable, \
                         got {error:?} for {id:?}"
                        );
                    }
                    other => panic!("{case}: {other:?}"),
                }
            }
            // The per-voice first-held instants are unknown on a multi-voice row.
            for (id, l) in load_rows(d.as_ref(), &ids).await.expect("load_rows") {
                if let Loaded::Row(p) = l {
                    assert_eq!(first_held_known(&p), voices[&id] == 1, "{case}");
                }
            }
            // A row id nothing holds is Absent, never an error.
            assert!(matches!(
                load_row(d.as_ref(), &RowId([0xEE; 32]))
                    .await
                    .expect("load"),
                Loaded::Absent
            ));
        }
        assert!(
            seen_named.len() >= AMBIGUOUS_AT_LEAST,
            "rows with two statements of their author are in the cases and each presents once: \
         {seen_named:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn past_holds_every_named_row() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        for (case, stmts) in cases() {
            let eng = engine().await;
            let d = eng.federation_directory();
            let rows = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
            let held = row_ids(&rows);
            let objects = object_ids(&stmts);
            let mut names: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
            for a in rows.iter().flatten() {
                names
                    .entry(a.row_id)
                    .or_default()
                    .extend(a.names.iter().map(|n| n.row));
            }
            let last = rows.iter().flatten().last().expect("a row").row_id;
            let past = past_of(d.as_ref(), &last, 10_000).await.expect("past_of");
            // Brute force closure over names.
            let mut expect: BTreeSet<RowId> = BTreeSet::from([last]);
            let mut todo = vec![last];
            while let Some(id) = todo.pop() {
                for n in names.get(&id).into_iter().flatten() {
                    if expect.insert(*n) {
                        todo.push(*n);
                    }
                }
            }
            let got: BTreeSet<RowId> = past
                .rows
                .keys()
                .chain(past.not_presentable.iter().map(|(i, _)| i))
                .copied()
                .collect();
            let expect_held: BTreeSet<RowId> = expect.intersection(&held).copied().collect();
            assert_eq!(got, expect_held, "{case}: the held past");
            assert!(
                past.lacks.is_subset(&objects),
                "{case}: only objects lack: {:?}",
                past.lacks
            );
            assert!(past.objects.is_empty(), "{case}: no object is stored");
            assert!(
                expect.difference(&held).all(|i| past.lacks.contains(i)),
                "{case}: every named row not held is reported as lacking"
            );
            let np: BTreeSet<RowId> = past.not_presentable.iter().map(|(i, _)| *i).collect();
            match past.complete() {
                Ok(()) => assert!(np.is_empty() && past.lacks.is_empty(), "{case}"),
                Err(inc) => {
                    assert_eq!(
                        inc.not_presentable
                            .iter()
                            .map(|(i, _)| *i)
                            .collect::<BTreeSet<_>>(),
                        np,
                        "{case}"
                    );
                    assert_eq!(
                        inc.lacks.into_iter().collect::<BTreeSet<_>>(),
                        past.lacks,
                        "{case}"
                    );
                }
            }
            // A limit below the size is an error, never a truncation.
            if got.len() > 1 {
                match past_of(d.as_ref(), &last, got.len() - 1).await {
                    Err(Error::PastLimit { .. }) => {}
                    other => panic!("{case}: expected PastLimit, got {other:?}"),
                }
            }
            assert!(
                past_of(d.as_ref(), &last, got.len()).await.is_ok(),
                "{case}"
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn naming_and_about_agree_with_a_scan_of_the_case() {
    for (case, stmts) in cases() {
        let eng = engine().await;
        let d = eng.federation_directory();
        let rows = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
        let mut names: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
        let mut subs: BTreeMap<String, BTreeSet<RowId>> = BTreeMap::new();
        let mut fams: BTreeMap<String, BTreeSet<RowId>> = BTreeMap::new();
        let mut signers: BTreeMap<String, BTreeSet<RowId>> = BTreeMap::new();
        let mut by_sub_family: BTreeMap<(String, String), BTreeSet<RowId>> = BTreeMap::new();
        for a in rows.iter().flatten() {
            subs.entry(a.sub.clone()).or_default().insert(a.row_id);
            fams.entry(a.family.clone()).or_default().insert(a.row_id);
            signers
                .entry(identity_ref(&a.kid))
                .or_default()
                .insert(a.row_id);
            by_sub_family
                .entry((a.family.clone(), a.sub.clone()))
                .or_default()
                .insert(a.row_id);
            for n in &a.names {
                names.entry(n.row).or_default().insert(a.row_id);
            }
        }
        let case_ids = row_ids(&rows);
        for (named, by) in &names {
            let got: BTreeSet<RowId> = rows_naming(d.as_ref(), named)
                .await
                .expect("rows_naming")
                .into_iter()
                .collect();
            agree(
                d.as_ref(),
                &got,
                by,
                &case_ids,
                |p| p.names.contains(named),
                &format!("{case}: rows naming {named:?}"),
            )
            .await;
        }
        // The indexed read, per role, is a subset of the all-role read.
        for a in rows.iter().flatten() {
            for n in &a.names {
                let by_role = rows_naming_role(d.as_ref(), &n.row, &n.role)
                    .await
                    .expect("rows_naming_role");
                assert!(by_role.contains(&a.row_id), "{case}: indexed read finds it");
            }
        }
        for (sub, by) in &subs {
            let got: BTreeSet<RowId> = rows_about(d.as_ref(), sub)
                .await
                .expect("rows_about")
                .into_iter()
                .collect();
            agree(
                d.as_ref(),
                &got,
                by,
                &case_ids,
                |p| p.sub == *sub,
                &format!("{case}: rows about {sub}"),
            )
            .await;
        }
        for ((family, sub), by) in &by_sub_family {
            let got: BTreeSet<RowId> = rows_about_in_family(d.as_ref(), family, sub)
                .await
                .expect("rows_about_in_family")
                .into_iter()
                .collect();
            agree(
                d.as_ref(),
                &got,
                by,
                &case_ids,
                |p| p.sub == *sub && p.family == *family,
                &format!("{case}: rows about {sub} in {family}"),
            )
            .await;
        }
        for (family, by) in &fams {
            let got: BTreeSet<RowId> = rows_by_family(d.as_ref(), family)
                .await
                .expect("rows_by_family")
                .into_iter()
                .collect();
            agree(
                d.as_ref(),
                &got,
                by,
                &case_ids,
                |p| p.family == *family,
                &format!("{case}: family {family}"),
            )
            .await;
        }
        for (key, by) in &signers {
            let got: BTreeSet<RowId> = rows_by_signer(d.as_ref(), key)
                .await
                .expect("rows_by_signer")
                .into_iter()
                .collect();
            agree(
                d.as_ref(),
                &got,
                by,
                &case_ids,
                |p| p.voices.iter().any(|v| v.key == *key),
                &format!("{case}: signer {key}"),
            )
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn over_object_and_the_key_lane() {
    for (case, stmts) in cases() {
        let eng = engine().await;
        let d = eng.federation_directory();
        let rows = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
        // Brute force: the rows whose names reach `founding`.
        let mut names: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
        for a in rows.iter().flatten() {
            names
                .entry(a.row_id)
                .or_default()
                .extend(a.names.iter().map(|n| n.row));
        }
        let reaches = |from: RowId, target: RowId| -> bool {
            let mut seen = BTreeSet::from([from]);
            let mut todo = vec![from];
            while let Some(id) = todo.pop() {
                if id == target {
                    return true;
                }
                for n in names.get(&id).into_iter().flatten() {
                    if seen.insert(*n) {
                        todo.push(*n);
                    }
                }
            }
            false
        };
        // The first row stored is the founding row of the first case object.
        let founding = rows.iter().flatten().next().expect("a row").row_id;
        let got: BTreeSet<RowId> = over_object(d.as_ref(), &Object::Row(founding))
            .await
            .expect("over_object")
            .into_iter()
            .collect();
        let expect: BTreeSet<RowId> = names
            .keys()
            .copied()
            .filter(|r| reaches(*r, founding))
            .collect();
        assert_eq!(got, expect, "{case}: over the founding row");
        assert!(got.contains(&founding), "{case}");

        // A key object: rows about it, and what names them.
        let a0 = rows.iter().flatten().next().expect("a row");
        let key = a0.sub.clone();
        let seeds: BTreeSet<RowId> = rows
            .iter()
            .flatten()
            .filter(|a| a.sub == key)
            .map(|a| a.row_id)
            .collect();
        let expect_key: BTreeSet<RowId> = names
            .keys()
            .copied()
            .filter(|r| seeds.iter().any(|s| reaches(*r, *s)))
            .collect();
        let got_key: BTreeSet<RowId> = over_object(d.as_ref(), &Object::Key(key.clone()))
            .await
            .expect("over_object key")
            .into_iter()
            .collect();
        assert_eq!(got_key, expect_key, "{case}: over a key");

        // The reader's own rows over the object are those with its key.
        let reader = identity_ref(&a0.kid);
        let mine = signed_by_over(
            d.as_ref(),
            std::slice::from_ref(&reader),
            &Object::Row(founding),
        )
        .await
        .expect("signed_by_over");
        let expect_mine: BTreeSet<RowId> = rows
            .iter()
            .flatten()
            .filter(|a| identity_ref(&a.kid) == reader && got.contains(&a.row_id))
            .map(|a| a.row_id)
            .collect();
        assert_eq!(
            mine.into_iter().collect::<BTreeSet<_>>(),
            expect_mine,
            "{case}"
        );
    }
}

/// The key lane is closed: from every key of the case, each record's target
/// is in the lane, each record naming a gathered record is in the lane, each
/// record's `sub` brings its own records and revocations, and an occurrence
/// row brings its identity and occurrence keys' records and revocations.
/// Checked by brute force over the decoded case, not by the selector's code.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_lane_is_closed() {
    use ciris_verify_core::namespace_match::family_id;
    let ids = identities();
    let rec = family_id("key:record");
    let rev = family_id("key:revocation");
    for (case, stmts) in cases() {
        let eng = engine().await;
        let d = eng.federation_directory();
        let rows = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
        let all: Vec<&AdmittedRow> = rows.iter().flatten().collect();
        for (name, key) in &ids[&case] {
            let lane: BTreeSet<RowId> = key_lane_of(d.as_ref(), std::slice::from_ref(key))
                .await
                .expect("key_lane_of")
                .into_iter()
                .collect();
            let of_case = |id: &RowId| all.iter().find(|a| a.row_id == *id).copied();
            // Starting key: its records and revocations.
            for a in &all {
                if (a.family == rec || a.family == rev) && a.sub == *key {
                    assert!(lane.contains(&a.row_id), "{case}/{name}: own row in lane");
                }
            }
            for id in &lane {
                let Some(a) = of_case(id) else { continue };
                if a.family == rec {
                    for n in a.names.iter().filter(|n| n.role == "target") {
                        assert!(
                            of_case(&n.row).is_none() || lane.contains(&n.row),
                            "{case}/{name}: a gathered record's target is in the lane"
                        );
                    }
                    for b in &all {
                        if b.family == rec
                            && b.names
                                .iter()
                                .any(|n| n.role == "target" && n.row == a.row_id)
                        {
                            assert!(lane.contains(&b.row_id), "{case}/{name}: rival rotation");
                        }
                        if (b.family == rec || b.family == rev) && b.sub == a.sub {
                            assert!(
                                lane.contains(&b.row_id),
                                "{case}/{name}: row about {}",
                                a.sub
                            );
                        }
                    }
                }
            }
        }
    }
}

/// The omissions the review named, on the minted cases themselves.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_lane_reaches_the_predecessor_and_the_identity() {
    use ciris_verify_core::namespace_match::family_id;
    let ids = identities();
    let rec = family_id("key:record");
    let rev = family_id("key:revocation");
    let all = cases();
    let find = |c: &str| all.iter().find(|(i, _)| i == c).expect("case").1.as_slice();
    // key.end.rotation_at_old_end: the lane of B holds A's record and every
    // revocation of A.
    let c = "key.end.rotation_at_old_end";
    let eng = engine().await;
    let d = eng.federation_directory();
    let rows = store(d.as_ref(), find(c), &BTreeSet::new()).await;
    let b = ids[c]["B"].clone();
    let a_key = ids[c]["A"].clone();
    let lane: BTreeSet<RowId> = key_lane_of(d.as_ref(), &[b])
        .await
        .expect("lane")
        .into_iter()
        .collect();
    let a_rows: Vec<RowId> = rows
        .iter()
        .flatten()
        .filter(|a| (a.family == rec || a.family == rev) && a.sub == a_key)
        .map(|a| a.row_id)
        .collect();
    assert!(!a_rows.is_empty(), "{c}: A has a record");
    assert!(a_rows.iter().any(|r| short(r) == "b9a8b9cb58"), "{c}");
    for r in a_rows {
        assert!(lane.contains(&r), "{c}: A's row {r:?} is in B's lane");
    }
    // persons.keys_genesis_revoked: the lane of device p1b holds the genesis
    // key's revocation and record.
    let c = "persons.keys_genesis_revoked";
    let eng = engine().await;
    let d = eng.federation_directory();
    let rows = store(d.as_ref(), find(c), &BTreeSet::new()).await;
    let lane: BTreeSet<RowId> = key_lane_of(d.as_ref(), &[ids[c]["p1b"].clone()])
        .await
        .expect("lane")
        .into_iter()
        .collect();
    // The key:record / key:revocation rows about p1b and about the genesis
    // key p1, derived from the case (a re-mint moves no pin).
    let about = [ids[c]["p1b"].clone(), ids[c]["p1"].clone()];
    let want: Vec<&AdmittedRow> = rows
        .iter()
        .flatten()
        .filter(|a| (a.family == rec || a.family == rev) && about.contains(&a.sub))
        .collect();
    for who in &about {
        assert!(
            want.iter().any(|a| &a.sub == who && a.family == rec),
            "{c}: a record of {who}"
        );
    }
    assert!(want.iter().any(|a| a.family == rev), "{c}: a revocation");
    for a in want {
        assert!(
            lane.contains(&a.row_id),
            "{c}: {} in the lane of p1b",
            short(&a.row_id)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_set_key_follows_voices_not_order() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let mut checked = 0;
        let mut checked_np = 0;
        for (case, stmts) in cases() {
            // Every row held in several statements: withhold its last, then add it.
            let mut count: BTreeMap<RowId, Vec<usize>> = BTreeMap::new();
            for (i, s) in stmts.iter().enumerate() {
                if let Some(r) = s.row_id {
                    count.entry(r).or_default().push(i);
                }
            }
            let multi: Vec<(RowId, usize)> = count
                .iter()
                .filter(|(_, v)| v.len() > 1)
                .map(|(r, v)| (*r, *v.last().unwrap()))
                .collect();
            // The rows two statements of whose author voice them (derived, as in
            // `every_row_loads_with_its_voices`).
            let named: BTreeSet<RowId> = if multi.is_empty() {
                BTreeSet::new()
            } else {
                let eng = engine().await;
                let d = eng.federation_directory();
                let all = store(d.as_ref(), &stmts, &BTreeSet::new()).await;
                twice_by_author(&all)
            };
            // At most one plain row and every such row.
            let mut picks: Vec<(RowId, usize)> = multi.first().copied().into_iter().collect();
            picks.extend(multi.iter().filter(|(r, _)| named.contains(r)).copied());
            picks.dedup();
            for (row, idx) in picks {
                let np = named.contains(&row);
                let eng = engine().await;
                let d = eng.federation_directory();
                let rows = store(d.as_ref(), &stmts, &BTreeSet::from([idx])).await;
                let mut ids: Vec<RowId> = row_ids(&rows).into_iter().collect();
                let before = RowSet::gather(d.as_ref(), &ids).await.expect("gather");
                let before_key = before.key();
                // Stable under repetition and under order.
                let mut shuffled: Vec<RowId> = ids.iter().rev().copied().collect();
                shuffled.extend(ids.iter().copied());
                let again = RowSet::gather(d.as_ref(), &shuffled).await.expect("gather");
                assert_eq!(again.key(), before_key, "{case}: order and repeats");
                // One more voice changes it, on a presented row or not.
                let a = rows[idx].as_ref().expect("a row statement");
                assert!(d.put_edition2_statement(a).await.expect("put"));
                ids.reverse();
                let after = RowSet::gather(d.as_ref(), &ids).await.expect("gather");
                assert_ne!(
                    before_key,
                    after.key(),
                    "{case}: a new voice changes the key"
                );
                assert!(
                    after.complete().is_ok()
                        == (after.not_presentable.is_empty() && after.lacks.is_empty())
                );
                if np {
                    assert!(after.rows.contains_key(&row), "{case}: presents");
                    checked_np += 1;
                }
                checked += 1;
            }
        }
        assert!(checked > 0, "no case has a row with two statements");
        assert!(checked_np > 0, "no not-presentable row was exercised");
    })
    .await;
}
