//! The route view (`present::route::PRoute`) against the crate's own route
//! fixtures: `route::in_force` over rows built through the presentation must
//! give the answers `models/causal_kernel/route_row.py` gave.
//!
//! ORACLE (CIRISKernel at rev bc59fff12c29e8b0e0ef2cf09381bac677851be2,
//! `crates/ciris-kernel/tests/route.rs` and its fixtures, copied unchanged to
//! `tests/vectors/kernel_route/`):
//! - `route_row.json`        sha256 8a0bcd6db57bf94224b54491d323504b631942b1c82ad33fe11410139134e145
//!   (the case table: 39 cases, each in its listed orders)
//! - `route_row_worlds.json` sha256 8e32a1d07a8dde49e9dba3da3750c40fbe5236b95ea36175b57928f1f0e86e64
//!   (every history of up to three rows: 4650 worlds)
//!
//! The fixtures' rows are abstract (a letter id, a key name). Each is
//! constructed as a `PRow` field by field, with the wire members `route_of`
//! and `route_change` read (an occurrence payload, `refs`, voices), and read
//! back through `PRoute`; the four replayed tests mirror the crate's
//! `case_table`, `histories`, `a_pinned_seat_and_an_ended_key` and
//! `a_past_that_cannot_tell`.

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::route::{in_force, Answer, KeyState, Kind, Pin, RouteRow};
use ciris_persist::present::route::PRoute;
use ciris_persist::present::{Id, PRow, PVoice};
use ciris_verify_core::cde::Value;
use serde_json::Value as J;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const NOW: i64 = 3_000;

fn fixture(name: &str, sha: &str) -> J {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/kernel_route")
        .join(name);
    let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    assert_eq!(
        hex::encode(Sha256::digest(&b)),
        sha,
        "{name} is the cited file"
    );
    serde_json::from_slice(&b).unwrap()
}

fn rid(s: &str) -> Id {
    RowId(Sha256::digest(s.as_bytes()).into())
}
fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}
fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}
fn strs(j: &J) -> Vec<String> {
    j.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}
fn opt(j: &J) -> Option<String> {
    j.as_str().map(str::to_owned)
}

const HEAD: &str = "the-head";

/// One fixture row as a `PRow`, built field by field.
fn prow(j: &J) -> PRow {
    let id = j["id"].as_str().unwrap();
    let kind = j["kind"].as_str().unwrap();
    let of = opt(&j["of"]);
    let target = opt(&j["target"]);
    let names = strs(&j["names"]);
    let expired = j["expired"].as_bool().unwrap();

    let mut refs: Vec<Name> = Vec::new();
    if matches!(kind, "route" | "supersedes") {
        refs.push(Name {
            role: "head".into(),
            row: rid(HEAD),
        });
    }
    if let Some(tg) = &target {
        refs.push(Name {
            role: "target".into(),
            row: rid(tg),
        });
    }
    for n in &names {
        if target.as_deref() != Some(n.as_str()) {
            refs.push(Name {
                role: "also:names".into(),
                row: rid(n),
            });
        }
    }
    let mut ids: Vec<Id> = Vec::new();
    for r in &refs {
        if !ids.contains(&r.row) {
            ids.push(r.row);
        }
    }

    let (row_type, sub, payload) = match kind {
        "route" | "supersedes" => {
            let node = of.clone().expect("a binding has a key it binds");
            let mut p = vec![
                ("asserted_at", Value::Uint(1_000)),
                ("author", t("AUTH")),
                ("identity_key_id", t("AUTH")),
                ("occurrence_key_id", t(&node)),
                ("device_class", t("server")),
                (
                    "transport_destination",
                    map(vec![
                        ("reticulum_x25519_pubkey", Value::Bytes(vec![1; 32])),
                        ("reticulum_ed25519_pubkey", Value::Bytes(vec![2; 32])),
                        ("app_name", t("ciris")),
                        ("aspects", Value::Array(vec![t("mesh")])),
                        ("destination_hash", Value::Bytes(vec![3; 16])),
                    ]),
                ),
            ];
            if expired {
                p.push(("valid_until", Value::Uint(2_000)));
            }
            (
                if kind == "route" {
                    "scores"
                } else {
                    "supersedes"
                },
                node,
                map(p),
            )
        }
        "withdraws" => (
            "withdraws",
            "N".to_owned(),
            map(vec![
                ("asserted_at", Value::Uint(1_000)),
                ("author", t("AUTH")),
            ]),
        ),
        // An occurrence row that carries no route.
        "other" => (
            "scores",
            "N".to_owned(),
            map(vec![
                ("asserted_at", Value::Uint(1_000)),
                ("author", t("AUTH")),
                ("identity_key_id", t("AUTH")),
                ("occurrence_key_id", t("N")),
                ("device_class", t("server")),
            ]),
        ),
        k => panic!("kind {k}"),
    };
    let voices: Vec<PVoice> = strs(&j["voices"])
        .iter()
        .enumerate()
        .map(|(i, k)| PVoice {
            statement_id: Sha256::digest(format!("{id}/{i}").as_bytes()).into(),
            key: k.clone(),
            iss: "AUTH".into(),
            iat: None,
            first_held_us: None,
        })
        .collect();
    PRow {
        id: rid(id),
        signer: j["signer"].as_str().unwrap().to_owned(),
        names: ids,
        refs,
        row_type: row_type.to_owned(),
        family: "identity:occurrence".to_owned(),
        sub,
        author: Some("AUTH".into()),
        asserted_at_ms: 1_000,
        payload: Some(payload),
        voices,
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }
}

fn route_rows(rows: &J) -> Vec<(String, PRoute)> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|j| {
            let p = PRoute::new(prow(j), NOW, j["concludes"].as_bool().unwrap())
                .unwrap_or_else(|e| panic!("{j}: {e}"));
            (j["id"].as_str().unwrap().to_owned(), p)
        })
        .collect()
}

/// The causal past by what the held rows name; `hidden` is a row the caller
/// does not hold, and a walk that reaches it cannot tell.
fn in_past(by: &BTreeMap<Id, &PRoute>, hidden: Option<Id>, a: &Id, b: &Id) -> Result<bool, Id> {
    let (mut todo, mut seen, mut need) = (vec![*b], BTreeSet::new(), None);
    while let Some(x) = todo.pop() {
        if Some(x) == hidden {
            need = Some(x);
            continue;
        }
        let Some(r) = by.get(&x) else { continue };
        for n in r.names() {
            if n == a {
                return Ok(true);
            }
            if seen.insert(*n) {
                todo.push(*n);
            }
        }
    }
    need.map_or(Ok(false), Err)
}

fn run(rows: &[&PRoute], key: KeyState, pinned: Option<&Id>, hidden: Option<Id>) -> Answer<Id> {
    let by: BTreeMap<Id, &PRoute> = rows.iter().map(|r| (*r.id(), *r)).collect();
    in_force(
        rows,
        &"N".to_owned(),
        key,
        pinned.map(Pin::Cited),
        &|a: &Id, b: &Id| in_past(&by, hidden, a, b),
    )
}

fn want(j: &J) -> Answer<Id> {
    let ids: Vec<Id> = strs(&j["ids"]).iter().map(|s| rid(s)).collect();
    match j["kind"].as_str().unwrap() {
        "in_force" => Answer::InForce(ids[0]),
        "pinned" => Answer::Pinned(ids[0]),
        "undecided" => Answer::Undecided(ids[0]),
        "contested" => Answer::Contested(ids.into_iter().collect()),
        "none" => Answer::None,
        k => panic!("kind {k}"),
    }
}

fn state(s: &str) -> KeyState {
    match s {
        "live" => KeyState::Live,
        "lapsed" => KeyState::Lapsed,
        "revoked" => KeyState::Revoked,
        k => panic!("key state {k}"),
    }
}

const CASES: &str = "8a0bcd6db57bf94224b54491d323504b631942b1c82ad33fe11410139134e145";
const WORLDS: &str = "8e32a1d07a8dde49e9dba3da3750c40fbe5236b95ea36175b57928f1f0e86e64";

#[test]
fn case_table() {
    let fx = fixture("route_row.json", CASES);
    let mut n = 0;
    for c in fx["cases"].as_array().unwrap() {
        assert_eq!(c["key"], "N");
        let rows = route_rows(&c["rows"]);
        let by: BTreeMap<&str, &PRoute> = rows.iter().map(|(i, r)| (i.as_str(), r)).collect();
        let key = state(c["key_state"].as_str().unwrap());
        let pinned = opt(&c["pinned"]).map(|p| rid(&p));
        let w = want(&c["answer"]);
        let mut lists: Vec<Vec<&PRoute>> = vec![
            rows.iter().map(|(_, r)| r).collect(),
            rows.iter().rev().map(|(_, r)| r).collect(),
        ];
        for o in c["orders"].as_array().unwrap() {
            lists.push(strs(o).iter().map(|i| by[i.as_str()]).collect());
        }
        for list in lists {
            n += 1;
            assert_eq!(
                run(&list, key, pinned.as_ref(), None),
                w,
                "case {}",
                c["name"]
            );
        }
    }
    assert!(n >= 39);
}

#[test]
fn histories() {
    let fx = fixture("route_row_worlds.json", WORLDS);
    let mut n = 0;
    for w in fx["worlds"].as_array().unwrap() {
        let rows = route_rows(&w["rows"]);
        let e = want(&w["answer"]);
        let fwd: Vec<&PRoute> = rows.iter().map(|(_, r)| r).collect();
        let rev: Vec<&PRoute> = rows.iter().rev().map(|(_, r)| r).collect();
        for list in [fwd, rev] {
            n += 1;
            assert_eq!(run(&list, KeyState::Live, None, None), e, "{}", w["rows"]);
        }
    }
    assert_eq!(n, 2 * 4650);
}

#[test]
fn a_pinned_seat_and_an_ended_key() {
    let fx = fixture("route_row_worlds.json", WORLDS);
    for w in fx["worlds"].as_array().unwrap() {
        let rows = route_rows(&w["rows"]);
        let list: Vec<&PRoute> = rows.iter().map(|(_, r)| r).collect();
        for st in [KeyState::Lapsed, KeyState::Revoked] {
            assert_eq!(run(&list, st, None, None), Answer::None);
        }
        for (id, p) in rows
            .iter()
            .filter(|(_, r)| matches!(r.kind(), Kind::Route | Kind::Supersedes(_)))
        {
            let binds =
                p.voices().iter().any(|k| k == "N") && p.of().map(String::as_str) == Some("N");
            for st in [KeyState::Live, KeyState::Lapsed, KeyState::Revoked] {
                let got = run(&list, st, Some(&rid(id)), None);
                let e = if binds && st != KeyState::Revoked {
                    Answer::Pinned(rid(id))
                } else {
                    Answer::None
                };
                assert_eq!(got, e, "pinned {id} under {st:?}");
            }
        }
        assert_eq!(
            run(&list, KeyState::Live, Some(&rid("Z")), None),
            Answer::Undecided(rid("Z"))
        );
    }
}

#[test]
fn a_past_that_cannot_tell() {
    let fx = fixture("route_row_worlds.json", WORLDS);
    let mut undecided = 0;
    for w in fx["worlds"].as_array().unwrap() {
        let rows = route_rows(&w["rows"]);
        for (h, _) in &rows {
            let held: Vec<&PRoute> = rows
                .iter()
                .filter(|(i, _)| i != h)
                .map(|(_, r)| r)
                .collect();
            let dark = run(&held, KeyState::Live, None, Some(rid(h)));
            let plain = run(&held, KeyState::Live, None, None);
            if dark == Answer::Undecided(rid(h)) {
                undecided += 1;
            } else {
                assert_eq!(dark, plain, "without {h}");
            }
        }
    }
    assert!(undecided > 0, "no history was undecided");
}

// ---- the accessors, one row at a time ---------------------------------------

fn case_rows(name: &str) -> Vec<(String, PRoute)> {
    let fx = fixture("route_row.json", CASES);
    let c = fx["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap();
    route_rows(&c["rows"])
}

#[test]
fn accessors_read_the_wire_members() {
    // Row A is a plain route, row B a supersession of it cosigned by the node.
    let rows = case_rows("cosigned_by_the_node");
    for (id, r) in &rows {
        assert_eq!(r.of().map(String::as_str), Some("N"), "row {id}");
        assert!(r.voices().iter().any(|k| k == "N"), "row {id}");
        assert!(!r.expired(), "row {id}");
    }
    let a = &rows.iter().find(|(i, _)| i == "A").unwrap().1;
    assert!(
        matches!(a.kind(), Kind::Route),
        "A: {:?}, type {}, family {}, route {}",
        a.kind(),
        a.row().row_type,
        a.row().family,
        a.route().is_some()
    );
    let b = &rows.iter().find(|(i, _)| i == "B").unwrap().1;
    assert!(
        matches!(b.kind(), Kind::Supersedes(t) if *t == rid("A")),
        "B: {:?}",
        b.kind()
    );
    assert_eq!(b.voices().len(), 2);
    let rows = case_rows("rotation");
    let b = &rows.iter().find(|(i, _)| i == "B").unwrap().1;
    assert!(matches!(b.kind(), Kind::Supersedes(t) if *t == rid("A")));
    assert!(b.names().contains(&rid("A")));
    let rows = case_rows("withdrawn_only");
    let d = &rows.iter().find(|(i, _)| i == "D").unwrap().1;
    assert!(matches!(d.kind(), Kind::Withdraws(t) if *t == rid("A")));
    assert!(d.of().is_none());
    let rows = case_rows("expired_alone");
    assert!(rows.iter().any(|(_, r)| r.expired()));
}
