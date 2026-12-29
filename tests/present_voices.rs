//! A private room's key rows (a voice's key roster, scope `key`): KERNEL
//! ANSWERS section 25. The REAL signed wire statements of Kernel's five voices
//! cases (`voices_minted.json`, minted by Verify) are decoded, grouped into
//! rows, presented through `derive`, concluded by the crate's own
//! `seat::conclude` with the store's own cut and the law of persist's vendored tables
//! (`seat_law`), and the crate's `person_at` / `person_keys` must give the
//! answers Kernel's own set states (`kernel_voices_69bcd6a.json`).
//!
//! Pinned inputs (sha256):
//! - voices_minted.json
//!   25a01f334e6dc0740205bbbd54a8dfe284aee3b9da5a20709bfa485131a2c2fe
//! - voices_minted_pool_0.json
//!   ae438a9e479053063ba08f733f915254081647852508d72120fdcddc25ef1124
//! - kernel_voices_69bcd6a.json
//!   d073d26520599af7c89cb5ec5f1f504b6fe5bce28ab65c444435b1e13ed8a04e
//!
//! No check is written that refuses or drops a re-add of an ended room key, an
//! add under an agent's one-key voice, or a further key's own withdrawal
//! (RULED, 2026-11-30): those rows are presented plainly.

use ciris_persist::federation::edition2::door::{second_signer_roles, AdmittedRow};
use ciris_persist::federation::edition2::names::{names_of, RowId};
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::present::k5::layers::kept;
use ciris_persist::present::k5::seat::{conclude, person_at, person_keys, Obj, Seats};
use ciris_persist::present::seat::{derive, group_id_bytes, KeyRecordRole, PersistCut, SeatCtx};
use ciris_persist::present::tables::seat_law;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::{self, Value};
use serde_json::Value as J;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The store's own cut, with nothing beside the rows. (The crate's bare `SeatCut` reads
/// every room as locked: Kernel 0.13.)
fn cut() -> PersistCut<'static> {
    PersistCut {
        key_view: None,
        trust_root: None,
        links: None,
        held_records: &[],
        rosters: Default::default(),
    }
}

const POLICY: &str = include_str!("../src/federation/namespace/governance_policy.json");
const ACTS: &str = include_str!("../src/federation/namespace/governance_policy_acts.tsv");

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/kernel_cases")
}

fn read(name: &str, sha: &str) -> J {
    let p = dir().join(name);
    let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        sha,
        "{name}: pinned sha256"
    );
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex").try_into().expect("32 bytes")
}

/// Decode one statement as the store does (no door): the wire only.
fn decode_statement(bytes: &[u8]) -> AdmittedRow {
    let Value::Tag(18, inner) = cde::decode(bytes).expect("cose") else {
        panic!("not COSE_Sign1")
    };
    let parts = inner.as_array().expect("sign1 array");
    let protected = cde::decode(parts[0].as_bytes().expect("protected")).expect("protected");
    let payload = cde::decode(parts[2].as_bytes().expect("payload")).expect("payload");
    let claims = protected.get_int(15).expect("cwt claims");
    let text = |v: Option<&Value>| v.and_then(Value::as_text).expect("text").to_owned();
    let iss = text(claims.get_int(1));
    let author = payload
        .get_text("author")
        .and_then(Value::as_text)
        .map(str::to_owned);
    let role = match author.as_deref() {
        Some(a) if a != iss => second_signer_roles(bytes)
            .into_iter()
            .next()
            .map(|r| r.role),
        _ => None,
    };
    AdmittedRow {
        row_id: RowId::of_statement(bytes).expect("row id"),
        statement_id: statement_id_of(bytes).expect("statement id"),
        kid: protected
            .get_int(4)
            .and_then(Value::as_bytes)
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .expect("kid"),
        iss,
        sub: text(claims.get_int(2)),
        row_type: text(protected.get_int(-70001)),
        family: text(protected.get_int(-70002)),
        author,
        asserted_at_ms: payload
            .get_text("asserted_at")
            .and_then(Value::as_u64)
            .expect("asserted_at"),
        names: names_of(&payload).expect("refs"),
        payload,
        role,
        bytes: bytes.to_vec(),
    }
}

/// A further room key's own record: a room record authored by the voice, not
/// by the key it is of.
fn is_further_record(a: &AdmittedRow) -> bool {
    a.family == "key:record"
        && a.payload.get_text("room").is_some()
        && a.author.as_deref() != Some(a.sub.as_str())
}

struct World {
    rows: Vec<PRow>,
    by_label: BTreeMap<String, RowId>,
    key_ref: BTreeMap<String, String>,
}

/// The rows of one minted case, presented. The ctx of each row is what the
/// row gatherer supplies: it walks `refs.head` back to the founding record and
/// reads whether that record carries `room`.
fn world(case: &J, pools: &BTreeMap<String, String>, held_records: bool) -> World {
    let mut by_label: BTreeMap<String, RowId> = BTreeMap::new();
    let mut groups: Vec<(RowId, Vec<AdmittedRow>)> = Vec::new();
    for s in case["statements"].as_array().expect("statements") {
        let hexed = &pools[s["statement"].as_str().expect("pool key")];
        let a = decode_statement(&hex::decode(hexed).expect("hex"));
        assert_eq!(a.row_id.0, hex32(s["row_id_hex"].as_str().expect("row id")));
        assert_eq!(
            a.statement_id,
            hex32(s["statement_id_hex"].as_str().expect("sid"))
        );
        by_label.insert(s["of"].as_str().expect("of").to_owned(), a.row_id);
        match groups.iter_mut().find(|(id, _)| *id == a.row_id) {
            Some((_, v)) => v.push(a),
            None => groups.push((a.row_id, vec![a])),
        }
    }
    let key_ref: BTreeMap<String, String> = case["keys"]
        .as_object()
        .expect("keys")
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v["key_ref"].as_str().expect("key_ref").to_owned(),
            )
        })
        .collect();
    // ORDER of a further room key (section 25 item 2): its own `key:record`
    // (a room record authored by the voice, not by the key) is HELD, not
    // presented, until the add that seats it concludes.
    let rows: Vec<PRow> = groups
        .iter()
        .filter(|(_, v)| held_records || !is_further_record(&v[0]))
        .map(|(_, v)| {
            PRow::from_voices(v, &vec![None; v.len()]).unwrap_or_else(|e| {
                let d: Vec<String> = v
                    .iter()
                    .map(|a| {
                        format!(
                            "iss={} kid={} role={:?}",
                            a.iss,
                            hex::encode(&a.kid[..4]),
                            a.role
                        )
                    })
                    .collect();
                panic!(
                    "{} author={:?} sub={}: {e:?}: {d:?}",
                    v[0].family, v[0].author, v[0].sub
                )
            })
        })
        .collect();
    // The crate's graph WAITS on a row that names a row it does not hold, and
    // the occurrence names its held record (`refs.also.cites`): so a row
    // presented while a record is held must not name it. The row gatherer owns
    // that; here it is the one step that does (FINDING for the lead: neither
    // `PRow::from_voices` nor `derive` drops a held row's id from `names`).
    let held: BTreeSet<RowId> = groups
        .iter()
        .filter(|(_, v)| !held_records && is_further_record(&v[0]))
        .map(|(id, _)| *id)
        .collect();
    let rows: Vec<PRow> = rows
        .into_iter()
        .map(|mut r| {
            r.names.retain(|n| !held.contains(n));
            r.refs.retain(|n| !held.contains(&n.row));
            r
        })
        .collect();
    let by_id: BTreeMap<RowId, &PRow> = rows.iter().map(|r| (r.id, r)).collect();
    // Walk `refs.head` back to the founding record.
    let founding_of = |r: &PRow| -> RowId {
        let mut at = r;
        loop {
            let head = at.refs.iter().find(|n| n.role == "head").map(|n| n.row);
            match head.and_then(|h| by_id.get(&h)) {
                Some(next) => at = next,
                None => return at.id,
            }
        }
    };
    let has_room = |r: &PRow| {
        r.payload
            .as_ref()
            .and_then(|p| p.get_text("room"))
            .is_some()
    };
    // Kernel 0.6: a membership row names its room through the group id its
    // founding declares; resolve it as the seat lane does.
    let founding_of_gid: BTreeMap<RowId, RowId> = rows
        .iter()
        .filter(|r| r.family == "group:roster")
        .filter_map(|r| {
            let g = r.payload.as_ref()?.get_text("group")?.as_text()?;
            Some((group_id_bytes(g)?, r.id))
        })
        .collect();
    let resolve = |x: &RowId| founding_of_gid.get(x).copied();
    let rows = rows
        .iter()
        .map(|r| {
            let mut r = r.clone();
            let mut ctx = SeatCtx {
                resolve_group: Some(&resolve),
                ..Default::default()
            };
            if r.family.starts_with("identity:occurrence") {
                let f = by_id[&founding_of(&r)];
                ctx.self_roster_founding = Some(f.id);
                ctx.founding_carries_room = has_room(f);
                let add = r.family == "identity:occurrence";
                ctx.policy = Some(
                    if add {
                        "self_roster_add"
                    } else {
                        "self_roster_evict"
                    }
                    .into(),
                );
                ctx.counted = Some(
                    if ctx.founding_carries_room {
                        "key"
                    } else {
                        "self"
                    }
                    .into(),
                );
            } else if r.family.starts_with("membership:") {
                // A private-room resignation (section 30): a withdrawal of the
                // member's own acceptance; for a founding voice, of the
                // founding record: the room's roster the row names under
                // `refs.head`. The member is the payload's `member`, the
                // signer the kid.
                ctx.resignation_target = r.refs.iter().find(|n| n.role == "head").map(|n| n.row);
            } else if r.family == "key:record" {
                ctx.key_record_role = Some(if has_room(&r) {
                    // A room key's own first record is authored by that key;
                    // a further key's is authored by its voice.
                    if r.author.as_deref() == Some(r.sub.as_str()) {
                        KeyRecordRole::RoomFirst
                    } else {
                        KeyRecordRole::Registered
                    }
                } else {
                    KeyRecordRole::GenesisFirst
                });
            }
            derive(&mut r, &ctx).unwrap_or_else(|e| panic!("{}: {e:?}", r.family));
            r
        })
        .collect();
    World {
        rows,
        by_label,
        key_ref,
    }
}

#[test]
fn the_five_voices_cases_through_the_crate() {
    // Both ways: every record presented, and the further keys' records held.
    for held_records in [true, false] {
        five_voices(held_records);
    }
}

fn five_voices(with_further_records: bool) {
    let minted = read(
        "voices_minted.json",
        "25a01f334e6dc0740205bbbd54a8dfe284aee3b9da5a20709bfa485131a2c2fe",
    );
    let pool = read(
        "voices_minted_pool_0.json",
        "ae438a9e479053063ba08f733f915254081647852508d72120fdcddc25ef1124",
    );
    let kernel = read(
        "kernel_voices_69bcd6a.json",
        "d073d26520599af7c89cb5ec5f1f504b6fe5bce28ab65c444435b1e13ed8a04e",
    );
    let pools: BTreeMap<String, String> = pool
        .as_object()
        .expect("pool")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().expect("hex").to_owned()))
        .collect();
    let law = seat_law(POLICY, ACTS).expect("the vendored tables give the law");
    let mut asked = 0usize;
    for case in minted["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let w = world(case, &pools, with_further_records);
        let expect = kernel["cases"]
            .as_array()
            .expect("kernel cases")
            .iter()
            .find(|c| c["id"] == case["id"])
            .unwrap_or_else(|| panic!("{id}: not in Kernel's set"));
        let c = conclude(kept(&w.rows, |_| true), &law, &cut(), &|_| true, None);
        let key = |n: &str| w.key_ref[n].clone();
        for q in expect["questions"].as_array().expect("questions") {
            let subject = q["subject"]["key"].as_str().map(key).unwrap_or_default();
            let f = q["fn"].as_str().expect("fn");
            match f {
                "seat::person_at" => {
                    let at = w.by_label[q["args"]["at"]["label"].as_str().expect("at label")];
                    let i = c.g.idx(&at).unwrap_or_else(|| {
                        let r = w.rows.iter().find(|r| r.id == at);
                        let held: Vec<RowId> = w.rows.iter().map(|r| r.id).collect();
                        let missing: Vec<_> = r
                            .map(|r| r.names.iter().filter(|n| !held.contains(n)).collect())
                            .unwrap_or_default();
                        panic!("{id} (further records {with_further_records}): row asked at not held; presented={} names not held: {missing:?}", r.is_some())
                    });
                    let got = person_at(&c, i, &law, &cut(), &subject);
                    let want = q["expected"].as_str().map(|n| Obj::Key(key(n)));
                    assert_eq!(got, want, "{id}: person_at({})", q["subject"]["key"]);
                }
                "seat::person_keys" => {
                    let got = person_keys(&c, &law, &cut(), &subject);
                    let want: BTreeSet<String> = q["expected"]
                        .as_array()
                        .expect("expected keys")
                        .iter()
                        .map(|n| key(n.as_str().expect("key name")))
                        .collect();
                    assert_eq!(got, want, "{id}: person_keys({})", q["subject"]["key"]);
                }
                "seat::Seats::holders" => {
                    let spec = cut();
                    let seats = Seats::new(&c, &law, &spec, None);
                    let obj = Obj::Row(w.by_label[q["subject"]["obj"]["label"].as_str().unwrap()]);
                    let got = seats.holders(q["subject"]["scope"].as_str().unwrap(), &obj, None);
                    let want: BTreeSet<String> = q["expected"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|n| key(n.as_str().unwrap()))
                        .collect();
                    assert_eq!(got, want, "{id}: holders");
                }
                other => panic!("{id}: a question this test does not ask: {other}"),
            }
            asked += 1;
        }
    }
    assert_eq!(
        asked,
        3 + 1 + 1 + 1 + 4 + 3 + 2,
        "every question of the seven voices cases was asked"
    );
}

/// One case of the minted seats set (from the crate's `tests/vectors/seats.json`
/// at the 0.5.2 candidate), its rows presented through `derive`, concluded by
/// the crate, and EVERY question the case states asked of the crate with the
/// case's own expected answer.
///
/// The caller's inputs (`SeatCtx`) are the ones a gatherer supplies: the
/// agent's record is typed agent (`subject_is_agent`); a resignation's one
/// target is the member's acceptance of the stay at `refs.head`, and for a
/// founder the founding record (here the room's roster row `g`); a counted widening
/// states no policy member: `derive` sets `cosigned_act` (section 32).
fn run_seat_case(id: &str) {
    let minted = read(
        "seats_minted.json",
        "8430ed95e27f719cbf55879d38e3f5447a8548e414488322524e7a97a79621cf",
    );
    let mut pools: BTreeMap<String, String> = BTreeMap::new();
    for (n, sha) in [
        (
            "seats_minted_pool_0.json",
            "54430d45fbced699c5cc4a4e4b0d870ee397e7a9dd226ec489de90343e027995",
        ),
        (
            "seats_minted_pool_1.json",
            "a7ff308986575d5f252df2355021d332bef9851b9afb46ef8345d074aa644524",
        ),
        (
            "seats_minted_pool_2.json",
            "af9a67fd7167db76d01ac2ae2cf15fc504b0267023a873996c359e54e8b55724",
        ),
    ] {
        for (k, v) in read(n, sha).as_object().expect("pool") {
            pools.insert(k.clone(), v.as_str().expect("hex").to_owned());
        }
    }
    let case = minted["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == id)
        .expect("the case");
    let mut by_label: BTreeMap<String, RowId> = BTreeMap::new();
    let mut groups: Vec<(RowId, Vec<AdmittedRow>)> = Vec::new();
    for s in case["statements"].as_array().expect("statements") {
        let a = decode_statement(&hex::decode(&pools[s["statement"].as_str().unwrap()]).unwrap());
        by_label.insert(s["of"].as_str().unwrap().to_owned(), a.row_id);
        match groups.iter_mut().find(|(id, _)| *id == a.row_id) {
            Some((_, v)) => v.push(a),
            None => groups.push((a.row_id, vec![a])),
        }
    }
    let key = |n: &str| {
        case["keys"][n]["key_ref"]
            .as_str()
            .expect("key_ref")
            .to_owned()
    };
    let rows: Vec<PRow> = groups
        .iter()
        .map(|(_, v)| PRow::from_voices(v, &vec![None; v.len()]).expect("from_voices"))
        .collect();
    let g = by_label["g"];
    let gid = group_id_bytes(case["groups"]["g"].as_str().expect("group id")).expect("group id");
    let resolve = |x: &RowId| (*x == gid).then_some(g);
    // The agents of the case: keys typed agent.
    let agents: BTreeSet<String> = rows
        .iter()
        .filter(|r| r.family == "key:record")
        .filter(|r| {
            r.payload
                .as_ref()
                .and_then(|p| p.get_text("identity_type"))
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|t| t.as_text() == Some("agent")))
        })
        .map(|r| r.sub.clone())
        .collect();
    let presented: Vec<PRow> = rows
        .into_iter()
        .map(|mut r| {
            let mut ctx = SeatCtx {
                resolve_group: Some(&resolve),
                ..Default::default()
            };
            if r.family == "key:record" {
                ctx.key_record_role = Some(if agents.contains(&r.sub) {
                    KeyRecordRole::Registered
                } else {
                    KeyRecordRole::GenesisFirst
                });
            }
            if r.family.starts_with("membership:") {
                ctx.subject_is_agent = agents.contains(&r.sub) || agents.contains(&r.signer);
                // No policy: `derive` sets `cosigned_act` for a counted
                // widening (section 32).
                if r.payload
                    .as_ref()
                    .and_then(|p| p.get_text("dimension"))
                    .and_then(Value::as_text)
                    .is_some_and(|d| d.starts_with("membership:resignation"))
                {
                    ctx.resignation_target = Some(g);
                }
            }
            derive(&mut r, &ctx).expect("presentable");
            r
        })
        .collect();
    let law = seat_law(POLICY, ACTS).expect("law");
    let c = conclude(kept(&presented, |_| true), &law, &cut(), &|_| true, None);
    let spec = cut();
    let seats = Seats::new(&c, &law, &spec, None);
    let obj = |q: &J| Obj::Row(by_label[q["obj"]["label"].as_str().expect("obj label")]);
    let names = |v: &J| -> BTreeSet<String> {
        v.as_array()
            .expect("list")
            .iter()
            .map(|n| key(n.as_str().expect("name")))
            .collect()
    };
    for q in case["questions"].as_array().expect("questions") {
        let f = q["fn"].as_str().expect("fn");
        let sub = &q["subject"];
        let what = format!("{id}: {f} {sub}");
        match f {
            "layers::conclude" => {
                let at = by_label[sub["label"].as_str().expect("label")];
                assert_eq!(
                    c.concluded_id(&at),
                    q["expected"].as_bool().unwrap(),
                    "{what}"
                );
            }
            "seat::Seats::holders" => {
                let got = seats.holders(sub["scope"].as_str().unwrap(), &obj(sub), None);
                assert_eq!(got, names(&q["expected"]), "{what}");
            }
            "seat::Seats::roster" => {
                assert_eq!(seats.roster(&obj(sub)), names(&q["expected"]), "{what}");
            }
            "seat::Seats::stands" => {
                let got = seats.stands(
                    &key(sub["key"].as_str().unwrap()),
                    sub["scope"].as_str().unwrap(),
                    &obj(sub),
                    None,
                );
                assert_eq!(got, q["expected"].as_bool().unwrap(), "{what}");
            }
            other => panic!("{id}: a question this test does not ask: {other}"),
        }
    }
}

/// `seat.agent.seated_no_member`: the agent AG's consent is its acceptance
/// `acc.ag`, which must state scope `agent` (the offer's); the crate's answer
/// is the roster [AG, p1, p2], AG standing in `agent` and not in `member`.
#[test]
fn an_agents_acceptance_seats_it_in_scope_agent() {
    run_seat_case("seat.agent.seated_no_member");
}

/// A resignation is ONE row (section 31 item 4): the leaver is out of the base
/// and the one who left stands no more; a member re-admitted after it stands.
#[test]
fn a_resignation_is_one_row_the_crates_answers() {
    run_seat_case("seat.readmit.leaver_out_of_base");
    run_seat_case("seat.readmit.voice");
}
