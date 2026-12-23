//! Lane ROUTE: `ask::route`, a node's route read off one presented row, and
//! the first-contact order. Rows are built by hand to the Constitution's
//! `v1.0-rc23-pre2` CDDL (`identity-occurrence`, `transport-destination`).

use ciris_persist::ask::route::{
    first_contact_order, route_change, route_of, DialHint, FirstContactError, RouteChange,
    RouteError,
};
use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::{Id, PRow, PVoice};
use ciris_verify_core::cde::Value;

const NODE: &str = "urn:ietf:params:oauth:ckt:sha-256:node";
const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";

fn id(n: u8) -> Id {
    RowId([n; 32])
}
fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}
fn bytes(n: usize) -> Value {
    Value::Bytes(vec![7; n])
}
fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

type Members = Vec<(&'static str, Value)>;

fn put(mut m: Members, k: &'static str, v: Value) -> Members {
    m.retain(|(n, _)| *n != k);
    m.push((k, v));
    m
}
fn drop_member(mut m: Members, k: &str) -> Members {
    m.retain(|(n, _)| *n != k);
    m
}
fn as_map(m: Members) -> Value {
    map(m)
}

fn td_members() -> Members {
    vec![
        ("reticulum_x25519_pubkey", bytes(32)),
        ("reticulum_ed25519_pubkey", bytes(32)),
        ("app_name", t("ciris")),
        ("aspects", Value::Array(vec![t("mesh"), t("node")])),
        ("destination_hash", bytes(16)),
    ]
}

/// The payload members of an occurrence row that carries a route.
fn payload_members(td: Members) -> Members {
    vec![
        ("author", t(IDENT)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(NODE)),
        ("device_class", t("server")),
        ("transport_destination", as_map(td)),
        ("asserted_at", Value::Uint(1_000)),
    ]
}

fn voice(n: u8, key: &str) -> PVoice {
    PVoice {
        statement_id: [n; 32],
        key: key.to_owned(),
        iss: IDENT.to_owned(),
        iat: None,
        first_held_us: None,
    }
}

fn row(
    n: u8,
    row_type: &str,
    family: &str,
    refs: &[(&str, u8)],
    payload: Option<Value>,
    voices: Vec<PVoice>,
    at: i64,
) -> PRow {
    let refs: Vec<Name> = refs
        .iter()
        .map(|(r, k)| Name {
            role: (*r).to_owned(),
            row: id(*k),
        })
        .collect();
    let mut names: Vec<Id> = Vec::new();
    for r in &refs {
        if !names.contains(&r.row) {
            names.push(r.row);
        }
    }
    PRow {
        id: id(n),
        signer: NODE.to_owned(),
        names,
        refs,
        row_type: row_type.to_owned(),
        family: family.to_owned(),
        sub: NODE.to_owned(),
        author: Some(IDENT.to_owned()),
        asserted_at_ms: at,
        payload,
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

fn occ_with(payload: Members) -> PRow {
    row(
        50,
        "scores",
        "identity:occurrence",
        &[("head", 1)],
        Some(as_map(payload)),
        vec![voice(0xA1, IDENT), voice(0xA2, NODE)],
        1_000,
    )
}

fn occ_td(td: Members) -> PRow {
    occ_with(payload_members(td))
}

#[test]
fn a_full_route_decodes() {
    let p = put(
        put(
            payload_members(td_members()),
            "transit_xwing_pubkey",
            bytes(1216),
        ),
        "onion_hop_xwing_pubkey",
        bytes(1216),
    );
    let p = put(
        p,
        "dial_hints",
        Value::Array(vec![
            Value::Array(vec![Value::Uint(1), bytes(4)]),
            Value::Array(vec![Value::Uint(255), bytes(0)]),
        ]),
    );
    let p = put(p, "valid_until", Value::Uint(9_000));
    let r = route_of(&occ_with(p)).unwrap().unwrap();
    assert_eq!(r.node_key, NODE);
    assert_eq!(r.identity, IDENT);
    assert_eq!(r.device_class, "server");
    assert_eq!(r.reticulum_x25519_pubkey, [7; 32]);
    assert_eq!(r.reticulum_ed25519_pubkey, [7; 32]);
    assert_eq!(r.destination_hash, [7; 16]);
    assert_eq!(r.app_name, "ciris");
    assert_eq!(r.aspects, vec!["mesh".to_owned(), "node".to_owned()]);
    assert_eq!(r.transit_xwing_pubkey.as_deref(), Some(&[7u8; 1216]));
    assert_eq!(r.onion_hop_xwing_pubkey.as_deref(), Some(&[7u8; 1216]));
    assert!(!r.onion_relay_opt_out);
    assert_eq!(
        r.dial_hints,
        Some(vec![
            DialHint {
                kind: 1,
                body: vec![7; 4]
            },
            DialHint {
                kind: 255,
                body: vec![]
            },
        ])
    );
    assert_eq!(r.head, id(1));
    assert_eq!(r.row_id, id(50));
    assert_eq!(r.statements.len(), 2);
    assert_eq!(r.statements[0].statement_id, [0xA1; 32]);
    assert_eq!(r.statements[1].key, NODE);
    assert_eq!(r.asserted_at_ms, 1_000);
    assert_eq!(r.valid_until_ms, Some(9_000));
}

#[test]
fn absent_optional_members_are_none_not_defaults() {
    let r = route_of(&occ_td(td_members())).unwrap().unwrap();
    assert!(r.transit_xwing_pubkey.is_none());
    assert!(r.onion_hop_xwing_pubkey.is_none());
    assert!(!r.onion_relay_opt_out);
    assert!(r.dial_hints.is_none());
    assert!(r.valid_until_ms.is_none());
}

#[test]
fn an_occurrence_without_a_route_is_none() {
    let p = drop_member(payload_members(td_members()), "transport_destination");
    assert_eq!(route_of(&occ_with(p)), Ok(None));
}

#[test]
fn another_family_or_a_withdraws_is_none() {
    let mut r = occ_td(td_members());
    r.family = "key:record".to_owned();
    assert_eq!(route_of(&r), Ok(None));
    let mut w = occ_td(td_members());
    w.row_type = "withdraws".to_owned();
    assert_eq!(route_of(&w), Ok(None));
}

#[test]
fn a_supersedes_row_carrying_a_route_reads_as_a_route() {
    let mut r = occ_td(td_members());
    r.row_type = "supersedes".to_owned();
    assert!(route_of(&r).unwrap().is_some());
}

fn expect_len(td: Members, member: &'static str, want: usize, got: usize) {
    assert_eq!(
        route_of(&occ_td(td)),
        Err(RouteError::WrongLength { member, want, got }),
        "{member} of {got}"
    );
}

#[test]
fn reticulum_keys_one_byte_off_are_errors() {
    for m in ["reticulum_x25519_pubkey", "reticulum_ed25519_pubkey"] {
        expect_len(put(td_members(), m, bytes(31)), m, 32, 31);
        expect_len(put(td_members(), m, bytes(33)), m, 32, 33);
    }
}

#[test]
fn destination_hash_one_byte_off_is_an_error() {
    expect_len(
        put(td_members(), "destination_hash", bytes(15)),
        "destination_hash",
        16,
        15,
    );
    expect_len(
        put(td_members(), "destination_hash", bytes(17)),
        "destination_hash",
        16,
        17,
    );
}

#[test]
fn transit_key_one_byte_off_is_an_error() {
    for n in [1215usize, 1217] {
        let p = put(
            payload_members(td_members()),
            "transit_xwing_pubkey",
            bytes(n),
        );
        assert_eq!(
            route_of(&occ_with(p)),
            Err(RouteError::WrongLength {
                member: "transit_xwing_pubkey",
                want: 1216,
                got: n
            })
        );
    }
}

#[test]
fn hop_key_one_byte_off_fails_closed_but_the_route_is_returned() {
    for n in [1215usize, 1217] {
        let p = put(
            payload_members(td_members()),
            "onion_hop_xwing_pubkey",
            bytes(n),
        );
        let r = route_of(&occ_with(p)).unwrap().unwrap();
        assert!(r.onion_hop_xwing_pubkey.is_none());
        assert!(r.onion_relay_opt_out && r.onion_relay_malformed);
        assert!(!r.hop_key_ignored_under_opt_out);
        assert_eq!(r.reticulum_x25519_pubkey, [7; 32]);
    }
}

#[test]
fn a_missing_inner_member_is_an_error() {
    for m in [
        "reticulum_x25519_pubkey",
        "reticulum_ed25519_pubkey",
        "app_name",
        "aspects",
        "destination_hash",
    ] {
        let got = route_of(&occ_td(drop_member(td_members(), m)));
        assert!(
            matches!(got, Err(RouteError::Missing(x)) if x == m),
            "{m}: {got:?}"
        );
    }
}

#[test]
fn ill_typed_and_unknown_inner_members_are_errors() {
    assert_eq!(
        route_of(&occ_td(put(td_members(), "app_name", bytes(3)))),
        Err(RouteError::WrongType("app_name"))
    );
    assert_eq!(
        route_of(&occ_td(put(
            td_members(),
            "aspects",
            Value::Array(vec![bytes(1)])
        ))),
        Err(RouteError::WrongType("aspects"))
    );
    assert_eq!(
        route_of(&occ_td(put(td_members(), "extra", t("x")))),
        Err(RouteError::UnknownMember("extra".to_owned()))
    );
    let p = put(
        payload_members(td_members()),
        "transport_destination",
        t("no"),
    );
    assert_eq!(
        route_of(&occ_with(p)),
        Err(RouteError::WrongType("transport_destination"))
    );
}

#[test]
fn an_empty_aspects_sequence_is_legal() {
    let r = route_of(&occ_td(put(td_members(), "aspects", Value::Array(vec![]))))
        .unwrap()
        .unwrap();
    assert!(r.aspects.is_empty());
}

#[test]
fn the_opt_out_is_exactly_one_form() {
    let with = |v: Value| {
        route_of(&occ_with(put(
            payload_members(td_members()),
            "onion_relay",
            v,
        )))
        .unwrap()
        .unwrap()
    };
    let r = with(map(vec![("opt_out", Value::Bool(true))]));
    assert!(r.onion_relay_opt_out && !r.onion_relay_malformed);
    for bad in [
        map(vec![("opt_out", Value::Bool(false))]),
        map(vec![]),
        map(vec![
            ("opt_out", Value::Bool(true)),
            ("x", Value::Bool(true)),
        ]),
        map(vec![("out", Value::Bool(true))]),
        Value::Bool(true),
        t("opt_out"),
    ] {
        let r = with(bad);
        assert!(r.onion_relay_malformed, "fails closed");
        assert!(r.onion_relay_opt_out);
        assert!(r.onion_hop_xwing_pubkey.is_none());
        assert_eq!(r.destination_hash, [7; 16], "still reachable");
    }
}

#[test]
fn an_opt_out_beside_a_hop_key_withdraws_the_key_and_stays_readable() {
    let p = put(
        put(
            put(
                payload_members(td_members()),
                "onion_relay",
                map(vec![("opt_out", Value::Bool(true))]),
            ),
            "onion_hop_xwing_pubkey",
            bytes(1216),
        ),
        "transit_xwing_pubkey",
        bytes(1216),
    );
    let r = route_of(&occ_with(p)).unwrap().unwrap();
    assert!(r.onion_relay_opt_out);
    assert!(r.onion_hop_xwing_pubkey.is_none());
    assert!(r.hop_key_ignored_under_opt_out);
    assert!(!r.onion_relay_malformed);
    assert!(r.transit_xwing_pubkey.is_some());
}

#[test]
fn dial_hints_are_one_to_eight_typed_pairs() {
    let hint = || Value::Array(vec![Value::Uint(2), bytes(3)]);
    let with = |v: Value| {
        route_of(&occ_with(put(
            payload_members(td_members()),
            "dial_hints",
            v,
        )))
    };
    assert!(
        !with(Value::Array(vec![hint(); 8]))
            .unwrap()
            .unwrap()
            .dial_hints_malformed
    );
    for bad in [
        Value::Array(vec![]),
        Value::Array(vec![hint(); 9]),
        Value::Array(vec![Value::Array(vec![Value::Uint(256), bytes(1)])]),
        Value::Array(vec![Value::Array(vec![Value::Uint(1), bytes(256)])]),
        Value::Array(vec![Value::Array(vec![Value::Uint(1)])]),
        Value::Array(vec![t("x")]),
    ] {
        let r = with(bad).unwrap().unwrap();
        assert!(r.dial_hints.is_none() && r.dial_hints_malformed);
        assert_eq!(r.destination_hash, [7; 16], "still reachable");
    }
    let r = with(t("x")).unwrap().unwrap();
    assert!(r.dial_hints.is_none() && r.dial_hints_malformed);
}

#[test]
fn identity_class_head_and_instants_are_checked() {
    let p = put(payload_members(td_members()), "device_class", t("toaster"));
    assert_eq!(
        route_of(&occ_with(p)),
        Err(RouteError::BadDeviceClass("toaster".to_owned()))
    );
    let p = drop_member(payload_members(td_members()), "device_class");
    assert_eq!(
        route_of(&occ_with(p)),
        Err(RouteError::Missing("device_class"))
    );
    let p = put(
        payload_members(td_members()),
        "occurrence_key_id",
        t("urn:other"),
    );
    assert_eq!(route_of(&occ_with(p)), Err(RouteError::KeyIsNotSub));
    let p = put(
        payload_members(td_members()),
        "valid_until",
        Value::Uint(1_000),
    );
    assert_eq!(route_of(&occ_with(p)), Err(RouteError::ValidUntilNotLater));
    let mut r = occ_td(td_members());
    r.refs.clear();
    r.names.clear();
    assert_eq!(route_of(&r), Err(RouteError::HeadCount(0)));
}

#[test]
fn route_change_recognises_publish_supersede_and_withdraw() {
    let published = occ_td(td_members());
    assert_eq!(
        route_change(&published),
        Some(RouteChange::Published {
            node_key: NODE.to_owned()
        })
    );
    let mut sup = occ_td(td_members());
    sup.row_type = "supersedes".to_owned();
    sup.refs.push(Name {
        role: "target".to_owned(),
        row: id(40),
    });
    assert_eq!(
        route_change(&sup),
        Some(RouteChange::Superseded {
            node_key: NODE.to_owned(),
            previous: id(40)
        })
    );
    let wd = row(
        60,
        "withdraws",
        "identity:occurrence",
        &[("target", 50)],
        None,
        vec![voice(0xB1, NODE)],
        2_000,
    );
    assert_eq!(
        route_change(&wd),
        Some(RouteChange::Withdrawn {
            node_key: NODE.to_owned(),
            target: id(50)
        })
    );
}

#[test]
fn route_change_is_none_where_it_is_not_a_route_change() {
    let none = drop_member(payload_members(td_members()), "transport_destination");
    assert_eq!(route_change(&occ_with(none)), None);
    let mut other = occ_td(td_members());
    other.family = "key:record".to_owned();
    assert_eq!(route_change(&other), None);
    let mut sup = occ_td(td_members());
    sup.row_type = "supersedes".to_owned();
    assert_eq!(route_change(&sup), None, "no refs.target");
    let mut rec = occ_td(td_members());
    rec.row_type = "recants".to_owned();
    assert_eq!(route_change(&rec), None);
    let wd = row(
        60,
        "withdraws",
        "key:record",
        &[("target", 50)],
        None,
        vec![],
        2,
    );
    assert_eq!(route_change(&wd), None);
}

// ---- first contact ----------------------------------------------------

fn rec(n: u8, refs: &[(&str, u8)], at: i64) -> PRow {
    row(
        n,
        "scores",
        "key:record",
        refs,
        None,
        vec![voice(n, IDENT)],
        at,
    )
}
fn occ_row(n: u8, refs: &[(&str, u8)], at: i64) -> PRow {
    row(
        n,
        "scores",
        "identity:occurrence",
        refs,
        None,
        vec![voice(0xA1, IDENT), voice(0xA2, NODE)],
        at,
    )
}

#[test]
fn unowned_node_sends_the_record_then_both_occurrence_statements() {
    let genesis = rec(1, &[], 10);
    let occ = occ_row(50, &[("head", 1)], 20);
    let got = first_contact_order(&[occ, genesis], &id(50)).unwrap();
    assert_eq!(got, vec![[1; 32], [0xA1; 32], [0xA2; 32]]);
}

#[test]
fn owned_node_sends_identity_record_node_record_then_occurrence() {
    let identity = rec(1, &[], 10);
    let node = rec(2, &[("also:cites", 1)], 12);
    let bind = rec(3, &[("head", 1)], 15);
    let occ = occ_row(50, &[("head", 3), ("also:cites", 2)], 20);
    let got = first_contact_order(&[occ, bind, node, identity], &id(50)).unwrap();
    assert_eq!(got, vec![[1; 32], [2; 32], [3; 32], [0xA1; 32], [0xA2; 32]]);
}

#[test]
fn a_row_goes_after_what_it_names_even_against_asserted_at() {
    let late = rec(1, &[], 900);
    let early = rec(2, &[("head", 1)], 5);
    let occ = occ_row(50, &[("head", 2)], 1_000);
    let got = first_contact_order(&[early, occ, late], &id(50)).unwrap();
    assert_eq!(got, vec![[1; 32], [2; 32], [0xA1; 32], [0xA2; 32]]);
}

#[test]
fn a_missing_row_is_named() {
    let genesis = rec(1, &[], 10);
    let occ = occ_row(50, &[("head", 9)], 20);
    assert_eq!(
        first_contact_order(&[genesis, occ], &id(50)),
        Err(FirstContactError::Missing {
            row: id(50),
            missing: id(9)
        })
    );
    assert_eq!(
        first_contact_order(&[rec(1, &[], 1)], &id(50)),
        Err(FirstContactError::OccurrenceNotGiven(id(50)))
    );
    let mid = rec(2, &[("head", 8)], 5);
    assert_eq!(
        first_contact_order(&[mid, occ_row(50, &[("head", 2)], 20)], &id(50)),
        Err(FirstContactError::Missing {
            row: id(2),
            missing: id(8)
        })
    );
}

#[test]
fn the_order_does_not_depend_on_how_the_rows_are_listed() {
    let mk = || {
        vec![
            rec(1, &[], 10),
            rec(2, &[("head", 1)], 11),
            rec(3, &[("head", 1)], 11),
            rec(4, &[("head", 2), ("also:cites", 3)], 30),
            occ_row(50, &[("head", 4)], 40),
        ]
    };
    let base = first_contact_order(&mk(), &id(50)).unwrap();
    let mut rev = mk();
    rev.reverse();
    assert_eq!(first_contact_order(&rev, &id(50)).unwrap(), base);
    let mut rot = mk();
    rot.rotate_left(2);
    assert_eq!(first_contact_order(&rot, &id(50)).unwrap(), base);
    assert_eq!(base.last(), Some(&[0xA2; 32]));
    assert_eq!(&base[..3], &[[1; 32], [2; 32], [3; 32]]);
}

#[test]
fn a_lone_occurrence_statement_cycles_and_duplicates_are_errors() {
    let mut one = occ_row(50, &[("head", 1)], 20);
    one.voices.truncate(1);
    assert_eq!(
        first_contact_order(&[rec(1, &[], 1), one.clone()], &id(50)).unwrap(),
        vec![[1; 32], [0xA1; 32]],
        "one key, one statement serves both voices"
    );
    one.voices.clear();
    assert_eq!(
        first_contact_order(&[rec(1, &[], 1), one], &id(50)),
        Err(FirstContactError::OccurrenceVoices(0))
    );
    let a = rec(1, &[("head", 2)], 1);
    let b = rec(2, &[("head", 1)], 2);
    assert!(matches!(
        first_contact_order(&[a, b, occ_row(50, &[("head", 1)], 3)], &id(50)),
        Err(FirstContactError::Cycle(_))
    ));
    assert_eq!(
        first_contact_order(
            &[rec(1, &[], 1), rec(1, &[], 1), occ_row(50, &[], 2)],
            &id(50)
        ),
        Err(FirstContactError::Duplicate(id(1)))
    );
}

// ---- the real genesis package (the oracle) -------------------------------

fn pkg(name: &str) -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

/// One real statement as the door's decoded row (verified by Verify at
/// v23.8.0 when the package was made; decoded here without a check).
fn real_row(name: &str) -> PRow {
    use ciris_persist::federation::edition2::door::AdmittedRow;
    use ciris_persist::federation::edition2::names::names_of;
    use ciris_verify_core::cde;
    let bytes = pkg(name);
    let cde::Value::Tag(18, inner) = cde::decode(&bytes).expect("cbor") else {
        panic!("not a COSE_Sign1")
    };
    let parts = inner.as_array().expect("array");
    let protected_raw = parts[0].as_bytes().expect("protected").to_vec();
    let payload_raw = parts[2].as_bytes().expect("payload").to_vec();
    let protected = cde::decode(&protected_raw).expect("protected");
    let payload = cde::decode(&payload_raw).expect("payload");
    let text = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned).expect("text");
    let claims = protected.get_int(15).expect("cwt");
    let adm = AdmittedRow {
        row_id: RowId::of_statement(&bytes).expect("row id"),
        statement_id: ciris_verify_core::edition2::statement_id(&protected_raw, &payload_raw),
        kid: protected
            .get_int(4)
            .and_then(Value::as_bytes)
            .unwrap()
            .try_into()
            .unwrap(),
        iss: text(claims.get_int(1)),
        sub: text(claims.get_int(2)),
        row_type: text(protected.get_int(-70001)),
        family: text(protected.get_int(-70002)),
        author: payload
            .get_text("author")
            .and_then(Value::as_text)
            .map(str::to_owned),
        asserted_at_ms: payload
            .get_text("asserted_at")
            .and_then(Value::as_u64)
            .unwrap(),
        names: names_of(&payload).expect("names"),
        payload,
        role: None,
        bytes,
    };
    PRow::from_voices(&[adm], &[None]).expect("presentable")
}

#[test]
fn the_real_seat_binding_reads_as_a_route() {
    let rec = real_row("seat-record-0.cose");
    let bind = real_row("seat-binding-0.cose");
    assert_eq!(
        hex::encode(bind.id.0),
        "4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb"
    );
    let r = route_of(&bind).unwrap().expect("a route");
    assert_eq!(r.device_class, "server");
    assert_eq!(r.app_name, "ciris.federation");
    assert_eq!(r.aspects, vec!["serve".to_owned()]);
    assert_eq!(r.destination_hash.len(), 16);
    assert_eq!(
        r.transit_xwing_pubkey.as_deref().map(|k| k.len()),
        Some(1216)
    );
    assert_eq!(
        r.onion_hop_xwing_pubkey.as_deref().map(|k| k.len()),
        Some(1216)
    );
    assert_eq!(r.dial_hints.as_ref().map(Vec::len), Some(3));
    assert!(!r.onion_relay_opt_out);
    assert!(!r.hop_key_ignored_under_opt_out && !r.onion_relay_malformed);
    assert_eq!(r.head, rec.id);
    assert_eq!(r.row_id, bind.id);
    assert_eq!(r.node_key, r.identity);
    assert_eq!(r.statements.len(), 1);
    assert_eq!(
        route_change(&bind),
        Some(RouteChange::Published {
            node_key: r.node_key.clone()
        })
    );
    let got = first_contact_order(&[bind.clone(), rec.clone()], &bind.id).unwrap();
    assert_eq!(
        got,
        vec![rec.voices[0].statement_id, bind.voices[0].statement_id]
    );
}
