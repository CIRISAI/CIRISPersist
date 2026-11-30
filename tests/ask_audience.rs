//! Lane ASK-AUDIENCE: `ask::audience`, may a peer be served a row. The narrow
//! first read: `Yes` only where the crate places the row at commons.
//!
//! Rows are really signed (a composite test key) and written with
//! `put_edition2_statement`; no verdict is faked. The genesis seat's route
//! row is the REAL one, in the genesis the engine imports at open. The
//! ORACLE replays the crate's own `audience.json` through
//! `present::audience` and `audience::place`.

use ciris_persist::ask::audience::{
    may_receive, placement_of, AudienceError, MayReceive, NO_RULE_FOR_OBJECT, ONLY_COMMONS,
    ROOM_NOT_RESOLVED,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::k5::audience::{place, Audience, Joins, PersonsOf, Placed, Refusal};
use ciris_persist::present::{Id, PRow, PVoice};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const OCC: &str = "identity:occurrence";
const SEED_A: u8 = 0x61;
const SEAT_ROUTE_ROW: &str = "4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb";
const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
const AUDIENCE_JSON_SHA256: &str =
    "52d1b0439c51f80f32da504561e588dc0acf1889c311a59a0051837271516d1d";

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-audience".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("construct engine")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, row_type, family, payload, vec![]).expect("sign")
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

fn key_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
        IDENT,
        IDENT,
        "scores",
        "device:label",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).unwrap().kid)
}

fn td(h: u8) -> Value {
    map(vec![
        ("reticulum_x25519_pubkey", Value::Bytes(vec![h; 32])),
        ("reticulum_ed25519_pubkey", Value::Bytes(vec![h; 32])),
        ("app_name", t("ciris")),
        ("aspects", Value::Array(vec![t("mesh")])),
        ("destination_hash", Value::Bytes(vec![h; 16])),
    ])
}

/// A held plain row to stand as a self-roster head.
async fn head(d: &dyn FederationDirectory) -> [u8; 32] {
    put(
        d,
        &sign(
            0x22,
            IDENT,
            &key_ref(SEED_A),
            "scores",
            "device:label",
            &map(vec![("asserted_at", Value::Uint(10)), ("author", t(IDENT))]),
        ),
    )
    .await
    .0
}

/// A route row of the node of `SEED_A`, both voices, stating `scope`.
async fn route_row(d: &dyn FederationDirectory, scope: &str) -> RowId {
    let node = key_ref(SEED_A);
    let h = head(d).await;
    let p = map(vec![
        ("asserted_at", Value::Uint(2_000)),
        ("author", t(IDENT)),
        ("cohort_scope", t(scope)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(&node)),
        ("device_class", t("server")),
        ("transport_destination", td(7)),
        ("refs", map(vec![("head", row_ref(&h))])),
    ]);
    let author = sign(0x11, IDENT, &node, "scores", OCC, &p);
    let own = sign(SEED_A, &node, &node, "scores", OCC, &p);
    let id = put(d, &author).await;
    assert_eq!(id, put(d, &own).await);
    id
}

fn peer() -> String {
    key_ref(0x77)
}

fn commons() -> Placed<String> {
    Placed::Placed(
        ciris_persist::present::k5::audience::Placement::Commons,
        Audience::Everyone,
    )
}

// ---- built rows ---------------------------------------------------------------

/// A node's key record and its route row, both at federation scope: the
/// crate places each at commons, so `Yes`.
#[tokio::test(flavor = "multi_thread")]
async fn a_federation_scope_route_and_key_record_are_commons() {
    let e = engine().await;
    let d = e.federation_directory();
    let node = key_ref(SEED_A);
    let rec = put(
        d.as_ref(),
        &sign(
            SEED_A,
            &node,
            &node,
            "attests",
            "key:record",
            &map(vec![
                ("asserted_at", Value::Uint(1_000)),
                ("valid_until", Value::Uint(5_000)),
                (
                    "identity_type",
                    Value::Tag(258, Box::new(Value::Array(vec![t("node")]))),
                ),
                ("cohort_scope", t("federation")),
            ]),
        ),
    )
    .await;
    let route = route_row(d.as_ref(), "federation").await;
    for id in [rec, route] {
        assert_eq!(placement_of(d.as_ref(), &id).await.unwrap(), commons());
        assert_eq!(
            may_receive(d.as_ref(), &id, &peer()).await.unwrap(),
            MayReceive::Yes
        );
    }
}

/// The same route row at scope `self`: the crate does not place it at
/// commons, so this read does not answer.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_route_at_self_is_undecided() {
    let e = engine().await;
    let d = e.federation_directory();
    let route = route_row(d.as_ref(), "self").await;
    assert!(!matches!(
        placement_of(d.as_ref(), &route).await.unwrap(),
        Placed::Placed(ciris_persist::present::k5::audience::Placement::Commons, _)
    ));
    assert_eq!(
        may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
        MayReceive::Undecided { why: ONLY_COMMONS }
    );
}

/// A room row at the community scope naming no room: the crate refuses it
/// (`NoRoom`); naming a room this read cannot resolve: not presentable here.
/// Both `Undecided`.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_room_row_is_undecided() {
    let e = engine().await;
    let d = e.federation_directory();
    let mk = |at: u64, room: Option<&str>| {
        let mut m = vec![
            ("asserted_at", Value::Uint(at)),
            ("author", t(IDENT)),
            ("cohort_scope", t("community")),
        ];
        if let Some(r) = room {
            m.push(("community_id", t(r)));
        }
        sign(0x11, IDENT, IDENT, "scores", "chat:general", &map(m))
    };
    let no_room = put(d.as_ref(), &mk(3_000, None)).await;
    assert_eq!(
        placement_of(d.as_ref(), &no_room).await.unwrap(),
        Placed::Refused(Refusal::NoRoom)
    );
    assert_eq!(
        may_receive(d.as_ref(), &no_room, &peer()).await.unwrap(),
        MayReceive::Undecided { why: ONLY_COMMONS }
    );
    let in_room = put(d.as_ref(), &mk(3_001, Some("group-x"))).await;
    assert!(matches!(
        placement_of(d.as_ref(), &in_room).await,
        Err(AudienceError::RoomUnresolved { .. })
    ));
    assert_eq!(
        may_receive(d.as_ref(), &in_room, &peer()).await.unwrap(),
        MayReceive::Undecided {
            why: ROOM_NOT_RESOLVED
        }
    );
}

/// A row not held waits on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_not_held_is_waited_on() {
    let e = engine().await;
    let d = e.federation_directory();
    let absent = RowId([0xAB; 32]);
    assert_eq!(
        may_receive(d.as_ref(), &absent, &peer()).await.unwrap(),
        MayReceive::Waiting {
            lacks: vec![absent]
        }
    );
}

// ---- the real genesis ----------------------------------------------------------

/// The REAL genesis seat's route row states NO `cohort_scope`, so the crate
/// refuses its placement (`ScopeUnknown`) and this read does not answer.
/// This is what the crate returns, not what the Constitution's "federation
/// when announced" ruling would suggest: the row does not state it.
#[tokio::test(flavor = "multi_thread")]
async fn the_genesis_seat_route_states_no_scope() {
    let e = engine().await;
    let d = e.federation_directory();
    let id = RowId(hex::decode(SEAT_ROUTE_ROW).unwrap().try_into().unwrap());
    assert_eq!(
        placement_of(d.as_ref(), &id).await.unwrap(),
        Placed::Refused(Refusal::ScopeUnknown)
    );
    assert_eq!(
        may_receive(d.as_ref(), &id, &peer()).await.unwrap(),
        MayReceive::Undecided { why: ONLY_COMMONS }
    );
}

/// The genesis bundle is a signed object: no rule is read for serving it.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_object_is_undecided() {
    let e = engine().await;
    let d = e.federation_directory();
    let oid = RowId(hex::decode(BUNDLE_OID).unwrap().try_into().unwrap());
    assert!(matches!(
        placement_of(d.as_ref(), &oid).await,
        Err(AudienceError::SignedObject(_))
    ));
    assert_eq!(
        may_receive(d.as_ref(), &oid, &peer()).await.unwrap(),
        MayReceive::Undecided {
            why: NO_RULE_FOR_OBJECT
        }
    );
}

// ---- the crate's oracle --------------------------------------------------------

fn rid(s: &str) -> Id {
    RowId(Sha256::digest(s.as_bytes()).into())
}

fn strs(v: &serde_json::Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// A presented row stating exactly the facts the fixture row states,
/// through `present::audience::AudFacts` and the `AudienceRow` impl.
fn fixture_row(family: &str, scope: &str, room: Option<&str>, named: &[&str]) -> PRow {
    let mut r = PRow {
        id: rid("x"),
        signer: "a".into(),
        names: vec![],
        refs: vec![],
        row_type: "attests".into(),
        family: family.into(),
        sub: "a".into(),
        author: None,
        asserted_at_ms: 1,
        payload: None,
        voices: vec![PVoice {
            statement_id: [9; 32],
            key: "a".into(),
            iss: "a".into(),
            iat: None,
            first_held_us: None,
        }],
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
    };
    r.aud.family = family.into();
    r.aud.scope = scope.into();
    r.aud.room = room.map(rid);
    r.aud.named = named.iter().map(|s| (*s).to_owned()).collect();
    r.aud.concluded = true;
    r
}

fn enc(p: &Placed<String>) -> serde_json::Value {
    use serde_json::json;
    match p {
        Placed::Placed(pl, Audience::Everyone) => json!(["placed", pl.word(), "everyone"]),
        Placed::Placed(pl, Audience::Keys(k)) => {
            json!(["placed", pl.word(), k.iter().collect::<Vec<_>>()])
        }
        Placed::Refused(r) => json!(["refused", r.as_str()]),
        Placed::Undecided(f) => json!(["undecided", f]),
    }
}

/// Every family pattern in every scope of the crate's `audience.json`
/// (`tests/audience.rs::every_family_in_every_scope`), through the persist
/// presentation's `AudienceRow` and `audience::place`. The file is vendored
/// UNCHANGED from the crate's `tests/fixtures/` at the pinned 0.5.2
/// candidate.
#[test]
fn the_crates_generated_placements_replay_through_the_presentation() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/kernel_expected/audience.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    assert_eq!(hex::encode(Sha256::digest(&bytes)), AUDIENCE_JSON_SHA256);
    let fx: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let roster: BTreeMap<Id, BTreeSet<String>> = fx["roster"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (rid(k), strs(v)))
        .collect();
    let voice: BTreeMap<String, Option<String>> = fx["voice"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().map(str::to_owned)))
        .collect();
    let person_keys: BTreeMap<String, BTreeSet<String>> = fx["person_keys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), strs(v)))
        .collect();
    let ro = |r: &Id| roster.get(r).cloned().unwrap_or_default();
    let vo = |k: &String| voice.get(k).cloned().unwrap_or_else(|| Some(k.clone()));
    let pk = |p: &String| {
        person_keys
            .get(p)
            .cloned()
            .unwrap_or_else(|| [p.clone()].into())
    };
    let pe = PersonsOf {
        voice: &vo,
        keys: &pk,
    };
    let joins = Joins {
        history: &|_: &Id| None,
        at_head: &|rm: &Id, _: &Id| ro(rm),
    };
    let generated = fx["generated"].as_array().unwrap();
    assert!(generated.len() > 900);
    let mut bad = Vec::new();
    for g in generated {
        let room = g["room"].as_str();
        let named: &[&str] = if room.is_some() { &["b"] } else { &[] };
        let r = fixture_row(
            g["name"].as_str().unwrap(),
            g["scope"].as_str().unwrap(),
            room,
            named,
        );
        let got = enc(&place(&r, &ro, &pe, &joins));
        if got != g["answer"] {
            bad.push(format!(
                "{} at {}: got {got}, want {}",
                g["family"], g["scope"], g["answer"]
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} disagree: {:?}",
        bad.len(),
        &bad[..bad.len().min(5)]
    );
}
