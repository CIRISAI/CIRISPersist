//! Lane ASK-ROUTE: `ask::route_read`, a node's route from a node key alone.
//!
//! The genesis seat is the REAL one: the engine imports the baked genesis at
//! open (`Engine::with_signer`; `tests/seed_genesis.rs`,
//! `the_baked_genesis_is_the_package`), and the seat's key, record and
//! binding are read from the vendored package under
//! `tests/vectors/genesis/humanity-accord-v1/package`.
//!
//! Other rows are really signed (a composite test key) and written with
//! `put_edition2_statement`, the store-level write the door ends in; no door
//! is run and no verdict is faked. Signing is done in plain functions so no
//! signer is held across an await (the ML-DSA key is large for a 2 MiB test
//! thread stack). A fresh store is not empty (the baked genesis rows), and a
//! put is idempotent.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::reads::{KeyState, RouteAnswer};
use ciris_persist::ask::route_read::{
    key_state_of, nodes_at, pinned_binding_of, route_of_node, RouteReadError,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const OCC: &str = "identity:occurrence";
const SEED_A: u8 = 0x61;
const SEED_B: u8 = 0x63;
const SEAT_ROUTE_ROW: &str = "4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb";

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-route-read".into(),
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

/// The identity reference of the key signing with `seed`: a node key's own
/// statement must be among a binding's voices, so the node key id IS the
/// signing key's reference.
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

// ---- rows ---------------------------------------------------------------

/// A node's key record of `seed`, asserted at `at`, valid until `until`,
/// naming `target` (a rotation) where given.
async fn record(
    d: &dyn FederationDirectory,
    seed: u8,
    at: u64,
    until: u64,
    target: Option<[u8; 32]>,
) -> RowId {
    let k = key_ref(seed);
    let mut m = vec![
        ("asserted_at", Value::Uint(at)),
        ("valid_until", Value::Uint(until)),
        (
            "identity_type",
            Value::Tag(258, Box::new(Value::Array(vec![t("node")]))),
        ),
    ];
    if let Some(x) = target {
        m.push(("refs", map(vec![("target", row_ref(&x))])));
    }
    put(d, &sign(seed, &k, &k, "attests", "key:record", &map(m))).await
}

/// The key's own revocation of itself (revoke-all: no `revoked_after`).
async fn revoke(d: &dyn FederationDirectory, seed: u8, at: u64) -> RowId {
    let k = key_ref(seed);
    put(
        d,
        &sign(
            seed,
            &k,
            &k,
            "withdraws",
            "key:revocation",
            &map(vec![("asserted_at", Value::Uint(at))]),
        ),
    )
    .await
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

fn td(h: u8) -> Value {
    map(vec![
        ("reticulum_x25519_pubkey", Value::Bytes(vec![h; 32])),
        ("reticulum_ed25519_pubkey", Value::Bytes(vec![h; 32])),
        ("app_name", t("ciris")),
        ("aspects", Value::Array(vec![t("mesh")])),
        ("destination_hash", Value::Bytes(vec![h; 16])),
    ])
}

/// A binding of the node key of `seed` to `[dest; 16]` with BOTH voices (the
/// author's and the node key's own).
async fn bind(d: &dyn FederationDirectory, seed: u8, dest: u8, at: u64) -> RowId {
    let node = key_ref(seed);
    let h = head(d).await;
    let p = map(vec![
        ("asserted_at", Value::Uint(at)),
        ("author", t(IDENT)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(&node)),
        ("device_class", t("server")),
        ("transport_destination", td(dest)),
        ("refs", map(vec![("head", row_ref(&h))])),
    ]);
    let author = sign(0x11, IDENT, &node, "scores", OCC, &p);
    let own = sign(seed, &node, &node, "scores", OCC, &p);
    let id = put(d, &author).await;
    assert_eq!(id, put(d, &own).await);
    id
}

// ---- a node that is not a seat -----------------------------------------------

/// A live key and one binding: the binding is in force; the crate's answer
/// for `Live` with no pinned binding and one unreplaced route.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_key_with_one_route_is_in_force() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        let b = bind(d.as_ref(), SEED_A, 7, 2_000).await;
        assert_eq!(
            key_state_of(d.as_ref(), &node, 3_000).await.unwrap(),
            KeyState::Live
        );
        assert_eq!(
            pinned_binding_of(d.as_ref(), &node, None).await.unwrap(),
            None
        );
        match route_of_node(d.as_ref(), &node, 3_000, None).await.unwrap() {
            RouteAnswer::InForce(row, route) => {
                assert_eq!(row, b);
                assert_eq!(route.destination_hash, [7; 16]);
            }
            other => panic!("expected InForce, got {other:?}"),
        }
        // The nodes at the destination: this node, not pinned.
        let at = nodes_at(d.as_ref(), [7; 16], 3_000, None).await.unwrap();
        let hit = at
            .in_force
            .iter()
            .find(|h| h.node_key == node)
            .expect("the node is at its destination");
        assert_eq!((hit.row, hit.pinned), (b, false));
    })
    .await;
}

/// The key revokes itself: the crate's `route::in_force` says `None` for
/// `KeyState::Revoked`, "its end is final, and it has no route".
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_key_has_no_route() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        bind(d.as_ref(), SEED_A, 7, 2_000).await;
        revoke(d.as_ref(), SEED_A, 2_500).await;
        assert_eq!(
            key_state_of(d.as_ref(), &node, 3_000).await.unwrap(),
            KeyState::Revoked
        );
        assert_eq!(
            route_of_node(d.as_ref(), &node, 3_000, None).await.unwrap(),
            RouteAnswer::None
        );
    })
    .await;
}

/// Past its record's `valid_until` no record covers the instant: `Lapsed`,
/// and the crate's answer for `Lapsed` with no pinned binding is `None`
/// ("its rows lapse, and only a pinned seat's binding stands").
#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_key_has_no_route_unless_pinned() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        bind(d.as_ref(), SEED_A, 7, 2_000).await;
        assert_eq!(
            key_state_of(d.as_ref(), &node, 6_000).await.unwrap(),
            KeyState::Lapsed
        );
        assert_eq!(
            route_of_node(d.as_ref(), &node, 6_000, None).await.unwrap(),
            RouteAnswer::None
        );
        // The same key, asked inside the record: live again (the instant is the
        // caller's, nothing reads a clock).
        assert_eq!(
            key_state_of(d.as_ref(), &node, 4_999).await.unwrap(),
            KeyState::Live
        );
    })
    .await;
}

/// A key with no record held at all: no record covers the instant and it has
/// not revoked itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_no_record_is_lapsed() {
    let e = engine().await;
    let d = e.federation_directory();
    assert_eq!(
        key_state_of(d.as_ref(), &key_ref(SEED_B), 3_000)
            .await
            .unwrap(),
        KeyState::Lapsed
    );
}

/// A rotation names its predecessor's record, which is not held: the answer
/// waits on exactly that row.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_key_record_is_waited_on_by_name() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let absent = [0xEE; 32];
        record(d.as_ref(), SEED_B, 1_000, 5_000, Some(absent)).await;
        match key_state_of(d.as_ref(), &key_ref(SEED_B), 3_000).await {
            Err(RouteReadError::Waiting { lacks }) => assert_eq!(lacks, vec![RowId(absent)]),
            other => panic!("expected Waiting, got {other:?}"),
        }
        match route_of_node(d.as_ref(), &key_ref(SEED_B), 3_000, None).await {
            Err(RouteReadError::Waiting { lacks }) => assert_eq!(lacks, vec![RowId(absent)]),
            other => panic!("expected Waiting, got {other:?}"),
        }
    })
    .await;
}

// ---- the REAL genesis seat ----------------------------------------------------

fn pkg(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

/// The seat's node key, its binding row id, and an instant inside the
/// validity of both its record and its binding.
fn seat() -> (String, RowId, i64) {
    let rec = decode_statement(&pkg("seat-record-0.cose")).expect("seat record");
    let bind = decode_statement(&pkg("seat-binding-0.cose")).expect("seat binding");
    let valid_until = |a: &ciris_persist::federation::edition2::door::AdmittedRow| {
        a.payload.get_text("valid_until").and_then(Value::as_u64)
    };
    let at = rec.asserted_at_ms.max(bind.asserted_at_ms) + 1;
    for a in [&rec, &bind] {
        if let Some(u) = valid_until(a) {
            assert!(at < u, "the chosen instant is inside the validity");
        }
    }
    (
        rec.sub,
        bind.row_id,
        i64::try_from(at).expect("instant fits"),
    )
}

/// The seat's pinned binding is the genesis bundle's cited route row, and the
/// route in force for the seat's key is that row, `Pinned`.
#[tokio::test(flavor = "multi_thread")]
async fn the_genesis_seat_is_pinned_to_its_cited_binding() {
    let e = engine().await;
    let d = e.federation_directory();
    let (key, binding, at) = seat();
    let want = RowId(hex::decode(SEAT_ROUTE_ROW).unwrap().try_into().unwrap());
    assert_eq!(
        binding, want,
        "the package's binding is the seat's route row"
    );
    assert_eq!(
        pinned_binding_of(d.as_ref(), &key, None).await.unwrap(),
        Some(want)
    );
    assert_eq!(
        key_state_of(d.as_ref(), &key, at).await.unwrap(),
        KeyState::Live
    );
    let (row, route) = match route_of_node(d.as_ref(), &key, at, None).await.unwrap() {
        RouteAnswer::Pinned(row, route) => (row, route),
        other => panic!("expected Pinned, got {other:?}"),
    };
    assert_eq!(row, want);
    assert_eq!(route.node_key, key);
    // The seat is found at its destination, pinned.
    let found = nodes_at(d.as_ref(), route.destination_hash, at, None)
        .await
        .unwrap();
    let hit = found
        .in_force
        .iter()
        .find(|h| h.node_key == key)
        .expect("the seat is at its destination");
    assert_eq!((hit.row, hit.pinned), (want, true));
}

/// A node that holds no seat in the bundle in force has no pinned binding.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_is_not_a_seat_has_no_pinned_binding() {
    let e = engine().await;
    let d = e.federation_directory();
    assert_eq!(
        pinned_binding_of(d.as_ref(), &key_ref(SEED_A), None)
            .await
            .unwrap(),
        None
    );
}

// ---- what this lane refuses to read -------------------------------------------

/// A withdrawal of `target` signed by `seed` (the author's iss, so the seed's
/// key presents it).
async fn withdraw(d: &dyn FederationDirectory, seed: u8, node: &str, target: RowId) -> RowId {
    let h = head(d).await;
    let p = map(vec![
        ("asserted_at", Value::Uint(2_600)),
        ("author", t(IDENT)),
        (
            "refs",
            map(vec![("head", row_ref(&h)), ("target", row_ref(&target.0))]),
        ),
    ]);
    put(d, &sign(seed, IDENT, node, "withdraws", OCC, &p)).await
}

/// A withdrawal by a voice of the binding (the author's key, `0x11`) is the
/// crate's own to read: the binding is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_by_a_voice_is_read_by_the_crate() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        let b = bind(d.as_ref(), SEED_A, 7, 2_000).await;
        withdraw(d.as_ref(), 0x11, &node, b).await;
        assert_eq!(
            route_of_node(d.as_ref(), &node, 3_000, None).await.unwrap(),
            RouteAnswer::None
        );
    })
    .await;
}

/// A withdrawal signed by a key that is no voice of the binding: this lane
/// cannot say whether it concluded (no producer of `concludes`), so it names
/// the withdrawal instead of answering InForce.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_by_a_non_voice_is_named_not_answered() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        let b = bind(d.as_ref(), SEED_A, 7, 2_000).await;
        let w = withdraw(d.as_ref(), 0x44, &node, b).await;
        match route_of_node(d.as_ref(), &node, 3_000, None).await {
            Err(RouteReadError::Undecided { row, .. }) => assert_eq!(row, Some(w)),
            other => panic!("expected Undecided naming the withdrawal, got {other:?}"),
        }
    })
    .await;
}

/// An occurrence revocation of the node key is held: named, not answered.
#[tokio::test(flavor = "multi_thread")]
async fn an_occurrence_revocation_of_the_node_key_is_named() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        bind(d.as_ref(), SEED_A, 7, 2_000).await;
        let p = map(vec![
            ("asserted_at", Value::Uint(2_700)),
            ("author", t(IDENT)),
            ("occurrence_key_id", t(&node)),
        ]);
        let r = put(
            d.as_ref(),
            &sign(
                0x11,
                IDENT,
                &node,
                "withdraws",
                "identity:occurrence_revocation",
                &p,
            ),
        )
        .await;
        match route_of_node(d.as_ref(), &node, 3_000, None).await {
            Err(RouteReadError::Undecided { row, .. }) => assert_eq!(row, Some(r)),
            other => panic!("expected Undecided naming the revocation, got {other:?}"),
        }
    })
    .await;
}

/// A re-bind row of the seat is held: named, not answered `Pinned`.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebind_of_the_seat_is_named() {
    // The row of this fixture is written at the store, below the door, by a
    // key with no provable identity: it is read as stored (62.8.0 reads a row
    // from its proven statements; `tests/voice_of_issuer.rs` witnesses that
    // rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let (key, _, at) = seat();
        let p = map(vec![
            ("asserted_at", Value::Uint(u64::try_from(at).unwrap() + 1)),
            ("author", t(IDENT)),
        ]);
        let r = put(
            d.as_ref(),
            &sign(
                0x11,
                IDENT,
                &key,
                "scores",
                "transport:canonical_rebind",
                &p,
            ),
        )
        .await;
        match route_of_node(d.as_ref(), &key, at, None).await {
            Err(RouteReadError::Undecided { row, .. }) => assert_eq!(row, Some(r)),
            other => panic!("expected Undecided naming the re-bind, got {other:?}"),
        }
    })
    .await;
}

/// A second bundle of the lineage, stored as a voice (store-level write; the
/// signature is not checked there). Built from the genesis voice with the
/// version raised and `refs.prev` naming the genesis bundle.
async fn put_second_bundle(d: &dyn FederationDirectory) -> RowId {
    use ciris_persist::federation::edition2::store::HeldObject;
    use ciris_verify_core::cde;
    use ciris_verify_core::edition2::{object_id, statement_id};
    let bytes = pkg("voice-0.cose");
    let Value::Tag(18, inner) = cde::decode(&bytes).unwrap() else {
        panic!("tag 18")
    };
    let parts = inner.as_array().unwrap();
    let protected_raw = parts[0].as_bytes().unwrap().to_vec();
    let protected = cde::decode(&protected_raw).unwrap();
    let mut payload = cde::decode(parts[2].as_bytes().unwrap()).unwrap();
    let genesis = object_id(
        "ceg-genesis-bundle/2",
        payload.get_text("author").and_then(Value::as_text),
        parts[2].as_bytes().unwrap(),
    );
    let Value::Map(m) = &mut payload else {
        panic!("map")
    };
    for (k, v) in m.iter_mut() {
        match k.as_text() {
            Some("version") => *v = Value::Uint(2),
            Some("asserted_at") => *v = Value::Uint(v.as_u64().unwrap() + 1_000),
            Some("refs") => {
                if let Value::Map(r) = v {
                    r.push((t("prev"), row_ref(&genesis)));
                }
            }
            _ => {}
        }
    }
    let payload_raw = cde::encode(&payload);
    let author = payload.get_text("author").and_then(Value::as_text);
    let oid = object_id("ceg-genesis-bundle/2", author, &payload_raw);
    let stmt = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_raw.clone()),
            Value::Map(vec![]),
            Value::Bytes(payload_raw.clone()),
            Value::Bytes(vec![0; 64]),
        ])),
    ));
    let kid: [u8; 32] = protected
        .get_int(4)
        .and_then(Value::as_bytes)
        .unwrap()
        .try_into()
        .unwrap();
    let iss = protected
        .get_int(15)
        .and_then(|c| c.get_int(1))
        .and_then(Value::as_text)
        .unwrap()
        .to_owned();
    d.put_edition2_object(&HeldObject {
        object_id: RowId(oid),
        statement_id: statement_id(&protected_raw, &payload_raw),
        typ: "ceg-genesis-bundle/2".to_owned(),
        kid,
        iss,
        bytes: stmt,
    })
    .await
    .expect("put object");
    RowId(genesis)
}

/// A second held bundle voice that Verify does not read Valid (its signature
/// is not one) is held and does NOT count: with no reader the one valid
/// bundle is read, and the seat is pinned as before. (Several VALID bundles
/// with no reader are Undecided: `ask::root::reader_for`, tested in
/// `tests/ask_root.rs`, since a valid second bundle cannot be forged here.)
#[tokio::test(flavor = "multi_thread")]
async fn an_uncounted_second_bundle_does_not_make_the_reader_undecided() {
    let e = engine().await;
    let d = e.federation_directory();
    let (key, binding, _) = seat();
    let genesis = put_second_bundle(d.as_ref()).await;
    assert_eq!(
        pinned_binding_of(d.as_ref(), &key, None).await.unwrap(),
        Some(binding)
    );
    let rd = ciris_persist::ask::route_read::ReaderAcks {
        anchor: Some(genesis),
        thumbs: None,
        acks: Vec::new(),
        after: None,
    };
    assert_eq!(
        pinned_binding_of(d.as_ref(), &key, Some(&rd))
            .await
            .unwrap(),
        Some(binding)
    );
}

/// A key's own revocation takes effect at its `revoked_after`: asked at an
/// instant before it the key is still live, asked at it the key is revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_self_revocation_takes_effect_at_its_revoked_after() {
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let node = key_ref(SEED_A);
        record(d.as_ref(), SEED_A, 1_000, 5_000, None).await;
        let k = key_ref(SEED_A);
        put(
            d.as_ref(),
            &sign(
                SEED_A,
                &k,
                &k,
                "withdraws",
                "key:revocation",
                &map(vec![
                    ("asserted_at", Value::Uint(2_500)),
                    ("revoked_after", Value::Uint(3_000)),
                ]),
            ),
        )
        .await;
        assert_eq!(
            key_state_of(d.as_ref(), &node, 2_000).await.unwrap(),
            KeyState::Live
        );
        assert_eq!(
            key_state_of(d.as_ref(), &node, 3_000).await.unwrap(),
            KeyState::Revoked
        );
    })
    .await;
}
