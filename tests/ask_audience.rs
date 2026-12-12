//! Lane ASK-AUDIENCE: `ask::audience`, may a peer be served a row. The narrow
//! first read: `Yes` only where the crate places the row at commons.
//!
//! Rows are really signed (a composite test key) and written with
//! `put_edition2_statement`; no verdict is faked. The genesis seat's route
//! row is the REAL one, in the genesis the engine imports at open. The
//! ORACLE replays the crate's own `audience.json` through
//! `present::audience` and `audience::place`.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::audience::{
    may_receive, placement_of, placement_of_resolving, AudienceError, MayReceive, ONLY_COMMONS,
    ROOM_NOT_RESOLVED,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::present::k5::audience::{
    bundle_placed, place, Audience, Joins, PersonsOf, Placed, Placement, Refusal,
};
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
    "debd9fe0ea7b0cbf7e019fcc2bf473cbf5e3e84b34fdcadb27746f9d8f010059";

async fn engine() -> Engine {
    engine_on("sqlite::memory:").await
}

async fn engine_on(dsn: &str) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-audience".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, dsn)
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
    route_row_in(d, scope, None).await
}

/// A route occurrence stating `scope` (and, for a community, its group id).
async fn route_row_in(
    d: &dyn FederationDirectory,
    scope: &str,
    group: Option<(&str, &str)>,
) -> RowId {
    let node = key_ref(SEED_A);
    let h = head(d).await;
    let mut m = vec![
        ("asserted_at", Value::Uint(2_000)),
        ("author", t(IDENT)),
        ("cohort_scope", t(scope)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(&node)),
        ("device_class", t("server")),
        ("transport_destination", td(7)),
        ("refs", map(vec![("head", row_ref(&h))])),
    ];
    if let Some((k, v)) = group {
        m.push((k, t(v)));
    }
    let p = map(m);
    let author = sign(0x11, IDENT, &node, "scores", OCC, &p);
    let own = sign(SEED_A, &node, &node, "scores", OCC, &p);
    let id = put(d, &author).await;
    assert_eq!(id, put(d, &own).await);
    id
}

fn peer() -> String {
    key_ref(0x77)
}

fn commons() -> Placed<Id, String> {
    Placed::Placed(
        ciris_persist::present::k5::audience::Placement::Commons,
        Audience::Everyone,
    )
}

/// A key record of `seed` stating no scope; `room` makes it a room key's.
async fn key_record(d: &dyn FederationDirectory, seed: u8, room: Option<&str>) -> RowId {
    let k = key_ref(seed);
    let mut m = vec![
        ("asserted_at", Value::Uint(1_000)),
        ("valid_until", Value::Uint(5_000)),
        (
            "identity_type",
            Value::Tag(258, Box::new(Value::Array(vec![t("node")]))),
        ),
    ];
    if let Some(r) = room {
        m.push(("room", t(r)));
    }
    put(d, &sign(seed, &k, &k, "attests", "key:record", &map(m))).await
}

/// The key's own revocation (revoke-all).
async fn revocation(d: &dyn FederationDirectory, seed: u8) -> RowId {
    let k = key_ref(seed);
    put(
        d,
        &sign(
            seed,
            &k,
            &k,
            "withdraws",
            "key:revocation",
            &map(vec![("asserted_at", Value::Uint(4_000))]),
        ),
    )
    .await
}

// ---- built rows ---------------------------------------------------------------

/// A node's key record and its route row, both at federation scope: the
/// crate places each at commons, so `Yes`.
#[tokio::test(flavor = "multi_thread")]
async fn a_federation_scope_route_and_key_record_are_commons() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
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
        }
        for id in [rec, route] {
            assert_eq!(
                may_receive(d.as_ref(), &id, &peer()).await.unwrap(),
                MayReceive::Yes
            );
        }
    })
    .await;
}

/// The same route row at scope `self`: the crate places it for its signer's
/// self, which a stranger peer is not: `No`.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_route_at_self_is_not_for_a_stranger() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let route = route_row(d.as_ref(), "self").await;
        assert!(!matches!(
            placement_of(d.as_ref(), &route).await.unwrap(),
            Placed::Placed(ciris_persist::present::k5::audience::Placement::Commons, _)
        ));
        assert_eq!(
            may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
            MayReceive::No
        );
    })
    .await;
}

/// A room row at the community scope naming no room: the crate refuses it
/// (`NoRoom`); naming a room this read cannot resolve: not presentable here.
/// Both `Undecided`.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_room_row_is_undecided() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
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
    })
    .await;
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

/// 0.5.3: the REAL genesis seat's binding states no `cohort_scope` and needs
/// none: the genesis bundle cites it, and a row a held bundle cites is placed
/// at the commons ahead of its cell.
#[tokio::test(flavor = "multi_thread")]
async fn the_genesis_seat_binding_is_commons_because_the_bundle_cites_it() {
    let e = engine().await;
    let d = e.federation_directory();
    let id = RowId(hex::decode(SEAT_ROUTE_ROW).unwrap().try_into().unwrap());
    assert_eq!(placement_of(d.as_ref(), &id).await.unwrap(), commons());
    assert_eq!(
        may_receive(d.as_ref(), &id, &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// 0.5.3: a bundle that counts on this node is the crate's `bundle_placed()`.
#[tokio::test(flavor = "multi_thread")]
async fn the_genesis_bundle_is_commons() {
    let e = engine().await;
    let d = e.federation_directory();
    let oid = RowId(hex::decode(BUNDLE_OID).unwrap().try_into().unwrap());
    assert_eq!(placement_of(d.as_ref(), &oid).await.unwrap(), commons());
    assert_eq!(
        may_receive(d.as_ref(), &oid, &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// An object that is not a bundle held here has no placement.
#[tokio::test(flavor = "multi_thread")]
async fn an_unheld_object_is_waited_on() {
    let e = engine().await;
    let d = e.federation_directory();
    assert!(matches!(
        may_receive(d.as_ref(), &RowId([0xCD; 32]), &peer())
            .await
            .unwrap(),
        MayReceive::Waiting { .. }
    ));
}

/// A key record that states no scope and no `room`: the commons.
#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_key_record_is_commons() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let rec = key_record(d.as_ref(), SEED_A, None).await;
        assert_eq!(placement_of(d.as_ref(), &rec).await.unwrap(), commons());
        assert_eq!(
            may_receive(d.as_ref(), &rec, &peer()).await.unwrap(),
            MayReceive::Yes
        );
    })
    .await;
}

/// A key record made by the real producer (no scope member): the commons.
#[tokio::test(flavor = "multi_thread")]
async fn a_produced_key_record_is_commons() {
    let pq_id = "audience-mldsa";
    let pq = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x90; 32], pq_id)
        .expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x41; 32]),
        "audience-produced".into(),
        Some(Arc::new(pq) as Arc<dyn ciris_keyring::PqcSigner>),
        Some(pq_id.into()),
    ));
    let e = Engine::with_signer(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    e.register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let d = e.federation_directory();
    let iref = signer.federation_id().await;
    let ids = ciris_persist::ask::rows::rows_about_in_family(d.as_ref(), "key:record", &iref)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(placement_of(d.as_ref(), &ids[0]).await.unwrap(), commons());
    assert_eq!(
        may_receive(d.as_ref(), &ids[0], &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// A room key's record (it carries `room`): placed at its room, NOT commons.
#[tokio::test(flavor = "multi_thread")]
async fn a_room_keys_record_is_placed_in_its_room() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        let rec = key_record(d.as_ref(), SEED_A, Some("group-x")).await;
        let room = RowId([9; 32]);
        let resolve = move |g: &str| (g == "group-x").then_some(room);
        match placement_of_resolving(d.as_ref(), &rec, &resolve)
            .await
            .unwrap()
        {
            Placed::Placed(Placement::TargetedRoom, _) => {}
            other => panic!("expected a room placement, got {other:?}"),
        }
        // without a resolver the room is not resolved: not answered
        assert_eq!(
            may_receive(d.as_ref(), &rec, &peer()).await.unwrap(),
            MayReceive::Undecided {
                why: ROOM_NOT_RESOLVED
            }
        );
    })
    .await;
}

/// A revocation is placed where its key's record is: commons for a key whose
/// held record carries no room; refused (`follows_not_held`) for a key with no
/// held record.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_is_placed_with_its_keys_record() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine().await;
        let d = e.federation_directory();
        key_record(d.as_ref(), SEED_A, None).await;
        let rev_a = revocation(d.as_ref(), SEED_A).await;
        assert_eq!(placement_of(d.as_ref(), &rev_a).await.unwrap(), commons());
        assert_eq!(
            may_receive(d.as_ref(), &rev_a, &peer()).await.unwrap(),
            MayReceive::Yes
        );
        let rev_b = revocation(d.as_ref(), 0x72).await;
        assert_eq!(
            placement_of(d.as_ref(), &rev_b).await.unwrap(),
            Placed::Refused(Refusal::FollowsNotHeld)
        );
        assert_eq!(
            may_receive(d.as_ref(), &rev_b, &peer()).await.unwrap(),
            MayReceive::Undecided { why: ONLY_COMMONS }
        );
    })
    .await;
}

struct World {
    eng: Engine,
    signer: Arc<LocalSigner>,
    iref: String,
}

async fn world(seed: u8) -> World {
    world_on(seed, "sqlite::memory:").await
}

async fn world_on(seed: u8, dsn: &str) -> World {
    let pq_id = format!("audience-mldsa-{seed}");
    let pq = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
        &[seed.wrapping_add(100); 32],
        &pq_id,
    )
    .expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("audience-{seed}"),
        Some(Arc::new(pq) as Arc<dyn ciris_keyring::PqcSigner>),
        Some(pq_id),
    ));
    let eng = Engine::with_signer(signer.clone(), dsn)
        .await
        .expect("engine");
    let iref = signer.federation_id().await;
    World { eng, signer, iref }
}

/// A node prepared by `register_self_federation_key` and `publish_bind`,
/// nothing else: its key record and its (scope-less) route row.
async fn node_with_route(seed: u8) -> (World, RowId) {
    node_with_route_on(seed, "sqlite::memory:").await
}

async fn node_with_route_on(seed: u8, dsn: &str) -> (World, RowId) {
    node_route_stating(seed, dsn, "federation").await
}

async fn node_route_stating(seed: u8, dsn: &str, scope: &str) -> (World, RowId) {
    use ciris_persist::federation::edition2::occurrence::{
        current_roster_heads, publish_bind, BindTerms, BindTransport,
    };
    let n = world_on(seed, dsn).await;
    n.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let d = n.eng.federation_directory();
    let (head, _) = current_roster_heads(d.as_ref(), &n.iref)
        .await
        .unwrap()
        .expect("a head");
    let xw = |m: u32, a: u32| -> Vec<u8> { (0..1216u32).map(|i| (i * m + a) as u8).collect() };
    let terms = BindTerms {
        author: n.iref.clone(),
        identity_key_id: n.iref.clone(),
        occurrence_key_id: n.iref.clone(),
        device_class: "server".into(),
        asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
        transport: Some(BindTransport {
            reticulum_x25519_pubkey: vec![0x31; 32],
            reticulum_ed25519_pubkey: vec![0x32; 32],
            app_name: "ciris.federation".into(),
            aspects: vec!["serve".into()],
            transit_xwing_pubkey: Some(xw(7, 1)),
            onion_hop_xwing_pubkey: Some(xw(11, 3)),
        }),
        head: Some(head),
        cohort_scope: Some(scope.into()),
        ..Default::default()
    };
    let out = publish_bind(d.as_ref(), Some(&n.signer), None, &terms)
        .await
        .expect("publish_bind");
    let route = RowId(hex::decode(&out.row_id).unwrap().try_into().unwrap());
    (n, route)
}

/// A node's route occurrence stating `federation` is commons: Yes.
/// (CC 2.1, CC 3.1.3 (part_3:1998); joint CC+Kernel ruling 2026-12-02: an occurrence's audience is its stated scope.)
#[tokio::test(flavor = "multi_thread")]
async fn an_unowned_nodes_route_row_is_commons() {
    let (n, route) = node_with_route(0x42).await;
    let d = n.eng.federation_directory();
    assert_eq!(placement_of(d.as_ref(), &route).await.unwrap(), commons());
    assert_eq!(
        may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// An owner binding of `node` by a `user` identity, signed by the owner and
/// voiced by the node; `scope` overrides the binding's `cohort_scope` (the
/// producer's own is `federation`). For `federation` the producer's
/// `submit_owner_binding` takes it; for any other scope the door's
/// owner-binding check refuses that call, so the owner's statement is put
/// through the statement door and the node voices the held row.
async fn own_it(node: &World, owner: &World, scope: &str) -> RowId {
    let r_owner = {
        owner
            .eng
            .register_self_federation_key("user", None, None)
            .await
            .expect("register owner");
        let od = owner.eng.federation_directory();
        ciris_persist::ask::rows::rows_about_in_family(od.as_ref(), "key:record", &owner.iref)
            .await
            .unwrap()[0]
    };
    let od = owner.eng.federation_directory();
    for st in od.edition2_voices(&r_owner).await.unwrap() {
        node.eng.put_edition2_statement(&st, None).await.unwrap();
    }
    let mut envelope = ciris_persist::federation::self_at_login::owner_binding_draft_envelope(
        &node.iref,
        &["infra:serve".to_owned()],
    )
    .expect("envelope");
    envelope["cohort_scope"] = serde_json::Value::String(scope.to_owned());
    let kid = hex::encode(
        ciris_verify_core::edition2::identity_ref_thumbprint(&owner.iref).expect("an identity-ref"),
    );
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let draft = node
        .eng
        .statement_draft(
            "delegates_to",
            &envelope,
            &owner.iref,
            &kid,
            &node.iref,
            at,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("statement_draft: {e}"));
    let st = owner.eng.sign_draft(&draft).await.expect("owner signs");
    let row = RowId::of_statement(&st).expect("a row statement");
    if scope == "federation" {
        let out = node.eng.submit_owner_binding(&st).await;
        println!("submit_owner_binding({scope}) -> {out:?}");
        out.expect("the owner binding lands");
    } else {
        let put = node.eng.put_edition2_statement(&st, None).await;
        println!("owner's statement at {scope}: {put:?}");
        let voiced = node.eng.voice_held_row(&row.hex(), None).await;
        println!("node's voice at {scope}: {voiced:?}");
        voiced.expect("the node voices the held binding");
    }
    row
}

/// The same node with an owner binding at `federation` by a person: the route
/// states `federation`, so it is commons. (CC 2.1, CC 3.1.3 (part_3:1998); joint CC+Kernel ruling 2026-12-02: an occurrence's audience is its stated scope.)
#[tokio::test(flavor = "multi_thread")]
async fn an_owned_node_announced_at_federation_is_commons() {
    let (n, route) = node_with_route(0x42).await;
    let owner = world(0x43).await;
    own_it(&n, &owner, "federation").await;
    let d = n.eng.federation_directory();
    assert_eq!(placement_of(d.as_ref(), &route).await.unwrap(), commons());
    assert_eq!(
        may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// A route stating `self` is not commons, and a binding at `federation` never
/// widens it. (CC 2.1, CC 3.1.3 (part_3:1998); joint CC+Kernel ruling 2026-12-02: an occurrence's audience is its stated scope.)
#[tokio::test(flavor = "multi_thread")]
async fn an_owned_node_at_self_is_not_commons() {
    let (n, route) = node_route_stating(0x42, "sqlite::memory:", "self").await;
    let owner = world(0x43).await;
    own_it(&n, &owner, "federation").await;
    let d = n.eng.federation_directory();
    assert_ne!(placement_of(d.as_ref(), &route).await.unwrap(), commons());
    assert_ne!(
        may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
        MayReceive::Yes
    );
}

/// A binding held in ONE statement (the node's voice missing) changes nothing
/// for a route stating `federation`: no binding is read, so it is still
/// commons (Yes). (CC 2.1, CC 3.1.3 (part_3:1998); joint CC+Kernel ruling 2026-12-02: an occurrence's audience is its stated scope.)
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_missing_its_second_statement_waits() {
    let (n, route) = node_with_route(0x42).await;
    let owner = world(0x43).await;
    owner
        .eng
        .register_self_federation_key("user", None, None)
        .await
        .expect("register owner");
    let od = owner.eng.federation_directory();
    let r_owner =
        ciris_persist::ask::rows::rows_about_in_family(od.as_ref(), "key:record", &owner.iref)
            .await
            .unwrap()[0];
    let nd = n.eng.federation_directory();
    for st in od.edition2_voices(&r_owner).await.unwrap() {
        n.eng.put_edition2_statement(&st, None).await.unwrap();
    }
    let envelope = ciris_persist::federation::self_at_login::owner_binding_draft_envelope(
        &n.iref,
        &["infra:serve".to_owned()],
    )
    .unwrap();
    let kid =
        hex::encode(ciris_verify_core::edition2::identity_ref_thumbprint(&owner.iref).unwrap());
    let draft = n
        .eng
        .statement_draft(
            "delegates_to",
            &envelope,
            &owner.iref,
            &kid,
            &n.iref,
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
            None,
        )
        .await
        .unwrap();
    let st = owner.eng.sign_draft(&draft).await.unwrap();
    // the store-level write: the owner's statement alone, no door
    let a = decode_statement(&st).unwrap();
    nd.put_edition2_statement(&a).await.unwrap();
    assert_eq!(
        may_receive(nd.as_ref(), &route, &peer()).await.unwrap(),
        MayReceive::Yes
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
        mls: Default::default(),
    };
    r.aud.family = family.into();
    r.aud.scope = scope.into();
    r.aud.room = room.map(rid);
    r.aud.named = named.iter().map(|s| (*s).to_owned()).collect();
    r.aud.concluded = true;
    r
}

fn enc(p: &Placed<Id, String>) -> serde_json::Value {
    use serde_json::json;
    match p {
        Placed::Placed(pl, Audience::Everyone) => json!(["placed", pl.word(), "everyone"]),
        Placed::Placed(pl, Audience::Keys(k)) => {
            json!(["placed", pl.word(), k.iter().collect::<Vec<_>>()])
        }
        Placed::Refused(r) => json!(["refused", r.as_str()]),
        Placed::Undecided(f) => json!(["undecided", f]),
        Placed::Wait(w) => json!(["wait", hex::encode(w.0 .0)]),
        // Kernel 0.6.11: no cohort scope stated, and no Valid bundle naming the
        // row held yet; the crate's own `tests/audience.rs` encodes it so.
        Placed::WaitBundle => json!(["wait", "genesis_bundle"]),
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
        at_head: &|rm: &Id, _: &Id| Ok(ro(rm)),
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

/// The fixture's `bundle` answer is the crate's `bundle_placed()`, and its
/// `key_records` cases replayed through the persist presentation
/// (`derive_key` on a revocation, then `place`): each answer is the crate's.
#[test]
fn the_crates_key_room_cases_replay_through_the_presentation() {
    use ciris_persist::present::audience::{derive_key, AudKeyCtx};
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/kernel_expected/audience.json");
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), AUDIENCE_JSON_SHA256);
    let fx: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(enc(&bundle_placed::<Id, String>()), fx["bundle"]);
    let ro = |_: &Id| BTreeSet::new();
    let (vo, pk) = (
        |k: &String| Some(k.clone()),
        |p: &String| [p.clone()].into(),
    );
    let pe = PersonsOf {
        voice: &vo,
        keys: &pk,
    };
    let joins = Joins {
        history: &|_: &Id| None,
        at_head: &|_: &Id, _: &Id| Ok(BTreeSet::new()),
    };
    for c in fx["key_records"].as_array().unwrap() {
        let rooms: Vec<Option<Id>> = c["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().map(rid))
            .collect();
        let mut row = fixture_row("key:revocation", "", None, &[]);
        row.sub = "k".into();
        row.family = "key:revocation".into();
        derive_key(
            &mut row,
            &AudKeyCtx {
                room_of_group: &|_: &str| None,
                revoked_key_record_rooms: Some(&rooms),
                cited_by_bundle: false,
            },
        )
        .unwrap();
        let got = place(&row, &ro, &pe, &joins);
        let want = c["answer"].as_array().unwrap();
        match (want[0].as_str().unwrap(), &got) {
            ("not_held", Placed::Refused(Refusal::FollowsNotHeld))
            | ("two_rooms", Placed::Refused(Refusal::FollowsAmbiguous))
            | ("absent", Placed::Placed(Placement::Commons, Audience::Everyone))
            | ("room", Placed::Placed(Placement::TargetedRoom, _)) => {}
            _ => panic!("rooms {:?}: got {got:?}, want {want:?}", c["rooms"]),
        }
    }
}

/// The read is awaited inside hosts' `async_trait` methods, which need the
/// future to be `Send`. This fails to compile if it is not.
#[allow(dead_code)]
fn may_receive_future_is_send(
    dir: &'static (dyn ciris_persist::federation::FederationDirectory + Sync),
    row: &'static ciris_persist::federation::edition2::names::RowId,
    peer: &'static ciris_persist::present::Key,
) {
    fn assert_send<T: Send>(_: T) {}
    assert_send(ciris_persist::ask::audience::may_receive(dir, row, peer));
    assert_send(ciris_persist::ask::audience::placement_of(dir, row));
}

/// `may_receive_many` over a mixed batch equals the per-row answers; the
/// timing of 50 rows each way is printed, not asserted.
#[tokio::test(flavor = "multi_thread")]
async fn may_receive_many_equals_the_per_row_answers() {
    use ciris_persist::ask::audience::may_receive_many;
    let e = engine().await;
    let d = e.federation_directory();
    let seat = RowId(hex::decode(SEAT_ROUTE_ROW).unwrap().try_into().unwrap());
    let bundle = RowId(hex::decode(BUNDLE_OID).unwrap().try_into().unwrap());
    let rec = key_record(d.as_ref(), SEED_A, None).await;
    let selfroute = route_row(d.as_ref(), "self").await;
    let absent = RowId([0xAB; 32]);
    let rows = vec![seat, bundle, rec, selfroute, absent];
    let many = may_receive_many(d.as_ref(), &rows, &peer()).await.unwrap();
    for (id, got) in &many {
        assert_eq!(*got, may_receive(d.as_ref(), id, &peer()).await.unwrap());
    }
    assert_eq!(many.len(), rows.len());
    let fifty: Vec<RowId> = rows.iter().cycle().take(50).copied().collect();
    let t0 = std::time::Instant::now();
    for r in &fifty {
        may_receive(d.as_ref(), r, &peer()).await.unwrap();
    }
    let single = t0.elapsed();
    let t1 = std::time::Instant::now();
    may_receive_many(d.as_ref(), &fifty, &peer()).await.unwrap();
    println!(
        "50 rows: may_receive {single:?}, may_receive_many {:?}",
        t1.elapsed()
    );
}

// ---- v62.0.3 (Kernel ruling, CC 5.4.6): an occurrence's audience is its owner bindings ----

#[cfg(feature = "postgres")]
async fn fresh_pg() -> Option<(String, String, String)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    Some((format!("{head}/{name}"), base, name))
}

#[cfg(feature = "postgres")]
async fn drop_pg(base: &str, name: &str) {
    let (client, conn) = tokio_postgres::connect(base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}

async fn occurrence_audience_is_its_stated_scope_on(dsn: &str) {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        // CC 2.1, CC 3.1.3 (part_3:1998); joint CC+Kernel ruling 2026-12-02: an occurrence's audience is its stated scope.
        // Self-stated, a person's device with NO binding: not commons, not Yes.
        let e = engine_on(dsn).await;
        let d = e.federation_directory();
        let route = route_row(d.as_ref(), "self").await;
        assert_ne!(placement_of(d.as_ref(), &route).await.unwrap(), commons());
        // A Keys audience answers No to a peer holding none of the keys (not Undecided).
        assert_eq!(
            may_receive(d.as_ref(), &route, &peer()).await.unwrap(),
            MayReceive::No
        );
        // Self-stated WITH a federation binding: a binding never widens it.
        let (m, mroute) = node_route_stating(0x53, dsn, "self").await;
        let owner = world_on(0x54, dsn).await;
        own_it(&m, &owner, "federation").await;
        let md = m.eng.federation_directory();
        assert_eq!(
            may_receive(md.as_ref(), &mroute, &peer()).await.unwrap(),
            MayReceive::No
        );
        // Room-stated: placed in its room (targeted room), no binding needed.
        let e2 = engine_on(dsn).await;
        let d2 = e2.federation_directory();
        let rrow = route_row_in(d2.as_ref(), "community", Some(("community_id", "group-x"))).await;
        let room = RowId(Sha256::digest(b"room-x").into());
        let rog = move |g: &str| (g == "group-x").then_some(room);
        // the room's members: the keys the row names
        let members: BTreeSet<String> = [IDENT.to_owned(), key_ref(SEED_A)].into();
        let roster = move |r: &Id| -> BTreeSet<String> {
            if *r == room {
                members.clone()
            } else {
                BTreeSet::new()
            }
        };
        let ctx = ciris_persist::ask::audience::AudienceContext::load(d2.as_ref())
            .await
            .unwrap();
        match ciris_persist::ask::audience::placement_with_roster_in(
            d2.as_ref(),
            &ctx,
            &rrow,
            &rog,
            &roster,
        )
        .await
        .unwrap()
        {
            Placed::Placed(Placement::TargetedRoom, Audience::Keys(ks)) => {
                assert!(ks.contains(IDENT));
            }
            other => panic!("expected a room placement, got {other:?}"),
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_occurrences_audience_is_its_stated_scope_sqlite() {
    occurrence_audience_is_its_stated_scope_on("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn an_occurrences_audience_is_its_stated_scope_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("an_occurrences_audience_is_its_stated_scope_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    occurrence_audience_is_its_stated_scope_on(&dsn).await;
    drop_pg(&base, &name).await;
}
