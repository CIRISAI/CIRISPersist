//! Lane READS: `ask::reads`, the host's reads over held rows: a node's route,
//! the nodes at a destination, route changes since a cursor, and the feed's
//! row id and class.
//!
//! Rows are really signed (`sign_row_statement`, a composite test key), decoded
//! with `rows::decode_statement` and written with `put_edition2_statement`, the
//! store-level write the door ends in; no door is run and no signature check is
//! faked. Signing is done in plain functions so no signer is held across an
//! await (the ML-DSA key is large for a 2 MiB test-thread stack).
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::reads::{
    feed_class_of, feed_item, node_at, node_route, node_routes, node_routes_changed_since,
    FeedClass, KeyState, NodesAt, ReadError, RouteAnswer, RouteContext, FEED_CLASSES,
};
use ciris_persist::ask::route::RouteChange;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::StatementCursor;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ciris_verify_core::namespace_match::is_registered_family_id;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const NODE: &str = "urn:ietf:params:oauth:ckt:sha-256:node-one";
const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const OCC: &str = "identity:occurrence";
const HEAD: [u8; 32] = [9; 32];

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-reads".into(),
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

/// `transport_destination` whose `destination_hash` is `[h; 16]`.
fn td(h: u8) -> Value {
    map(vec![
        ("reticulum_x25519_pubkey", Value::Bytes(vec![h; 32])),
        ("reticulum_ed25519_pubkey", Value::Bytes(vec![h; 32])),
        ("app_name", t("ciris")),
        ("aspects", Value::Array(vec![t("mesh")])),
        ("destination_hash", Value::Bytes(vec![h; 16])),
    ])
}

/// An occurrence payload carrying a route to `[h; 16]` on `head`, naming
/// `target` where given.
fn route_payload_h(node: &str, h: u8, at: u64, head: [u8; 32], target: &[[u8; 32]]) -> Value {
    let refs: Vec<(&str, [u8; 32])> = target.iter().map(|t| ("target", *t)).collect();
    route_payload_on(node, h, at, head, &refs)
}

/// An occurrence payload carrying a route to `[h; 16]`, naming `refs`.
fn route_payload(node: &str, h: u8, at: u64, refs: &[(&str, [u8; 32])]) -> Value {
    route_payload_on(node, h, at, HEAD, refs)
}

fn route_payload_on(
    node: &str,
    h: u8,
    at: u64,
    head: [u8; 32],
    refs: &[(&str, [u8; 32])],
) -> Value {
    let mut r = vec![("head", row_ref(&head))];
    for (role, id) in refs {
        r.push((role, row_ref(id)));
    }
    map(vec![
        ("asserted_at", Value::Uint(at)),
        ("author", t(IDENT)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(node)),
        ("device_class", t("server")),
        ("transport_destination", td(h)),
        ("refs", map(r)),
    ])
}

/// A `withdraws` payload: no route, names its target.
fn withdraw_payload(at: u64, target: [u8; 32]) -> Value {
    map(vec![
        ("asserted_at", Value::Uint(at)),
        ("author", t(IDENT)),
        (
            "refs",
            map(vec![("head", row_ref(&HEAD)), ("target", row_ref(&target))]),
        ),
    ])
}

/// A row of some other family, no refs.
fn plain_payload(at: u64) -> Value {
    map(vec![("asserted_at", Value::Uint(at)), ("author", t(IDENT))])
}

/// One really signed statement, `seed` picks the key.
fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, row_type, family, payload, vec![]).expect("sign")
}

fn occ(sub: &str, row_type: &str, payload: &Value) -> Vec<u8> {
    sign(0x11, IDENT, sub, row_type, OCC, payload)
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    assert!(d.put_edition2_statement(&a).await.expect("put"), "new");
    a.row_id
}

// ---- the route in force, through the store ----------------------------------

/// The identity reference of the key signing with `seed`: a node key's own
/// statement must be among a binding's voices, so the node key id IS the
/// signing key's reference.
fn key_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
        IDENT,
        NODE,
        "scores",
        "device:label",
        &plain_payload(1),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).unwrap().kid)
}

const SEED_A: u8 = 0x61;
const SEED_B: u8 = 0x62;

struct B<'a> {
    seed: u8,
    node: &'a str,
    row_type: &'a str,
    dest: u8,
    at: u64,
    head: [u8; 32],
    valid_until: Option<u64>,
    target: Option<[u8; 32]>,
}

/// Put a binding with BOTH voices (the author's, and the node key's own),
/// returning its row id.
async fn bind(d: &dyn FederationDirectory, b: &B<'_>) -> RowId {
    let mut p = route_payload_h(b.node, b.dest, b.at, b.head, b.target.as_slice());
    if let (Some(u), Value::Map(m)) = (b.valid_until, &mut p) {
        m.push((t("valid_until"), Value::Uint(u)));
    }
    let author = occ(b.node, b.row_type, &p);
    let own = sign(b.seed, b.node, b.node, b.row_type, OCC, &p);
    let id = put(d, &author).await;
    assert_eq!(id, put(d, &own).await);
    id
}

/// A held plain row to stand as a self-roster head.
async fn head(d: &dyn FederationDirectory, n: u64) -> [u8; 32] {
    put(
        d,
        &sign(
            0x22,
            IDENT,
            NODE,
            "scores",
            "device:label",
            &plain_payload(n),
        ),
    )
    .await
    .0
}

fn bnd<'a>(node: &'a str, dest: u8, at: u64, h: [u8; 32]) -> B<'a> {
    B {
        seed: SEED_A,
        node,
        row_type: "scores",
        dest,
        at,
        head: h,
        valid_until: None,
        target: None,
    }
}

async fn route(
    d: &dyn FederationDirectory,
    node: &str,
    st: KeyState,
    pinned: Option<&RowId>,
    now: i64,
) -> RouteAnswer {
    let none = BTreeSet::new();
    let ctx = RouteContext {
        now_ms: now,
        concluding: &none,
        past_limit: 10_000,
    };
    node_route(d, node, st, pinned, &ctx).await.unwrap()
}

fn in_force(a: RouteAnswer) -> (RowId, Box<ciris_persist::ask::route::NodeRoute>) {
    match a {
        RouteAnswer::InForce(r, n) => (r, n),
        other => panic!("expected InForce, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_route_is_in_force() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        let (id, r) = in_force(route(d.as_ref(), &n, KeyState::Live, None, 5_000).await);
        assert_eq!(id, a);
        assert_eq!(r.destination_hash, [1; 16]);
        // The facts read agrees, and carries no verdict.
        let facts = node_routes(d.as_ref(), &n).await.unwrap();
        assert_eq!(facts.len(), 1);
        assert!(facts[0].replaced_by.is_empty() && facts[0].withdrawn_by.is_empty());
        // No binding for another key.
        let other = key_ref(SEED_B);
        assert_eq!(
            route(d.as_ref(), &other, KeyState::Live, None, 5_000).await,
            RouteAnswer::None
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_superseded_route_is_replaced() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        let c = bind(
            d.as_ref(),
            &B {
                row_type: "supersedes",
                target: Some(a.0),
                ..bnd(&n, 3, 2_000, h)
            },
        )
        .await;
        let (id, r) = in_force(route(d.as_ref(), &n, KeyState::Live, None, 5_000).await);
        assert_eq!(id, c);
        assert_eq!(r.destination_hash, [3; 16]);
        let facts = node_routes(d.as_ref(), &n).await.unwrap();
        let old = facts.iter().find(|f| f.row == a).expect("old row listed");
        assert_eq!(old.replaced_by, vec![c]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawn_route_is_gone() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        let w = put(
            d.as_ref(),
            &occ(&n, "withdraws", &withdraw_payload(2_000, a.0)),
        )
        .await;
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Live, None, 5_000).await,
            RouteAnswer::None
        );
        let facts = node_routes(d.as_ref(), &n).await.unwrap();
        assert_eq!(facts[0].withdrawn_by, vec![w]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_unreplaced_bindings_are_contested_and_none_is_usable() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        // Later asserted, another destination, nothing names the first.
        let b = bind(d.as_ref(), &bnd(&n, 2, 9_000, h)).await;
        match route(d.as_ref(), &n, KeyState::Live, None, 20_000).await {
            RouteAnswer::Contested(set) => assert_eq!(set, BTreeSet::from([a, b])),
            other => panic!("expected Contested, got {other:?}"),
        }
        // A binding that names only the first leaves the second unreplaced.
        let c = bind(
            d.as_ref(),
            &B {
                row_type: "supersedes",
                target: Some(a.0),
                ..bnd(&n, 4, 10_000, h)
            },
        )
        .await;
        match route(d.as_ref(), &n, KeyState::Live, None, 20_000).await {
            RouteAnswer::Contested(set) => assert_eq!(set, BTreeSet::from([b, c])),
            other => panic!("expected Contested, got {other:?}"),
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pinned_binding_is_the_answer_whatever_else_is_held() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        let c = bind(
            d.as_ref(),
            &B {
                row_type: "supersedes",
                target: Some(a.0),
                ..bnd(&n, 3, 2_000, h)
            },
        )
        .await;
        match route(d.as_ref(), &n, KeyState::Live, Some(&a), 5_000).await {
            RouteAnswer::Pinned(id, r) => {
                assert_eq!(id, a, "the replaced row, as the bundle cites it");
                assert_eq!(r.destination_hash, [1; 16]);
            }
            other => panic!("expected Pinned, got {other:?}"),
        }
        // A lapsed key keeps its pinned seat; a revoked one has no route.
        assert!(matches!(
            route(d.as_ref(), &n, KeyState::Lapsed, Some(&c), 5_000).await,
            RouteAnswer::Pinned(..)
        ));
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Revoked, Some(&c), 5_000).await,
            RouteAnswer::None
        );
        // A pinned row not held: wait for it.
        let missing = RowId([0xCD; 32]);
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Live, Some(&missing), 5_000).await,
            RouteAnswer::Undecided(missing)
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn key_state_and_expiry_are_the_callers_inputs() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        let a = bind(
            d.as_ref(),
            &B {
                valid_until: Some(2_000),
                ..bnd(&n, 1, 1_000, h)
            },
        )
        .await;
        assert_eq!(
            in_force(route(d.as_ref(), &n, KeyState::Live, None, 1_500).await).0,
            a
        );
        // At or past its own end, at the instant the caller states.
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Live, None, 2_000).await,
            RouteAnswer::None
        );
        for st in [KeyState::Lapsed, KeyState::Revoked] {
            assert_eq!(
                route(d.as_ref(), &n, st, None, 1_500).await,
                RouteAnswer::None
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_past_the_store_cannot_tell_names_the_row_to_fetch() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        // `b` stands on a head that is not held: whether it names `a` is unknown.
        let unheld = [0xAB; 32];
        bind(d.as_ref(), &bnd(&n, 1, 1_000, h)).await;
        bind(d.as_ref(), &bnd(&n, 2, 2_000, unheld)).await;
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Live, None, 5_000).await,
            RouteAnswer::Undecided(RowId(unheld))
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_binding_without_the_nodes_own_statement_binds_nothing() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let n = key_ref(SEED_A);
        let h = head(d.as_ref(), 10).await;
        // Only the author's statement: the node key never signed it (Q4).
        let p = route_payload_h(&n, 1, 1_000, h, &[]);
        put(d.as_ref(), &occ(&n, "scores", &p)).await;
        assert_eq!(
            route(d.as_ref(), &n, KeyState::Live, None, 5_000).await,
            RouteAnswer::None
        );
    })
    .await;
}

fn at_hash(a: &NodesAt) -> BTreeSet<String> {
    a.in_force.iter().map(|h| h.node_key.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn node_at_returns_every_node_in_force_at_the_destination() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let (n1, n2) = (key_ref(SEED_A), key_ref(SEED_B));
        let h = head(d.as_ref(), 10).await;
        let a = bind(d.as_ref(), &bnd(&n1, 1, 1_000, h)).await;
        let none = BTreeSet::new();
        let ctx = RouteContext {
            now_ms: 5_000,
            concluding: &none,
            past_limit: 10_000,
        };
        let live = |_: &String| KeyState::Live;
        let unpinned = |_: &String| -> Option<RowId> { None };
        let one = node_at(d.as_ref(), [1; 16], &live, &unpinned, &ctx)
            .await
            .unwrap();
        assert_eq!(one.in_force.len(), 1);
        assert_eq!(one.in_force[0].row, a);
        assert_eq!(one.in_force[0].node_key, n1);
        assert!(
            node_at(d.as_ref(), [7; 16], &live, &unpinned, &ctx)
                .await
                .unwrap()
                == NodesAt::default()
        );
        // A second node states the same destination: both are returned, none
        // is chosen.
        bind(
            d.as_ref(),
            &B {
                seed: SEED_B,
                ..bnd(&n2, 1, 1_500, h)
            },
        )
        .await;
        let two = node_at(d.as_ref(), [1; 16], &live, &unpinned, &ctx)
            .await
            .unwrap();
        assert_eq!(at_hash(&two), BTreeSet::from([n1.clone(), n2.clone()]));
        // A revoked key is not usable at its destination.
        let revoke_n2 = |k: &String| {
            if *k == n2 {
                KeyState::Revoked
            } else {
                KeyState::Live
            }
        };
        let rest = node_at(d.as_ref(), [1; 16], &revoke_n2, &unpinned, &ctx)
            .await
            .unwrap();
        assert_eq!(at_hash(&rest), BTreeSet::from([n1]));
    })
    .await;
}

/// Every statement the feed holds, counted by paging `edition2_statements_since`
/// directly, and the cursor of the last. The engine imports the baked genesis
/// at boot, so a fresh engine's feed is not empty.
async fn feed_count(d: &dyn FederationDirectory) -> (usize, Option<StatementCursor>) {
    let mut n = 0;
    let mut cursor: Option<StatementCursor> = None;
    loop {
        let page = d
            .edition2_statements_since(cursor.as_ref(), 1000)
            .await
            .unwrap();
        let Some(last) = page.last() else { break };
        n += page.len();
        cursor = Some(last.cursor);
    }
    (n, cursor)
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_page_over_unrelated_statements() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        let (before, _) = feed_count(d.as_ref()).await;
        let a = put(
            d.as_ref(),
            &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
        )
        .await;
        put(
            d.as_ref(),
            &sign(
                0x22,
                IDENT,
                NODE,
                "scores",
                "device:label",
                &plain_payload(1_100),
            ),
        )
        .await;
        let c = put(
            d.as_ref(),
            &occ(
                NODE,
                "supersedes",
                &route_payload(NODE, 3, 2_000, &[("target", a.0)]),
            ),
        )
        .await;
        put(
            d.as_ref(),
            &sign(
                0x22,
                IDENT,
                NODE,
                "scores",
                "device:label",
                &plain_payload(2_100),
            ),
        )
        .await;
        let w = put(
            d.as_ref(),
            &occ(NODE, "withdraws", &withdraw_payload(3_000, c.0)),
        )
        .await;
        let (total, _) = feed_count(d.as_ref()).await;
        assert_eq!(total, before + 5, "five statements were added");

        // Page the WHOLE feed, genesis included, one statement at a time.
        let mut cursor: Option<StatementCursor> = None;
        let mut seen: Vec<(RowId, RouteChange)> = Vec::new();
        let mut pages = 0usize;
        loop {
            let page = node_routes_changed_since(d.as_ref(), cursor.as_ref(), 1)
                .await
                .unwrap();
            let Some(next) = page.next else {
                assert!(page.changes.is_empty(), "nothing examined, nothing kept");
                break;
            };
            pages += 1;
            // `next` moves on every page, kept or not.
            if let Some(prev) = cursor {
                assert!(next > prev, "the cursor advances (page {pages})");
            }
            // v62.8.0 — a presented occurrence row that binds a key examines
            // that key's lane again, so a page may report more than the
            // statement it holds, and a row may be reported again on a later
            // page: a caller treats a repeated row id as idempotent. Only the
            // first report of each row is kept here.
            for c in page.changes {
                if !seen.iter().any(|(r, _)| *r == c.0) {
                    seen.push(c);
                }
            }
            cursor = Some(next);
            assert!(pages <= total, "more pages than statements ({total})");
        }
        assert_eq!(pages, total, "one page per statement examined");

        let mine = [a, c, w];
        let ours: Vec<&(RowId, RouteChange)> =
            seen.iter().filter(|(r, _)| mine.contains(r)).collect();
        assert_eq!(ours.len(), 3, "seen: {seen:?}");
        assert_eq!(ours[0].0, a);
        assert!(matches!(&ours[0].1, RouteChange::Published { node_key } if node_key == NODE));
        assert_eq!(ours[1].0, c);
        assert!(matches!(&ours[1].1, RouteChange::Superseded { previous, .. } if *previous == a));
        assert_eq!(ours[2].0, w);
        assert!(matches!(&ours[2].1, RouteChange::Withdrawn { target, .. } if *target == c));
        // Whatever else the feed kept came from the baked genesis, before ours:
        // every such row is an occurrence row published at the seat's own node key.
        let first_mine = seen.iter().position(|(r, _)| *r == a).unwrap();
        for (i, (r, ch)) in seen
            .iter()
            .enumerate()
            .filter(|(_, (r, _))| !mine.contains(r))
        {
            assert!(i < first_mine, "foreign change {r:?} after ours");
            assert!(
                matches!(ch, RouteChange::Published { node_key } if node_key != NODE),
                "foreign change {r:?}: {ch:?}"
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_with_two_statements_is_one_change_per_page() {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let eng = engine().await;
        let d = eng.federation_directory();
        // Start after the baked genesis the engine imported at boot.
        let (_, base) = feed_count(d.as_ref()).await;
        let p = route_payload(NODE, 1, 1_000, &[]);
        // The author's statement and the node key's, over one payload.
        let a = put(d.as_ref(), &occ(NODE, "scores", &p)).await;
        let a2 = put(d.as_ref(), &sign(0x33, NODE, NODE, "scores", OCC, &p)).await;
        assert_eq!(a, a2, "one row, two statements");
        let page = node_routes_changed_since(d.as_ref(), base.as_ref(), 1000)
            .await
            .unwrap();
        let ids: Vec<RowId> = page.changes.iter().map(|(r, _)| *r).collect();
        assert_eq!(ids, vec![a], "one page, one entry for the row: {ids:?}");
        assert!(page.not_presentable.is_empty());
        // With a limit of 1 the row's two statements fall on two pages: it is
        // reported on each (idempotent), and `next` moves on.
        let first = node_routes_changed_since(d.as_ref(), base.as_ref(), 1)
            .await
            .unwrap();
        let second = node_routes_changed_since(d.as_ref(), first.next.as_ref(), 1)
            .await
            .unwrap();
        assert!(second.next > first.next);
        for (n, pg) in [first, second].iter().enumerate() {
            let ids: Vec<RowId> = pg.changes.iter().map(|(r, _)| *r).collect();
            assert_eq!(ids, vec![a], "page {n}: {ids:?}");
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_item_names_the_row_and_its_class() {
    let cases: [(&str, FeedClass); 8] = [
        ("accord:lifecycle", FeedClass::Accord),
        ("chat:.", FeedClass::Chat),
        ("file:.version", FeedClass::File),
        ("key:record", FeedClass::Identity),
        ("group:roster", FeedClass::Membership),
        ("consent:.kind", FeedClass::Membership),
        ("device:label", FeedClass::Rest),
        // Not in the table and not registered: Rest, never an error.
        ("not:a:registered:family", FeedClass::Rest),
    ];
    for (family, class) in cases {
        let bytes = sign(0x44, IDENT, NODE, "scores", family, &plain_payload(1_000));
        let item = feed_item(&bytes).unwrap();
        let a = decode_statement(&bytes).unwrap();
        assert_eq!(item.row, a.row_id, "{family}");
        assert_eq!(item.statement_id, a.statement_id, "{family}");
        assert_eq!(item.class, class, "{family}");
        // v62.0.2 — the family as signed, so a host tells a grant from a
        // removal within one class.
        assert_eq!(item.family, a.family.to_string(), "{family}");
        assert_eq!(item.family, family, "{family}");
        assert_eq!(item.dimension, None, "{family}: the payload states none");
        assert_eq!(
            item.size,
            bytes.len(),
            "{family}: the statement's encoded length"
        );
    }
    // A row that states its dimension: two kinds under one family header.
    for dim in ["membership:removal:v1", "membership:proposal:v1"] {
        let payload = map(vec![
            ("asserted_at", Value::Uint(1_000)),
            ("author", t(IDENT)),
            ("dimension", t(dim)),
        ]);
        let bytes = sign(0x44, IDENT, NODE, "scores", "membership:.stage", &payload);
        let item = feed_item(&bytes).unwrap();
        assert_eq!(item.family, "membership:.stage");
        assert_eq!(item.dimension.as_deref(), Some(dim));
        assert_eq!(item.class, FeedClass::Membership);
    }
    assert!(matches!(
        feed_item(b"not a statement"),
        Err(ReadError::NotARowStatement)
    ));
}

#[test]
fn the_class_is_an_exact_match_on_the_family() {
    assert_eq!(feed_class_of("key:record"), FeedClass::Identity);
    // A prefix, a suffix and a substring of a table entry are not it.
    assert_eq!(feed_class_of("key:record:x"), FeedClass::Rest);
    assert_eq!(feed_class_of("key"), FeedClass::Rest);
    assert_eq!(feed_class_of("xkey:record"), FeedClass::Rest);
    assert_eq!(feed_class_of("consent"), FeedClass::Rest);
    assert_eq!(feed_class_of("mls:commit"), FeedClass::Membership);
    assert_eq!(feed_class_of(""), FeedClass::Rest);
    assert!(FeedClass::Identity < FeedClass::Accord && FeedClass::Accord < FeedClass::Membership);
    assert!(FeedClass::Membership < FeedClass::Chat && FeedClass::Chat < FeedClass::Rest);
    assert!(FeedClass::Rest < FeedClass::File, "bulk is served last");
    assert_eq!(FeedClass::Identity as u8, 0);
    assert_eq!(FeedClass::Accord as u8, 1);
    assert_eq!(FeedClass::Membership as u8, 2);
    assert_eq!(FeedClass::Chat as u8, 3);
    assert_eq!(FeedClass::Rest as u8, 4);
    assert_eq!(FeedClass::File as u8, 5);
}

#[test]
fn every_family_in_the_table_is_registered_once() {
    let mut seen = BTreeSet::new();
    for (family, class) in FEED_CLASSES {
        assert!(
            is_registered_family_id(family),
            "`{family}` is not a registered family id"
        );
        assert!(seen.insert(*family), "`{family}` listed twice");
        assert_ne!(*class, FeedClass::Rest, "`{family}`: Rest is the default");
        assert_eq!(feed_class_of(family), *class);
    }
}
