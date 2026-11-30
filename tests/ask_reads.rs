//! Lane READS: `ask::reads`, the host's reads over held rows: a node's route,
//! the nodes at a destination, route changes since a cursor, and the feed's
//! row id and class.
//!
//! Rows are really signed (`sign_row_statement`, a composite test key), decoded
//! with `rows::decode_statement` and written with `put_edition2_statement`, the
//! store-level write the door ends in; no door is run and no signature check is
//! faked. Signing is done in plain functions so no signer is held across an
//! await (the ML-DSA key is large for a 2 MiB test-thread stack).

use ciris_persist::ask::reads::{
    feed_class_of, feed_item, node_at, node_route, node_routes, node_routes_changed_since,
    FeedClass, ReadError, RouteAnswer, FEED_CLASSES,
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
const NODE2: &str = "urn:ietf:params:oauth:ckt:sha-256:node-two";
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

/// An occurrence payload carrying a route to `[h; 16]`, naming `refs`.
fn route_payload(node: &str, h: u8, at: u64, refs: &[(&str, [u8; 32])]) -> Value {
    let mut r = vec![("head", row_ref(&HEAD))];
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

fn one(a: RouteAnswer) -> ciris_persist::ask::reads::HeldRoute {
    match a {
        RouteAnswer::One(h) => *h,
        other => panic!("expected One, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_route_is_one() {
    let eng = engine().await;
    let d = eng.federation_directory();
    let a = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
    )
    .await;
    let h = one(node_route(d.as_ref(), NODE).await.unwrap());
    assert_eq!(h.row, a);
    assert_eq!(h.route.destination_hash, [1; 16]);
    assert!(h.replaced_by.is_empty() && h.withdrawn_by.is_empty());
    assert_eq!(node_routes(d.as_ref(), NODE).await.unwrap().len(), 1);
    // Another node key reads nothing.
    assert_eq!(
        node_route(d.as_ref(), NODE2).await.unwrap(),
        RouteAnswer::None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_unrelated_routes_are_several_and_none_is_picked() {
    let eng = engine().await;
    let d = eng.federation_directory();
    let a = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
    )
    .await;
    // Later asserted, different destination: nothing names the first.
    let b = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 2, 9_000, &[])),
    )
    .await;
    match node_route(d.as_ref(), NODE).await.unwrap() {
        RouteAnswer::Several(v) => {
            let ids: BTreeSet<RowId> = v.iter().map(|h| h.row).collect();
            assert_eq!(ids, BTreeSet::from([a, b]));
        }
        other => panic!("expected Several, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_superseding_row_replaces_the_first() {
    let eng = engine().await;
    let d = eng.federation_directory();
    let a = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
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
    let h = one(node_route(d.as_ref(), NODE).await.unwrap());
    assert_eq!(h.row, c);
    assert!(h.replaced_by.is_empty());
    let all = node_routes(d.as_ref(), NODE).await.unwrap();
    assert_eq!(all.len(), 2);
    let old = all.iter().find(|h| h.row == a).expect("old row listed");
    assert_eq!(old.replaced_by, vec![c]);
    assert!(old.withdrawn_by.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_leaves_none() {
    let eng = engine().await;
    let d = eng.federation_directory();
    let a = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
    )
    .await;
    let w = put(
        d.as_ref(),
        &occ(NODE, "withdraws", &withdraw_payload(2_000, a.0)),
    )
    .await;
    assert_eq!(
        node_route(d.as_ref(), NODE).await.unwrap(),
        RouteAnswer::None
    );
    let all = node_routes(d.as_ref(), NODE).await.unwrap();
    assert_eq!(all.len(), 1, "the withdraws row is not itself a route");
    assert_eq!(all[0].row, a);
    assert_eq!(all[0].withdrawn_by, vec![w]);
}

#[tokio::test(flavor = "multi_thread")]
async fn node_at_one_claimant_and_two() {
    let eng = engine().await;
    let d = eng.federation_directory();
    let a = put(
        d.as_ref(),
        &occ(NODE, "scores", &route_payload(NODE, 1, 1_000, &[])),
    )
    .await;
    let h = one(node_at(d.as_ref(), [1; 16]).await.unwrap());
    assert_eq!(h.row, a);
    assert_eq!(h.route.node_key, NODE);
    assert_eq!(
        node_at(d.as_ref(), [7; 16]).await.unwrap(),
        RouteAnswer::None
    );
    // A second node states the same destination: two claimants.
    let b = put(
        d.as_ref(),
        &occ(NODE2, "scores", &route_payload(NODE2, 1, 1_500, &[])),
    )
    .await;
    match node_at(d.as_ref(), [1; 16]).await.unwrap() {
        RouteAnswer::Several(v) => {
            let ids: BTreeSet<RowId> = v.iter().map(|h| h.row).collect();
            assert_eq!(ids, BTreeSet::from([a, b]));
        }
        other => panic!("expected Several, got {other:?}"),
    }
    // A superseding row at another destination frees the first one.
    let c = put(
        d.as_ref(),
        &occ(
            NODE2,
            "supersedes",
            &route_payload(NODE2, 2, 2_000, &[("target", b.0)]),
        ),
    )
    .await;
    assert_eq!(one(node_at(d.as_ref(), [1; 16]).await.unwrap()).row, a);
    assert_eq!(one(node_at(d.as_ref(), [2; 16]).await.unwrap()).row, c);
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
        assert!(page.changes.len() <= 1);
        seen.extend(page.changes);
        cursor = Some(next);
        assert!(pages <= total, "more pages than statements ({total})");
    }
    assert_eq!(pages, total, "one page per statement examined");

    let mine = [a, c, w];
    let ours: Vec<&(RowId, RouteChange)> = seen.iter().filter(|(r, _)| mine.contains(r)).collect();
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
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_with_two_statements_is_one_change_per_page() {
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
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_item_names_the_row_and_its_class() {
    let cases: [(&str, FeedClass); 5] = [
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
    assert_eq!(feed_class_of(""), FeedClass::Rest);
    assert!(FeedClass::Identity < FeedClass::Membership && FeedClass::Membership < FeedClass::Rest);
    assert_eq!(FeedClass::Identity as u8, 0);
    assert_eq!(FeedClass::Membership as u8, 1);
    assert_eq!(FeedClass::Rest as u8, 2);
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
