//! Witnesses for `Engine::relay_candidates` (CIRISEdge#1108): the full sync
//! of the nodes an Edge seat may refer a peer to as a relay, on BOTH backends.
//!
//! Every node is a real engine: a node's key record and route row are made by
//! `register_self_federation_key` and `publish_bind`, an owner binding by
//! `submit_owner_binding`, and the rows are carried into one hub store through
//! the statement door. The serve seat is the baked genesis's own. The rule
//! (one condition: a route in force) and its non-conditions (owner, phone,
//! opt-out) are also witnessed on the rule itself (`ask::relay` unit tests):
//! no producer writes an opt-out.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::reads::node_routes_changed_since;
use ciris_persist::ask::relay::{CandidateKind, Cursor, RelayCandidate};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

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

/// A node prepared by `register_self_federation_key` and `publish_bind`:
/// its key record and its route row stating `scope`.
async fn node_route_stating(seed: u8, dsn: &str, scope: &str, class: &str) -> (World, RowId) {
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
        device_class: class.into(),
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

/// Carry every row statement `from` holds into `to` through the door.
async fn carry(from: &Engine, to: &Engine) {
    let fd = from.federation_directory();
    let mut cur = None;
    loop {
        let page = fd
            .edition2_statements_since(cur.as_ref(), 500)
            .await
            .expect("feed");
        if page.is_empty() {
            break;
        }
        for s in &page {
            if RowId::of_statement(&s.bytes).is_none() {
                continue;
            }
            if let Err(e) = to.put_edition2_statement(&s.bytes, None).await {
                eprintln!("carry: {e}");
            }
        }
        cur = page.last().map(|s| s.cursor);
    }
}

/// An owned node with a route: the node, carried into `hub`.
async fn owned_home(hub: &Engine, seed: u8) -> String {
    let (n, _) = node_route_stating(seed, "sqlite::memory:", "federation", "server").await;
    let owner = world(seed.wrapping_add(1)).await;
    own_it(&n, &owner, "federation").await;
    carry(&n.eng, hub).await;
    n.iref.clone()
}

/// Every candidate of the hub, paged by `limit`, and how many pages it took.
async fn all(hub: &Engine, limit: usize) -> (Vec<RelayCandidate>, usize) {
    let mut out = Vec::new();
    let mut pages = 0;
    let mut cursor: Option<Cursor> = None;
    loop {
        let page = hub
            .relay_candidates(cursor.clone(), limit)
            .await
            .expect("relay_candidates");
        assert!(page.items.len() <= limit);
        pages += 1;
        out.extend(page.items);
        match page.next {
            Some(c) => cursor = Some(c),
            None => return (out, pages),
        }
        assert!(pages < 50, "the pages do not end");
    }
}

fn find<'a>(c: &'a [RelayCandidate], kid: &str) -> Option<&'a RelayCandidate> {
    c.iter().find(|x| x.node_kid == kid)
}

// ---- an eligible home, and who is left out -----------------------------------

async fn listed_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    let home = owned_home(&hub, 0x40).await;
    // An anonymous node: a route, and nobody owns it.
    let (anon, _) = node_route_stating(0x50, "sqlite::memory:", "federation", "phone").await;
    carry(&anon.eng, &hub).await;
    // An owned node that never announced: no route row at all.
    let quiet = world(0x60).await;
    quiet
        .eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let quiet_owner = world(0x61).await;
    own_it(&quiet, &quiet_owner, "federation").await;
    carry(&quiet.eng, &hub).await;

    let (c, _) = all(&hub, 100).await;
    let h = find(&c, &home).expect("the eligible home is listed");
    assert_eq!(h.kind, CandidateKind::Home);
    assert!(h.facts.owner.is_some());
    assert!(h.facts.occurrence_live && h.facts.transport_destination);
    assert!(!h.facts.opted_out && !h.facts.holds_serve_seat);
    assert_eq!(h.device_class, "server");
    assert_eq!(h.facts.device_class.as_deref(), Some("server"));
    assert_eq!(h.routes.len(), 1);
    assert_eq!(h.routes[0].route.node_key, home);
    // No owner binding, a phone: LISTED (CC 5.4.3: a route in force is all
    // that is asked); the facts say so.
    let a = find(&c, &anon.iref).expect("an unowned phone with a route is listed");
    assert!(a.facts.owner.is_none());
    assert_eq!(a.device_class, "phone");
    // Owned, no route: left out.
    assert!(
        find(&c, &quiet.iref).is_none(),
        "a node with no route is listed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_in_force_is_listed_owner_or_not_sqlite() {
    listed_on("sqlite::memory:").await;
}

// ---- the serve seat ------------------------------------------------------------

async fn seat_on(dsn: &str) {
    let hub = world_on(0x31, dsn).await.eng;
    let seat_key = {
        let rec = ciris_persist::ask::rows::decode_statement(
            &std::fs::read(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/vectors/genesis/humanity-accord-v1/package/seat-record-0.cose"),
            )
            .expect("seat record"),
        )
        .expect("decodes");
        rec.sub
    };
    let (c, _) = all(&hub, 100).await;
    let s = find(&c, &seat_key).expect("the serve seat is listed");
    assert_eq!(s.kind, CandidateKind::ServeSeat);
    assert!(s.facts.holds_serve_seat);
    assert!(s.facts.owner.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_serve_seat_is_listed_as_a_serve_seat_sqlite() {
    seat_on("sqlite::memory:").await;
}

// ---- paging ---------------------------------------------------------------------

async fn paging_on(dsn: &str) {
    let hub = world_on(0x32, dsn).await.eng;
    let mut want = Vec::new();
    for seed in [0x41u8, 0x43, 0x45, 0x47, 0x49] {
        want.push(owned_home(&hub, seed).await);
    }
    let (whole, _) = all(&hub, 500).await;
    let seat = whole
        .iter()
        .find(|c| c.kind == CandidateKind::ServeSeat)
        .expect("the seat")
        .node_kid
        .clone();
    want.push(seat);
    want.sort();
    let (paged, pages) = all(&hub, 2).await;
    let got: Vec<String> = paged.iter().map(|c| c.node_kid.clone()).collect();
    assert!(pages >= 3, "{pages} pages");
    assert_eq!(got, want, "each node once, in key order");
    let whole_kids: Vec<String> = whole.iter().map(|c| c.node_kid.clone()).collect();
    assert_eq!(whole_kids, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn paging_returns_each_node_once_in_key_order_sqlite() {
    paging_on("sqlite::memory:").await;
}

// ---- the delta -------------------------------------------------------------------

async fn delta_on(dsn: &str) {
    let hub = world_on(0x33, dsn).await.eng;
    let first = owned_home(&hub, 0x41).await;
    let d = hub.federation_directory();
    let before = node_routes_changed_since(d.as_ref(), None, 1000)
        .await
        .expect("feed");
    let (c, _) = all(&hub, 100).await;
    let row = find(&c, &first).expect("listed").routes[0].row;
    assert!(
        before.changes.iter().any(|(r, _)| *r == row),
        "the node's route row shows in the feed"
    );
    // A second node lands later: only it shows since the cursor.
    let second = owned_home(&hub, 0x43).await;
    let after = node_routes_changed_since(d.as_ref(), before.next.as_ref(), 1000)
        .await
        .expect("feed");
    let (c, _) = all(&hub, 100).await;
    let row2 = find(&c, &second).expect("listed").routes[0].row;
    assert!(after.changes.iter().any(|(r, _)| *r == row2));
    assert!(!after.changes.iter().any(|(r, _)| *r == row));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_that_changes_shows_in_node_routes_changed_since_sqlite() {
    delta_on("sqlite::memory:").await;
}

// ---- postgres -----------------------------------------------------------------------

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

#[cfg(feature = "postgres")]
macro_rules! pg_twin {
    ($name:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            let Some((dsn, base, name)) = fresh_pg().await else {
                // A skipped leg is loud: the probe log must show it ran.
                panic!(concat!(
                    stringify!($name),
                    ": CIRIS_PERSIST_TEST_PG_URL unset, the postgres leg did not run"
                ));
            };
            eprintln!(concat!(stringify!($name), ": running on postgres"));
            $body(&dsn).await;
            drop_pg(&base, &name).await;
        }
    };
}

#[cfg(feature = "postgres")]
pg_twin!(a_route_in_force_is_listed_owner_or_not_postgres, listed_on);
#[cfg(feature = "postgres")]
pg_twin!(a_serve_seat_is_listed_as_a_serve_seat_postgres, seat_on);
#[cfg(feature = "postgres")]
pg_twin!(
    paging_returns_each_node_once_in_key_order_postgres,
    paging_on
);
#[cfg(feature = "postgres")]
pg_twin!(
    a_route_that_changes_shows_in_node_routes_changed_since_postgres,
    delta_on
);
