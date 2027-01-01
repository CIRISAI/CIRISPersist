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
            .unwrap_or_else(|e| {
                eprintln!("panicked-detail relay_candidates: {e:?}");
                panic!("relay_candidates failed")
            });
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

// ---- a node that opts out of relaying is still listed --------------------------

mod raw {
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::federation::FederationDirectory;
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::{row_ref, sign_row_statement};

    pub const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
    pub const OCC: &str = "identity:occurrence";

    fn t(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    fn map(v: Vec<(&str, Value)>) -> Value {
        Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
    }

    fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, p: &Value) -> Vec<u8> {
        let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(
            &[seed ^ 0x55; 32],
            &[seed; 32],
        );
        sign_row_statement(&key, iss, sub, row_type, family, p, vec![]).expect("sign")
    }

    async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
        let a = decode_statement(bytes).expect("decode");
        d.put_edition2_statement(&a).await.expect("put");
        a.row_id
    }

    pub fn key_ref(seed: u8) -> String {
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

    /// A live node key (record valid far into the future) and one binding of
    /// it to `[dest; 16]` whose SIGNED payload carries
    /// `"onion_relay": {"opt_out": true}`, both voices.
    pub async fn node(
        d: &dyn FederationDirectory,
        seed: u8,
        dest: u8,
        announce: bool,
        opt_out: bool,
    ) -> String {
        let node = key_ref(seed);
        put(
            d,
            &sign(
                seed,
                &node,
                &node,
                "attests",
                "key:record",
                &map(vec![
                    ("asserted_at", Value::Uint(1_000)),
                    ("valid_until", Value::Uint(4_000_000_000_000)),
                    (
                        "identity_type",
                        Value::Tag(258, Box::new(Value::Array(vec![t("node")]))),
                    ),
                ]),
            ),
        )
        .await;
        let head = put(
            d,
            &sign(
                0x22,
                IDENT,
                &node,
                "scores",
                "device:label",
                &map(vec![("asserted_at", Value::Uint(10)), ("author", t(IDENT))]),
            ),
        )
        .await
        .0;
        let td = map(vec![
            ("reticulum_x25519_pubkey", Value::Bytes(vec![dest; 32])),
            ("reticulum_ed25519_pubkey", Value::Bytes(vec![dest; 32])),
            ("app_name", t("ciris")),
            ("aspects", Value::Array(vec![t("mesh")])),
            ("destination_hash", Value::Bytes(vec![dest; 16])),
        ]);
        let mut m = vec![
            ("asserted_at", Value::Uint(2_000)),
            ("author", t(IDENT)),
            ("identity_key_id", t(IDENT)),
            ("occurrence_key_id", t(&node)),
            ("device_class", t("laptop")),
            ("refs", map(vec![("head", row_ref(&head))])),
        ];
        if announce {
            m.push(("transport_destination", td));
        }
        if opt_out {
            m.push(("onion_relay", map(vec![("opt_out", Value::Bool(true))])));
        }
        let p = map(m);
        let author = sign(0x11, IDENT, &node, "scores", OCC, &p);
        let own = sign(seed, &node, &node, "scores", OCC, &p);
        let id = put(d, &author).await;
        assert_eq!(id, put(d, &own).await);
        node
    }
}

async fn opt_out_on(dsn: &str) {
    // The rows are written at the store, below the door, by keys with no
    // provable identity: they are read as stored.
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let hub = world_on(0x34, dsn).await.eng;
        let d = hub.federation_directory();
        let node = raw::node(d.as_ref(), 0x71, 9, true, true).await;
        let (c, _) = all(&hub, 100).await;
        let n = find(&c, &node).expect("an opted-out node with a route in force is listed");
        assert!(n.facts.opted_out, "the signed marker is presented");
        assert!(n.routes[0].route.onion_relay_opt_out);
        assert!(n.facts.owner.is_none());
        assert_eq!(n.device_class, "laptop");
        // The baked serve seat carries no marker: it is not opted out.
        let seat = c
            .iter()
            .find(|c| c.kind == CandidateKind::ServeSeat)
            .expect("seat");
        assert!(!seat.facts.opted_out);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_opted_out_node_is_listed_with_the_fact_sqlite() {
    opt_out_on("sqlite::memory:").await;
}

// ---- the plan: the page read is an index search ----------------------------------

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "it asks SQLite itself, its tables or its plans (#1389)"
)]
async fn the_page_read_is_an_index_search_on_sqlite() {
    use ciris_persist::federation::edition2::store::SUBS_OF_FAMILY_SQLITE;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("plan.db");
    let dsn = format!("sqlite:///{}", path.display());
    let _e = world_on(0x35, &dsn).await;
    let conn = rusqlite::Connection::open(&path).expect("open the file");
    let mut st = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {SUBS_OF_FAMILY_SQLITE}"))
        .expect("explain");
    let plan: Vec<String> = st
        .query_map(rusqlite::params!["identity:occurrence", "", 500], |r| {
            r.get::<_, String>(3)
        })
        .expect("plan")
        .map(Result::unwrap)
        .collect();
    println!("SQLITE PLAN {plan:?}");
    assert!(
        plan.iter().any(|d| d.contains("ceg_statements_family_sub")
            && d.contains("family=?")
            && d.contains("sub>?")),
        "the (family, sub) index answers the page as a range search: {plan:?}"
    );
    assert!(
        !plan.iter().any(|d| d.starts_with("SCAN ceg_statements")),
        "no table scan: {plan:?}"
    );
}

#[cfg(feature = "postgres")]
async fn pg_plan_on(dsn: &str) {
    use ciris_persist::federation::edition2::store::SUBS_OF_FAMILY_POSTGRES;
    let _e = world_on(0x36, dsn).await; // runs the migrations
    let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    // A table this small is seq-scanned whatever the indexes are; the question
    // is whether the index CAN answer, so seq scans are off.
    client
        .batch_execute("SET enable_seqscan = off")
        .await
        .expect("set");
    let sql = SUBS_OF_FAMILY_POSTGRES
        .replace("$1", "'identity:occurrence'")
        .replace("$2", "''")
        .replace("$3", "500");
    let rows = client
        .query(&format!("EXPLAIN {sql}"), &[])
        .await
        .expect("explain");
    let plan: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    println!("PG PLAN {plan:?}");
    assert!(
        plan.iter().any(|l| l.contains("ceg_statements_family_sub")),
        "the (family, sub) index answers the page: {plan:?}"
    );
}

// ---- the owner is information; a failure is never "unowned" -----------------------

fn backend() -> Box<ciris_persist::federation::Error> {
    Box::new(ciris_persist::federation::Error::Backend("down".into()))
}

#[test]
fn the_owner_is_unknown_only_for_waiting_and_a_missing_founding() {
    use ciris_persist::ask::audience::AudienceError as A;
    use ciris_persist::ask::relay::owner_read;
    use ciris_persist::ask::seats::{AskError, PresentFault};
    use ciris_persist::present::seat::SeatPresentError;
    assert_eq!(owner_read(Ok(Some("o".into()))).unwrap(), Some("o".into()));
    assert_eq!(owner_read(Err(A::Waiting { lacks: vec![] })).unwrap(), None);
    let founding = AskError::Present {
        row: RowId([0; 32]),
        error: PresentFault::Seat(SeatPresentError::NoSelfRosterFounding),
    };
    assert_eq!(owner_read(Err(A::Seats(Box::new(founding)))).unwrap(), None);
}

#[test]
fn every_other_owner_failure_fails_the_read() {
    use ciris_persist::ask::audience::AudienceError as A;
    use ciris_persist::ask::relay::owner_read;
    use ciris_persist::ask::rows::Error as R;
    use ciris_persist::ask::seats::AskError;
    let cases: Vec<A> = vec![
        A::Gather(R::Directory(backend())),
        A::Gather(R::Undecodable {
            row: RowId([1; 32]),
            why: "x",
        }),
        A::Seats(Box::new(AskError::Directory(backend()))),
        A::Seats(Box::new(AskError::Gather(R::Directory(backend())))),
        A::Seats(Box::new(AskError::Gather(R::Undecodable {
            row: RowId([2; 32]),
            why: "x",
        }))),
        A::Seats(Box::new(AskError::Undecided { what: "x" })),
        A::Bundles(Box::new(
            ciris_persist::ask::accord::AccordError::Directory(backend()),
        )),
        A::SignedObject(RowId([3; 32])),
    ];
    for c in cases {
        let shown = format!("{c:?}");
        assert!(
            owner_read(Err(c)).is_err(),
            "{shown} read as an unowned node"
        );
    }
}

// ---- the route answer decides who is listed, and the label ----------------------

fn some_route() -> ciris_persist::ask::route::NodeRoute {
    ciris_persist::ask::route::NodeRoute {
        node_key: "n".into(),
        identity: "i".into(),
        device_class: "phone".into(),
        reticulum_x25519_pubkey: [1; 32],
        reticulum_ed25519_pubkey: [2; 32],
        destination_hash: [3; 16],
        app_name: "ciris".into(),
        aspects: vec!["mesh".into()],
        transit_xwing_pubkey: None,
        onion_hop_xwing_pubkey: None,
        onion_relay_opt_out: false,
        hop_key_ignored_under_opt_out: false,
        onion_relay_malformed: false,
        dial_hints: None,
        dial_hints_malformed: false,
        head: RowId([4; 32]),
        row_id: RowId([5; 32]),
        statements: Vec::new(),
        asserted_at_ms: 1,
        valid_until_ms: None,
    }
}

#[test]
fn only_a_route_in_force_or_pinned_is_listed_and_a_seat_is_labelled() {
    use ciris_persist::ask::reads::RouteAnswer as A;
    use ciris_persist::ask::relay::{
        eligible_for_relay_referral, kind_of, live_route, route_facts,
    };
    use ciris_persist::ask::route_read::RouteReadError as E;
    use std::collections::BTreeSet;
    let row = RowId([5; 32]);
    let arms: Vec<(&str, Result<A, E>, bool)> = vec![
        ("InForce", Ok(A::InForce(row, Box::new(some_route()))), true),
        ("Pinned", Ok(A::Pinned(row, Box::new(some_route()))), true),
        ("None", Ok(A::None), false),
        ("Contested", Ok(A::Contested(BTreeSet::from([row]))), false),
        ("Undecided", Ok(A::Undecided(row)), false),
        (
            "Waiting",
            Err(E::Waiting {
                lacks: vec![row],
                not_presentable: vec![],
            }),
            false,
        ),
        (
            "Undecided error",
            Err(E::Undecided {
                what: "x".into(),
                row: None,
            }),
            false,
        ),
    ];
    for (name, answer, listed) in arms {
        for seat in [false, true] {
            let live = live_route(answer_clone(&answer)).expect("an arm that is not a failure");
            let f = route_facts(None, seat, live.as_ref().map(|(_, r)| r.as_ref()));
            assert_eq!(
                eligible_for_relay_referral(&f),
                listed,
                "{name} seat={seat}"
            );
            if listed {
                assert_eq!(f.device_class.as_deref(), Some("phone"), "{name}");
                assert_eq!(
                    kind_of(&f),
                    if seat {
                        CandidateKind::ServeSeat
                    } else {
                        CandidateKind::Home
                    },
                    "{name} seat={seat}"
                );
            }
        }
    }
    // Any other failure fails the read.
    let failed = live_route(Err(E::Read(
        ciris_persist::ask::reads::ReadError::Directory(backend()),
    )));
    assert!(failed.is_err());
}

fn answer_clone(
    a: &Result<
        ciris_persist::ask::reads::RouteAnswer,
        ciris_persist::ask::route_read::RouteReadError,
    >,
) -> Result<ciris_persist::ask::reads::RouteAnswer, ciris_persist::ask::route_read::RouteReadError>
{
    use ciris_persist::ask::route_read::RouteReadError as E;
    match a {
        Ok(x) => Ok(x.clone()),
        Err(E::Waiting {
            lacks,
            not_presentable,
        }) => Err(E::Waiting {
            lacks: lacks.clone(),
            not_presentable: not_presentable.clone(),
        }),
        Err(E::Undecided { what, row }) => Err(E::Undecided {
            what: what.clone(),
            row: *row,
        }),
        Err(_) => unreachable!("the table holds only these"),
    }
}

// ---- raw nodes: byte order, the examine bound, ineligible nodes between ------------

async fn raw_paging_on(dsn: &str) {
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let hub = world_on(0x37, dsn).await.eng;
        let d = hub.federation_directory();
        let mut announced = Vec::new();
        let mut silent = Vec::new();
        for (i, seed) in (0x80u8..0x8E).enumerate() {
            // Every third node states an occurrence with no transport: it is
            // enumerated and examined, and is not a candidate.
            let announce = i % 3 != 2;
            let k = raw::node(d.as_ref(), seed, seed, announce, false).await;
            if announce {
                announced.push(k);
            } else {
                silent.push(k);
            }
        }
        let mut seat_and_all: Vec<String> = announced.clone();
        let (whole, _) = all(&hub, 500).await;
        let seat = whole
            .iter()
            .find(|c| c.kind == CandidateKind::ServeSeat)
            .expect("seat")
            .node_kid
            .clone();
        seat_and_all.push(seat);
        seat_and_all.sort();
        // The keys are base64url: byte order is not case-insensitive order, so
        // a store that sorts by locale would disagree with this expectation.
        let mut folded = seat_and_all.clone();
        folded.sort_by_key(|k| k.to_lowercase());
        assert_ne!(
            folded, seat_and_all,
            "the fixture keys do not tell byte order from locale order"
        );
        let got: Vec<String> = whole.iter().map(|c| c.node_kid.clone()).collect();
        assert_eq!(got, seat_and_all, "byte order, the silent nodes left out");
        for k in &silent {
            assert!(find(&whole, k).is_none(), "a node with no route is listed");
        }
        // Small pages: each node once.
        let (paged, pages) = all(&hub, 3).await;
        let got: Vec<String> = paged.iter().map(|c| c.node_kid.clone()).collect();
        assert!(pages >= 3, "{pages} pages");
        assert_eq!(got, seat_and_all);
        // The examine bound: three nodes a call, any limit; the cursor walks on.
        let dirs = hub.federation_directory();
        let mut cursor: Option<Cursor> = None;
        let mut got = Vec::new();
        let mut calls = 0;
        let mut short_with_cursor = false;
        loop {
            let page = ciris_persist::ask::relay::relay_candidates_bounded(
                dirs.as_ref(),
                chrono::Utc::now().timestamp_millis(),
                None,
                cursor.as_ref(),
                500,
                3,
            )
            .await
            .expect("bounded");
            calls += 1;
            assert!(page.items.len() <= 3);
            short_with_cursor |= page.next.is_some() && page.items.len() < 3;
            got.extend(page.items.iter().map(|c| c.node_kid.clone()));
            match page.next {
                Some(c) => cursor = Some(c),
                None => break,
            }
            assert!(calls < 60);
        }
        assert_eq!(
            got, seat_and_all,
            "the bound loses nothing and repeats nothing"
        );
        assert!(calls >= 5, "{calls} calls");
        assert!(
            short_with_cursor,
            "a short page with a cursor was never seen"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn byte_order_the_examine_bound_and_silent_nodes_sqlite() {
    raw_paging_on("sqlite::memory:").await;
}

// ---- the reader reaches the seat read; a store fault fails the read ---------------

async fn reader_and_faults_on(dsn: &str) {
    use ciris_persist::ask::root::ReaderAcks;
    let hub = world_on(0x38, dsn).await.eng;
    let d = hub.federation_directory();
    let now = chrono::Utc::now().timestamp_millis();
    let none = ciris_persist::ask::relay::relay_candidates(d.as_ref(), now, None, None, 100)
        .await
        .expect("no reader");
    assert!(none
        .items
        .iter()
        .any(|c| c.kind == CandidateKind::ServeSeat));
    // A reader anchored at a bundle that is not held: the bundle in force is
    // not the baked one. The reader MUST reach the seat read.
    let stranger = ReaderAcks {
        anchor: Some(RowId([0xAB; 32])),
        thumbs: None,
        acks: Vec::new(),
        after: None,
    };
    let seat_key = none
        .items
        .iter()
        .find(|c| c.kind == CandidateKind::ServeSeat)
        .expect("seat")
        .node_kid
        .clone();
    // The reader reaches the seat set read (`in_force`) ...
    let baked = ciris_persist::ask::relay::seat_keys(d.as_ref(), None)
        .await
        .expect("seats");
    assert!(baked.contains(&seat_key));
    let strange = ciris_persist::ask::relay::seat_keys(d.as_ref(), Some(&stranger)).await;
    assert!(
        strange.as_ref().map_or(true, |k| !k.contains(&seat_key)),
        "the reader did not reach the seat set read: {strange:?}"
    );
    // ... and the route read (`route_of_node`): the seat's route is its
    // pinned binding, which a reader that roots on no held bundle does not
    // reach. (Through `relay_candidates` the seat set read fails first under
    // such a reader, so the route read is witnessed on its own.)
    let no_seats = std::collections::BTreeSet::new();
    let (f, _) = ciris_persist::ask::relay::node_facts(d.as_ref(), &seat_key, &no_seats, now, None)
        .await
        .expect("facts");
    assert!(f.occurrence_live, "the seat's pinned route is live");
    let under = ciris_persist::ask::relay::node_facts(
        d.as_ref(),
        &seat_key,
        &no_seats,
        now,
        Some(&stranger),
    )
    .await;
    assert!(
        under.as_ref().map_or(true, |(f, _)| !f.occurrence_live),
        "the reader did not reach the route read: {under:?}"
    );
    #[cfg(feature = "test-anchor")]
    {
        // A store fault fails the read.
        let faulted = ciris_persist::federation::directory_double::FaultInjectingDirectory::new(
            hub.federation_directory(),
        )
        .erroring("edition2_subs_of_family");
        assert!(
            ciris_persist::ask::relay::relay_candidates(&faulted, now, None, None, 100)
                .await
                .is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reader_reaches_the_seat_read_and_a_fault_fails_sqlite() {
    reader_and_faults_on("sqlite::memory:").await;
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
    an_opted_out_node_is_listed_with_the_fact_postgres,
    opt_out_on
);
#[cfg(feature = "postgres")]
pg_twin!(the_page_read_is_an_index_search_on_postgres, pg_plan_on);
#[cfg(feature = "postgres")]
pg_twin!(
    byte_order_the_examine_bound_and_silent_nodes_postgres,
    raw_paging_on
);
#[cfg(feature = "postgres")]
pg_twin!(
    the_reader_reaches_the_seat_read_and_a_fault_fails_postgres,
    reader_and_faults_on
);
#[cfg(feature = "postgres")]
pg_twin!(
    a_route_that_changes_shows_in_node_routes_changed_since_postgres,
    delta_on
);
