//! Witnesses for `Engine::key_ever_bound` and `Engine::key_linked_bound` over
//! the Kernel's `route::ever_bound` and `route::linked_bound`, and the adapter
//! facts the Kernel reads: `SeatRow::author()` (an owner binding's payload
//! author), `RouteRow::self_scoped()` (a binding's stated `cohort_scope` is
//! `self`) and `route::Kind::OwnerBinding` (an owner binding is its node's
//! announcement, CC 5.4.6).
//! Both backends: the hub store is on the sqlite DSN, or a postgres database
//! of the test's own when `CIRIS_PERSIST_TEST_PG_URL` is set.
//!
//! Every node is a real engine; its rows are carried into the hub through the
//! statement door.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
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

/// Publish `n`'s route row stating `scope` (its key record is held).
async fn announce(n: &World, scope: &str, class: &str) -> RowId {
    use ciris_persist::federation::edition2::occurrence::{
        current_roster_heads, publish_bind, BindTerms, BindTransport,
    };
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
    RowId(hex::decode(&out.row_id).unwrap().try_into().unwrap())
}

/// A node: its key record held, its route row stating `scope`.
async fn node_route_stating(seed: u8, scope: &str) -> World {
    let n = world(seed).await;
    n.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    announce(&n, scope, "server").await;
    n
}

/// An owner binding of `node` by a `user` identity, signed by the owner and
/// voiced by the node; `scope` overrides the binding's `cohort_scope` (the
/// producer's own is `federation`). For `federation` the producer's
/// `submit_owner_binding` takes it; for any other scope the door's
/// owner-binding check refuses that call, so the owner's statement is put
/// through the statement door and the node voices the held row.
async fn own_it(node: &World, owner: &World, scope: &str) -> (RowId, Vec<u8>) {
    bind(node, owner, scope, true).await
}

/// [`own_it`]; with `voiced` false the node holds the owner's statement and
/// does not sign its own.
async fn bind(node: &World, owner: &World, scope: &str, voiced: bool) -> (RowId, Vec<u8>) {
    let r_owner = {
        let od = owner.eng.federation_directory();
        let held = |od: Arc<dyn ciris_persist::federation::FederationDirectory>| {
            let iref = owner.iref.clone();
            async move {
                ciris_persist::ask::rows::rows_about_in_family(od.as_ref(), "key:record", &iref)
                    .await
                    .unwrap()
            }
        };
        // An owner binds more than one node: its key is registered once.
        if held(od.clone()).await.is_empty() {
            owner
                .eng
                .register_self_federation_key("user", None, None)
                .await
                .expect("register owner");
        }
        held(od).await[0]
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
    if !voiced {
        let put = node.eng.put_edition2_statement(&st, None).await;
        println!("owner's statement alone at {scope}: {put:?}");
        put.expect("the owner's statement is held");
    } else if scope == "federation" {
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
    (row, st)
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

/// A key with a route stating `scope` is bound unless the scope is `self`
/// (`RouteRow::self_scoped`); a key with no route is not bound. (That an end
/// is no unannouncing is the kernel's rule and not witnessed here.)
async fn ever_bound_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    let fed = node_route_stating(0x41, "federation").await;
    let own = node_route_stating(0x42, "self").await;
    let quiet = world(0x43).await;
    quiet
        .eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    for w in [&fed, &own, &quiet] {
        carry(&w.eng, &hub).await;
    }
    assert!(
        hub.key_ever_bound(&fed.iref).await.expect("read"),
        "federation route: bound"
    );
    assert!(
        !hub.key_ever_bound(&own.iref).await.expect("read"),
        "a route at scope self announces nothing"
    );
    assert!(
        !hub.key_ever_bound(&quiet.iref).await.expect("read"),
        "no route: not bound"
    );
}

/// A node with its key record held and no route.
async fn quiet_node(seed: u8) -> World {
    let n = world(seed).await;
    n.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    n
}

/// An owner binding is its node's announcement (CC 5.4.6): a node its owner
/// bound, with the node's own statement on the binding, was bound; the owner's
/// key is not bound by it; without the node's own statement it counts for
/// nothing. And the binding is a link both ways: a person's second node is
/// linked through its owner to the first, the owner is linked to the node it
/// bound, and a node whose owner bound no other node is linked to nothing
/// bound (a key is never its own link).
async fn linked_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    // O owns N1 and N2: both bindings carry the node's statement.
    let (n1, n2, o) = (
        quiet_node(0x51).await,
        quiet_node(0x55).await,
        world(0x52).await,
    );
    own_it(&n1, &o, "federation").await;
    carry(&n1.eng, &n2.eng).await;
    own_it(&n2, &o, "federation").await;
    // P owns N3, its only node.
    let (n3, p) = (quiet_node(0x53).await, world(0x54).await);
    own_it(&n3, &p, "federation").await;
    // Q signed a binding of N4; N4 never signed it.
    let (n4, q) = (quiet_node(0x56).await, world(0x57).await);
    bind(&n4, &q, "federation", false).await;
    for w in [&n1, &n2, &o, &n3, &p, &n4, &q] {
        carry(&w.eng, &hub).await;
    }
    for (who, n) in [("N1", &n1), ("N2", &n2), ("N3", &n3)] {
        assert!(
            hub.key_ever_bound(&n.iref).await.expect("read"),
            "{who}: the owner binding with the node's own statement is its announcement"
        );
    }
    for (who, k) in [("O", &o), ("P", &p), ("Q", &q)] {
        assert!(
            !hub.key_ever_bound(&k.iref).await.expect("read"),
            "{who}: the owner's key is not bound by the binding"
        );
    }
    assert!(
        !hub.key_ever_bound(&n4.iref).await.expect("read"),
        "N4: without the node's own statement the binding counts for nothing"
    );
    assert!(
        hub.key_linked_bound(&n2.iref).await.expect("read"),
        "N2: linked through its owner to the owner's other node"
    );
    assert!(
        hub.key_linked_bound(&n1.iref).await.expect("read"),
        "N1: the same link read from the other node"
    );
    assert!(
        hub.key_linked_bound(&o.iref).await.expect("read"),
        "O: linked to the nodes it bound"
    );
    assert!(
        !hub.key_linked_bound(&n3.iref).await.expect("read"),
        "N3: its owner bound no other node, and a key is not its own link"
    );
    // What N4's own links read while its binding holds one statement of two
    // is not asserted here: `voice_of_issuer`'s half-voiced scenes own that.
    assert!(
        !hub.key_linked_bound(&q.iref).await.expect("read"),
        "Q: the node never signed, so Q is linked to no bound key"
    );
}

/// A STRAY COSIGNER: S announced, and signs a third voice over the binding of
/// N by O (the door refuses it, `iss_not_in_role`). A statement signed under
/// two keys is no link: N is not linked to S, and O bound no other node, so N
/// is linked to no bound key. The control is the same world after O binds a
/// second node.
async fn stray_cosigner_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    let s = node_route_stating(0x61, "federation").await;
    let n = quiet_node(0x62).await;
    let o = world(0x63).await;
    let (_, owners_statement) = own_it(&n, &o, "federation").await;
    for w in [&s, &n, &o] {
        carry(&w.eng, &hub).await;
    }
    let (kid, iss) = signer_identity(&s.signer).await.expect("identity");
    let draft = further_voice(&owners_statement, &Pen { kid, iss }).expect("a third voice");
    let cosign = s.eng.sign_draft(&draft).await.expect("S signs");
    // The door keeps no third voice that is not of the binding's own two
    // (`iss_not_in_role`): a stray cosigner cannot be held on an owner
    // binding. Whatever it did, the answer below is the same.
    let put = hub.put_edition2_statement(&cosign, None).await;
    println!("the stray cosigner's voice: {put:?}");
    assert!(
        put.as_ref()
            .err()
            .is_some_and(|e| format!("{e:?}").contains("iss_not_in_role")),
        "assert: the door took (or refused otherwise) the stray voice: {put:?}"
    );
    assert!(
        hub.key_ever_bound(&s.iref).await.expect("read"),
        "S announced"
    );
    assert!(
        !hub.key_linked_bound(&n.iref).await.expect("read"),
        "S cosigned N's binding and is no link: N is not linked to a bound key"
    );
    // The control: the owner binds a second node; the same world now reads
    // linked.
    let m = quiet_node(0x64).await;
    carry(&o.eng, &m.eng).await;
    own_it(&m, &o, "federation").await;
    carry(&m.eng, &hub).await;
    assert!(
        hub.key_linked_bound(&n.iref).await.expect("read"),
        "the owner bound a second node: N is linked to a bound key"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ever_bound_follows_the_stated_scope_sqlite() {
    ever_bound_on("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_binding_is_a_link_sqlite() {
    linked_on("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stray_cosigner_is_no_link_sqlite() {
    stray_cosigner_on("sqlite::memory:").await;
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
pg_twin!(ever_bound_follows_the_stated_scope_postgres, ever_bound_on);
#[cfg(feature = "postgres")]
pg_twin!(an_owner_binding_is_a_link_postgres, linked_on);
#[cfg(feature = "postgres")]
pg_twin!(a_stray_cosigner_is_no_link_postgres, stray_cosigner_on);
