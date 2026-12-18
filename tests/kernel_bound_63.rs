//! Witnesses for kernel 0.6.27: `Engine::key_ever_bound` and
//! `Engine::key_linked_bound` over the kernel's `route::ever_bound` and
//! `route::linked_bound`, and the two adapter facts the kernel now requires,
//! `SeatRow::author()` (an owner binding's payload author) and
//! `RouteRow::self_scoped()` (a binding's stated `cohort_scope` is `self`).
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
    announce_as(n, scope, class, true).await
}

/// An owner's announcement: a person carries no transport (CC 3.3.6.2: only a
/// node does), so its binding states none.
async fn announce_person(n: &World, scope: &str, class: &str) -> RowId {
    announce_as(n, scope, class, false).await
}

async fn announce_as(n: &World, scope: &str, class: &str, node: bool) -> RowId {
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
        transport: node.then(|| BindTransport {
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

/// An owner binding is a link: a node whose owner announced is linked_bound;
/// a node whose owner never announced is not, though the node is not bound
/// itself; and the node's own route does not make it linked to itself.
async fn linked_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    // O2 owns N3, and O2 announced.
    let n3 = world(0x51).await;
    n3.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let o2 = world(0x52).await;
    own_it(&n3, &o2, "federation").await;
    announce_person(&o2, "federation", "server").await;
    // O owns N, and O never announced.
    let n = world(0x53).await;
    n.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let o = world(0x54).await;
    own_it(&n, &o, "federation").await;
    for w in [&n3, &o2, &n, &o] {
        carry(&w.eng, &hub).await;
    }
    assert!(
        hub.key_ever_bound(&o2.iref).await.expect("read"),
        "the owner announced"
    );
    assert!(
        !hub.key_ever_bound(&n3.iref).await.expect("read"),
        "the node did not"
    );
    assert!(
        hub.key_linked_bound(&n3.iref).await.expect("read"),
        "the node's owner announced: linked to a bound key"
    );
    assert!(
        !hub.key_linked_bound(&n.iref).await.expect("read"),
        "its owner never announced"
    );
}

/// A STRAY COSIGNER: S announced, and signs a third voice over the binding of
/// N by O (the door refuses it, `iss_not_in_role`). A statement signed under two keys is no link:
/// N is not linked to S, and O never announced, so N is not linked_bound. The
/// control is the same world with O announced.
async fn stray_cosigner_on(dsn: &str) {
    let hub = world_on(0x30, dsn).await.eng;
    let s = node_route_stating(0x61, "federation").await;
    let n = world(0x62).await;
    n.eng
        .register_self_federation_key("node", None, None)
        .await
        .expect("register");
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
    // The control: the owner announces; the same world now reads linked.
    announce_person(&o, "federation", "server").await;
    carry(&o.eng, &hub).await;
    assert!(
        hub.key_linked_bound(&n.iref).await.expect("read"),
        "the owner announced: N is linked to a bound key"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ever_bound_follows_the_stated_scope_sqlite() {
    ever_bound_on("sqlite::memory:").await;
}

#[ignore = "63.1.0: the scene is under review with CC and the Kernel"]
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_binding_is_a_link_sqlite() {
    linked_on("sqlite::memory:").await;
}

#[ignore = "63.1.0: the scene is under review with CC and the Kernel"]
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
    ($name:ident, $body:ident, ignore = $why:literal) => {
        #[ignore = $why]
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
#[cfg(feature = "postgres")]
pg_twin!(ever_bound_follows_the_stated_scope_postgres, ever_bound_on);
#[cfg(feature = "postgres")]
pg_twin!(
    an_owner_binding_is_a_link_postgres,
    linked_on,
    ignore = "63.1.0: the scene is under review with CC and the Kernel"
);
#[cfg(feature = "postgres")]
pg_twin!(
    a_stray_cosigner_is_no_link_postgres,
    stray_cosigner_on,
    ignore = "63.1.0: the scene is under review with CC and the Kernel"
);
