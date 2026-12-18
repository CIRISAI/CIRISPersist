//! v62.0.3 — **first contact by contact code, on the `ask::admit` door**,
//! sqlite and postgres. The v62 swap deleted the three contact admissions;
//! these witnesses pin them as restored (`edition2::contact`).
//!
//! A decodes B's code (the node kid, the transport identity, the hints and,
//! for a `user` code, the owner's identity) and dials:
//!
//! - the hint alone is recorded, in order, and is no route;
//! - a key record whose thumbprint is not the dialled kid is
//!   `code_node_key_mismatch`; a bind signed by another key is
//!   `code_route_signer_mismatch`; a bind with no transit key is
//!   `code_route_carries_no_transit_key`: NOTHING stored on any of them;
//! - the good pre-seal answer is admitted, the bind is held as a route, and
//!   the Kernel's route read (`ask::reads::node_route`) answers it in force
//!   with the node's own transit key;
//! - a transport identity whose Ed25519 half is the node's federation key is
//!   `fedcode_transport_is_federation_key`;
//! - a `user` code's owner rows: another key's record is
//!   `code_owner_mismatch`, a binding of another node is
//!   `code_owner_binding_not_for_node` (nothing stored); the owner's own rows
//!   are admitted, and the Kernel's owner reading is reported;
//! - a `node` code has no owner step: the pre-seal answer alone completes it.

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
use ciris_verify_core::edition2::sign_row_statement;

use super::contact::{
    admit_contact_owner_rows, admit_pre_seal_answer, dial_hints_for, pre_seal_rows,
    record_dial_hints, ContactKind, DialHint, DialHints, KernelOwner,
};
use super::fixture_occurrence::{occurrence_bind_voices, BindOptions};
use super::fixture_switch as e2;
use super::ingest::ReplicatedStatementOutcome;
use super::names::RowId;
use crate::federation::{Error, FederationDirectory};

fn reason(e: &Error) -> String {
    match e {
        Error::MalformedRow { reason, .. } => (*reason).to_owned(),
        other => format!("{}: {other}", other.kind()),
    }
}

fn det_map(mut m: Vec<(&str, Value)>) -> Value {
    m.sort_by_key(|(k, _)| cde::encode(&Value::Text((*k).to_owned())));
    Value::Map(
        m.into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect(),
    )
}

fn now_ms() -> u64 {
    e2::ms(crate::host::clock::now())
}

/// A `transport-destination` with the Reticulum halves `(x, e)` repeated.
fn transport(x: u8, e: u8) -> Value {
    det_map(vec![
        ("reticulum_x25519_pubkey", Value::Bytes(vec![x; 32])),
        ("reticulum_ed25519_pubkey", Value::Bytes(vec![e; 32])),
        ("app_name", Value::Text("ciris".into())),
        ("aspects", Value::Array(vec![Value::Text("node".into())])),
        ("destination_hash", Value::Bytes(vec![x ^ e; 16])),
    ])
}

/// `seed`'s self-pair bind on `head` (its key record's row), carrying a
/// route and, when given, the transit key.
fn self_bind(seed: &str, head: RowId, route: (u8, u8), transit: Option<&[u8]>) -> Vec<u8> {
    let mut extra = vec![("transport_destination", transport(route.0, route.1))];
    if let Some(t) = transit {
        extra.push(("transit_xwing_pubkey", Value::Bytes(t.to_vec())));
    }
    let opts = BindOptions {
        extra,
        head: Some(head),
        ..BindOptions::default()
    };
    let mut v = occurrence_bind_voices(seed, seed, seed, "server", &opts);
    assert_eq!(v.len(), 1, "a self pair is one statement");
    v.remove(0)
}

/// The voices (owner's, then node's) of `owner`'s owner binding of `node`.
fn owner_binding_voices(owner: &str, node: &str, at: u64) -> Vec<Vec<u8>> {
    let family = ciris_verify_core::namespace_match::family_id(
        "ownership:{relation}:{target_kind}:{version}",
    );
    let payload = det_map(vec![
        ("asserted_at", Value::Uint(at)),
        ("author", Value::Text(e2::kid(owner))),
        (
            "dimension",
            Value::Text(crate::federation::types::owner_binding::DIMENSION.into()),
        ),
        (
            "delegation_purpose",
            Value::Text(crate::federation::types::owner_binding::PURPOSE.into()),
        ),
        (
            "scope",
            Value::Array(vec![Value::Text("infra:serve".into())]),
        ),
        (
            "cohort_scope",
            Value::Text(crate::federation::types::cohort_scope::FEDERATION.into()),
        ),
    ]);
    [owner, node]
        .iter()
        .map(|seed| {
            sign_row_statement(
                &e2::signing_key(seed),
                &e2::kid(seed),
                &e2::kid(node),
                "delegates_to",
                &family,
                &payload,
                vec![],
            )
            .expect("sign an owner binding voice")
        })
        .collect()
}

/// The decoded code A dials from.
fn code(
    node: &str,
    owner: Option<&str>,
    kind: ContactKind,
    x: u8,
    ed: &[u8],
    hints: &[(u8, &[u8])],
) -> DialHints {
    let mut transport_identity = vec![x; 32];
    transport_identity.extend_from_slice(ed);
    DialHints {
        node: e2::kid(node),
        transport_identity,
        hints: hints
            .iter()
            .map(|(t, b)| DialHint {
                tag: *t,
                body: b.to_vec(),
            })
            .collect(),
        identity: owner.map(e2::kid),
        kind: Some(kind),
        recorded_at_ms: 0,
    }
}

async fn nothing_stored(a: &dyn FederationDirectory, tag: &str, what: &str) {
    assert!(
        a.edition2_statements_since(None, 100)
            .await
            .unwrap()
            .is_empty(),
        "[{tag}] {what}: nothing stored"
    );
}

/// The Kernel's route read of `node` now.
async fn route_in_force(a: &dyn FederationDirectory, node: &str) -> crate::ask::reads::RouteAnswer {
    let concluding = std::collections::BTreeSet::new();
    let ctx = crate::ask::reads::RouteContext {
        now_ms: i64::try_from(now_ms()).unwrap(),
        concluding: &concluding,
        past_limit: 1000,
    };
    crate::ask::reads::node_route(a, node, crate::ask::reads::KeyState::Live, None, &ctx)
        .await
        .unwrap()
}

fn refused(o: &ReplicatedStatementOutcome) -> bool {
    matches!(o, ReplicatedStatementOutcome::Refused { .. })
}

/// A `user` code end to end on one fresh store `a`.
pub(crate) async fn user_code_body(a: &dyn FederationDirectory, tag: &str) {
    let run = uuid::Uuid::new_v4().simple().to_string();
    let node = format!("cc-node-{tag}-{run}");
    let owner = format!("cc-owner-{tag}-{run}");
    let other = format!("cc-other-{tag}-{run}");
    let transit = vec![0x71u8; 1216];
    let n = e2::kid(&node);

    let node_record = e2::key_record(&node, &["node"]);
    let head = RowId::of_statement(&node_record).expect("a row id");
    let bind = self_bind(&node, head, (7, 8), Some(&transit));

    // The hint alone: recorded in order, and no route.
    let hint = code(
        &node,
        Some(&owner),
        ContactKind::User,
        7,
        &[8; 32],
        &[(1, &b"10.0.0.2:4242"[..]), (0x7f, &b"\x01\x02"[..])],
    );
    record_dial_hints(a, hint.clone())
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the hint is recorded: {e}"));
    let held = dial_hints_for(a, &n).await.unwrap().expect("held");
    assert_eq!(held.hints, hint.hints, "[{tag}] in the code's order");
    assert!(
        crate::ask::reads::node_routes(a, &n)
            .await
            .unwrap()
            .is_empty(),
        "[{tag}] a hint is no route"
    );
    nothing_stored(a, tag, "a hint is no row").await;

    // A key record whose thumbprint is not the dialled kid.
    let other_record = e2::key_record(&other, &["node"]);
    let e = admit_pre_seal_answer(a, &n, &other_record, &bind)
        .await
        .expect_err("another key's record is refused");
    assert_eq!(reason(&e), "code_node_key_mismatch", "[{tag}]");
    nothing_stored(a, tag, "code_node_key_mismatch").await;

    // A bind signed by another key.
    let other_head = RowId::of_statement(&other_record).expect("a row id");
    let other_bind = self_bind(&other, other_head, (9, 10), Some(&[0x72; 1216]));
    let e = admit_pre_seal_answer(a, &n, &node_record, &other_bind)
        .await
        .expect_err("another key's bind is refused");
    assert_eq!(reason(&e), "code_route_signer_mismatch", "[{tag}]");
    nothing_stored(a, tag, "code_route_signer_mismatch").await;

    // A bind of the node carrying no transit key.
    let bare = self_bind(&node, head, (7, 8), None);
    let e = admit_pre_seal_answer(a, &n, &node_record, &bare)
        .await
        .expect_err("a bind with no transit key is refused");
    assert_eq!(reason(&e), "code_route_carries_no_transit_key", "[{tag}]");
    nothing_stored(a, tag, "code_route_carries_no_transit_key").await;

    // The picker finds the node's own pair in a mixed set; a set without
    // the node's record is refused by name.
    let set = [
        other_record.clone(),
        other_bind.clone(),
        bind.clone(),
        node_record.clone(),
    ];
    let (k, r) = pre_seal_rows(&n, &set).expect("the node's own pair");
    assert_eq!((k, r), (node_record.as_slice(), bind.as_slice()), "[{tag}]");
    let e = pre_seal_rows(&n, &[other_record.clone(), bind.clone()]).expect_err("no record");
    assert_eq!(reason(&e), "code_node_key_mismatch", "[{tag}]");

    // The good pre-seal answer.
    let admitted = admit_pre_seal_answer(a, &n, &node_record, &bind)
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the pre-seal answer: {e}"));
    assert!(
        !refused(&admitted.key_record) && !refused(&admitted.route),
        "[{tag}] both rows admitted: {admitted:?}"
    );
    assert!(
        admitted.route_held,
        "[{tag}] the bind is held as a route with a transit key: {admitted:?}"
    );
    match route_in_force(a, &n).await {
        crate::ask::reads::RouteAnswer::InForce(id, route) => {
            assert_eq!(Some(id), RowId::of_statement(&bind), "[{tag}]");
            assert_eq!(
                route.transit_xwing_pubkey.as_deref().map(|k| k.as_slice()),
                Some(transit.as_slice()),
                "[{tag}] the Kernel's route answers the node's own transit key"
            );
        }
        other => panic!("[{tag}] the Kernel answers the route in force: {other:?}"),
    }

    // A transport identity whose Ed25519 half is the node's federation key.
    let fed = ciris_verify_core::edition2::thumbprint(e2::signing_key(&node).public_key());
    assert_eq!(ciris_verify_core::edition2::identity_ref(&fed), n);
    let ed = *e2::signing_key(&node).public_key().ed25519_half();
    let e = record_dial_hints(a, code(&node, Some(&owner), ContactKind::User, 7, &ed, &[]))
        .await
        .expect_err("a transport key that is a federation key is refused");
    assert_eq!(reason(&e), "fedcode_transport_is_federation_key", "[{tag}]");
    assert_eq!(
        dial_hints_for(a, &n).await.unwrap().expect("held").hints,
        hint.hints,
        "[{tag}] the refused record wrote nothing"
    );

    // The owner rows: refusals store nothing.
    let owner_record = e2::key_record(&owner, &["user"]);
    let at = now_ms();
    let binding = owner_binding_voices(&owner, &node, at);
    let owner_ref = e2::kid(&owner);
    let stranger_record = e2::key_record(&other, &["user"]);
    let e = admit_contact_owner_rows(a, &n, &owner_ref, &stranger_record, &binding)
        .await
        .expect_err("another key's record is not the code's owner");
    assert_eq!(reason(&e), "code_owner_mismatch", "[{tag}]");
    let other_node = format!("cc-node2-{tag}-{run}");
    let wrong = owner_binding_voices(&owner, &other_node, at);
    let e = admit_contact_owner_rows(a, &n, &owner_ref, &owner_record, &wrong)
        .await
        .expect_err("a binding of another node is refused");
    assert_eq!(reason(&e), "code_owner_binding_not_for_node", "[{tag}]");
    assert!(
        a.edition2_statements_about(KEY_RECORD_FAMILY, &owner_ref)
            .await
            .unwrap()
            .is_empty()
            && a.edition2_statements_about(KEY_RECORD_FAMILY, &e2::kid(&other))
                .await
                .unwrap()
                .is_empty(),
        "[{tag}] nothing of the owner rows stored"
    );

    // The owner's own rows are admitted; the Kernel's reading is reported.
    let owned = admit_contact_owner_rows(a, &n, &owner_ref, &owner_record, &binding)
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the owner rows: {e}"));
    assert_eq!(owned.outcomes.len(), 3, "[{tag}]");
    assert!(
        !owned.outcomes.iter().any(refused),
        "[{tag}] every owner row admitted: {owned:?}"
    );
    assert!(
        !a.edition2_statements_about(KEY_RECORD_FAMILY, &owner_ref)
            .await
            .unwrap()
            .is_empty(),
        "[{tag}] the owner's key record is held"
    );
    // The Kernel's answer, as it reads the binding (not persist's).
    assert_eq!(
        owned.kernel_owner,
        KernelOwner::Read {
            owner: Some(owner_ref.clone()),
            live: vec![RowId::of_statement(&binding[0]).expect("a row id")],
        },
        "[{tag}] the Kernel's owner reading: {owned:?}"
    );
    assert!(owned.owner_resolved, "[{tag}]");
}

/// Put `st` through the replicated door, refusing nothing silently.
async fn hold(a: &dyn FederationDirectory, st: &[u8], what: &str) -> RowId {
    let id = RowId::of_statement(st).expect("a row id");
    let out = super::ingest::apply_replicated_statement(a, st, &id.0)
        .await
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!refused(&out), "{what}: {out:?}");
    id
}

/// A person's second device presents its own owner binding of a node the
/// person already owns: `owner_resolved` is true for a live device of the
/// person, and false for a device the person removed and for a stranger's key
/// (whose binding is a rival).
pub(crate) async fn owner_device_body(a: &dyn FederationDirectory, tag: &str) {
    use crate::ask::produce::{evict_device, Eviction, GrantPlacement};
    let run = uuid::Uuid::new_v4().simple().to_string();
    let person = format!("cc-person-{tag}-{run}");
    let live = format!("cc-live-{tag}-{run}");
    let gone = format!("cc-gone-{tag}-{run}");
    let stranger = format!("cc-stranger-{tag}-{run}");
    let person_record = e2::key_record(&person, &["user"]);
    let person_head = hold(a, &person_record, "the person's record").await;
    // A device's key record is its own (signed by the device): its
    // statements are proven from it.
    // It names the person as its issuer, as the producer writes it.
    let issued = |seed: &str| {
        e2::key_record_with(
            seed,
            &["user"],
            &e2::KeyRecordOptions {
                iss: Some(person.clone()),
                ..e2::KeyRecordOptions::default()
            },
        )
    };
    // The person's list: the live device, then the one that is removed.
    let live_record = issued(&live);
    let gone_record = issued(&gone);
    let live_record_row = hold(a, &live_record, "the live device's record").await;
    let gone_record_row = hold(a, &gone_record, "the removed device's record").await;
    // Each add names the device's record (`refs.also.cites`), as the
    // producer's does.
    let seat = |seed: &str, head: RowId, record: RowId| {
        occurrence_bind_voices(
            &person,
            &person,
            seed,
            "phone",
            &BindOptions {
                head: Some(head),
                cites: vec![record],
                // A device add is at the person's own scope (`self`).
                extra: vec![("cohort_scope", Value::Text("self".to_owned()))],
                ..BindOptions::default()
            },
        )
    };
    let mut live_add = person_head;
    for st in seat(&live, person_head, live_record_row) {
        live_add = hold(a, &st, "the live device's add").await;
    }
    let mut gone_add = live_add;
    for st in seat(&gone, live_add, gone_record_row) {
        gone_add = hold(a, &st, "the removed device's add").await;
    }
    let at = now_ms() + 1_000;
    let evict = evict_device(
        &crate::ask::produce::Pen {
            kid: e2::kid_digest(&person),
            iss: e2::kid(&person),
        },
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &e2::kid(&person),
            occurrence_key_id: &e2::kid(&gone),
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &gone_add.0,
            further_heads: &[],
            cites: &[gone_record_row.0, gone_add.0],
            trusted_through: &[],
            asserted_at_ms: at,
        },
    )
    .expect("eviction draft");
    let sig = e2::signing_key(&person)
        .sign(&evict.sig_structure)
        .expect("the person signs");
    hold(a, &evict.assemble(sig), "the removal of the device").await;

    for (who, want, what) in [
        (&live, true, "a live device of the person"),
        (&gone, false, "a device the person removed"),
        (&stranger, false, "a stranger's key"),
    ] {
        let node = format!("cc-node-{who}");
        hold(a, &e2::key_record(&node, &["node"]), "the node's record").await;
        // The person owns the node.
        for st in owner_binding_voices(&person, &node, now_ms()) {
            hold(a, &st, "the person's binding").await;
        }
        // The key presents its own record (signed by itself, as the code's
        // owner step requires) and its own binding of the node. A device's
        // record is the one its person issued; a stranger's is its own.
        let record = if who == &stranger {
            e2::key_record(who, &["user"])
        } else {
            issued(who)
        };
        let binding = owner_binding_voices(who, &node, now_ms());
        let owned = admit_contact_owner_rows(a, &e2::kid(&node), &e2::kid(who), &record, &binding)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] {what}: the owner rows: {e}"));
        assert_eq!(
            owned.owner_resolved, want,
            "[{tag}] {what}: owner_resolved ({:?})",
            owned.kernel_owner
        );
    }
}

/// A `node` code: no owner is named and there is no owner step.
pub(crate) async fn node_code_body(a: &dyn FederationDirectory, tag: &str) {
    let run = uuid::Uuid::new_v4().simple().to_string();
    let node = format!("cc-nodecode-{tag}-{run}");
    let transit = vec![0x73u8; 1216];
    let n = e2::kid(&node);
    let node_record = e2::key_record(&node, &["node"]);
    let head = RowId::of_statement(&node_record).expect("a row id");
    let bind = self_bind(&node, head, (11, 12), Some(&transit));
    record_dial_hints(a, code(&node, None, ContactKind::Node, 11, &[12; 32], &[]))
        .await
        .unwrap_or_else(|e| panic!("[{tag}] a node code's hint: {e}"));
    let held = dial_hints_for(a, &n).await.unwrap().expect("held");
    assert_eq!((held.identity, held.kind), (None, Some(ContactKind::Node)));
    let admitted = admit_pre_seal_answer(a, &n, &node_record, &bind)
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the node code's pre-seal answer: {e}"));
    assert!(admitted.route_held, "[{tag}] {admitted:?}");
    assert!(
        matches!(
            route_in_force(a, &n).await,
            crate::ask::reads::RouteAnswer::InForce(..)
        ),
        "[{tag}] the node's route is in force with no owner row held"
    );
    assert!(
        a.edition2_statements_about(
            &ciris_verify_core::namespace_match::family_id(
                "ownership:{relation}:{target_kind}:{version}"
            ),
            &n
        )
        .await
        .unwrap()
        .is_empty(),
        "[{tag}] no owner row is asked for or held"
    );
}

#[cfg(feature = "sqlite")]
async fn sqlite() -> crate::store::sqlite::SqliteBackend {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    b
}

#[cfg(feature = "postgres")]
async fn postgres() -> Option<crate::store::postgres::PostgresBackend> {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
        return None;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Some(b)
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_user_code_first_contact_sqlite() {
    let a = sqlite().await;
    Box::pin(user_code_body(&a, "sqlite")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_node_code_has_no_owner_step_sqlite() {
    let a = sqlite().await;
    Box::pin(node_code_body(&a, "sqlite")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_user_code_first_contact_postgres() {
    let Some(a) = postgres().await else { return };
    Box::pin(user_code_body(&a, "postgres")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_node_code_has_no_owner_step_postgres() {
    let Some(a) = postgres().await else { return };
    Box::pin(node_code_body(&a, "postgres")).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn an_owner_device_presented_in_a_code_resolves_only_while_live_sqlite() {
    let a = sqlite().await;
    Box::pin(owner_device_body(&a, "sqlite")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn an_owner_device_presented_in_a_code_resolves_only_while_live_postgres() {
    let Some(a) = postgres().await else { return };
    Box::pin(owner_device_body(&a, "postgres")).await;
}
