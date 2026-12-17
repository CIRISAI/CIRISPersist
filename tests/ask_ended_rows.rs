//! v63.1.0 -- a key's row that names no list is the person's while every END
//! of the key reaches it, and is no one's where one does not
//! (`authority::speaks_for`; the Kernel's `seat::author_person_at` answers the
//! ends). A device the person removed keeps the rows it signed before, which
//! the removal has in its past or names under `refs.trusted_through`; a row
//! beside the removal or after it counts for no one, whichever of the row and
//! the removal arrives first. The owner of a node that is a device removed
//! since is still its person: the person's other device sets the node's
//! config. Both backends; postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::owned_nodes;
use ciris_persist::ask::claims::{config_value, ConfigSlot};
use ciris_persist::ask::produce::{
    config_set, further_voice, owner_binding, BindingScope, ClaimScope, ConfigSet, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// 32 fresh random bytes (two v4 UUIDs).
fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ended-key").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ended-key-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ended-key".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

/// Put through the door of `e` (the store every read below asks).
async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn people(dsn: &str, n: usize) -> Vec<Person> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(person(dsn).await);
    }
    for p in &v {
        v[0].engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    v
}

/// The owner's binding of `node`, at federation scope, in both voices, put
/// through the door of `e`: the node's announcement (CC 2.7.7).
async fn bind(e: &Engine, owner: &Person, node: &Person) -> RowId {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    put(e, &n).await
}

/// `owner`'s second device, seated on `e` by the owner's own occurrence row,
/// with the row of the owner's list that adds it.
async fn second_device_added(e: &Engine, owner: &Person, dsn: &str) -> (Person, RowId) {
    use ciris_persist::ask::produce::{
        key_record, occurrence, KeyRecord, Occurrence, OccurrenceKind,
    };
    let dev = person(dsn).await;
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&owner.pen.iss),
    })
    .expect("device record draft");
    let rec = dev.engine.sign_draft(&rec).await.expect("device signs");
    put(e, &rec).await;
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let head = RowId::of_statement(&owner.record).expect("row id");
    let occ = occurrence(
        &owner.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_owner = sign(owner, &occ).await;
    let by_dev = sign(&dev, &further_voice(&by_owner, &dev.pen).expect("voice")).await;
    let added = put(e, &by_owner).await;
    put(e, &by_dev).await;
    (dev, added)
}

fn level() -> &'static Value {
    Box::leak(Box::new(Value::Map(vec![(
        Value::Text("level".into()),
        Value::Uint(1),
    )])))
}

/// `gone` is a device of `owner`'s list; it signs a config row of `node` in
/// its own name (the row's past names the owner's binding and no list), and
/// `owner` removes it. `reached`: the removal names the row under
/// `refs.trusted_through`. `row_first`: the row is held before the removal
/// (else after it). `late`: the row is signed after the removal. Returns
/// whether the row counts.
async fn row_of_a_removed_device(dsn: &str, reached: bool, row_first: bool, late: bool) -> bool {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let ps = people(dsn, 1).await;
    let node = &ps[0];
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let (gone, gone_added) = second_device_added(e, &owner, dsn).await;
    let v1 = level();
    let row_at = if late { 30_000 } else { 10_000 };
    let row = sign(
        &gone,
        &config_set(
            &gone.pen,
            &ConfigSet {
                node: &node.pen.iss,
                key: "by_gone",
                value: v1,
                scope: ClaimScope::SelfCollective,
                head: Some(&binding.0),
                replaces: None,
                asserted_at_ms: row_at,
            },
        )
        .unwrap(),
    )
    .await;
    let row_id = RowId::of_statement(&row).expect("row id");
    let trusted: Vec<[u8; 32]> = if reached { vec![row_id.0] } else { Vec::new() };
    let removal = evict_device(
        &owner.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &gone.pen.iss,
            author: Some(&owner.pen.iss),
            for_key_id: None,
            revoked_at_ms: 20_000,
            effective_at_ms: 20_000,
            head: &gone_added.0,
            further_heads: &[],
            cites: &[],
            trusted_through: &trusted,
            asserted_at_ms: 20_000,
        },
    )
    .expect("eviction");
    let removal = sign(&owner, &removal).await;
    if row_first {
        let _ = e.put_edition2_statement(&row, None).await;
        put(e, &removal).await;
    } else {
        put(e, &removal).await;
        let _ = e.put_edition2_statement(&row, None).await;
    }
    let slot = config_value(dir.as_ref(), &node.pen.iss, "by_gone")
        .await
        .expect("the slot reads");
    match slot {
        ConfigSlot::Value(v) => {
            assert_eq!(&v, v1);
            true
        }
        ConfigSlot::Unset => false,
        other => panic!("one row, one answer: {other:?}"),
    }
}

async fn ended_rows_body(dsn: &str) {
    for row_first in [true, false] {
        let o = if row_first {
            "row first"
        } else {
            "removal first"
        };
        assert!(
            row_of_a_removed_device(dsn, true, row_first, false).await,
            "{o}: a row the removal names as trusted counts"
        );
        assert!(
            !row_of_a_removed_device(dsn, false, row_first, false).await,
            "{o}: a row the removal does not name does not count"
        );
        assert!(
            !row_of_a_removed_device(dsn, false, row_first, true).await,
            "{o}: a row signed after the removal does not count"
        );
        assert!(
            !row_of_a_removed_device(dsn, true, row_first, true).await,
            "{o}: naming a row signed after the removal does not make it count either"
        );
    }
}

/// The node's owner is a device of the person's list that signed the binding
/// in its own name, and is removed with the binding named: the person's other
/// device (its first key) still sets the node's config.
async fn owner_device_removed_body(dsn: &str) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let ps = people(dsn, 1).await;
    let node = &ps[0];
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let (dev, dev_added) = second_device_added(e, &owner, dsn).await;
    let bound = bind(e, &dev, node).await;
    let v1 = level();
    let row = sign(
        &owner,
        &config_set(
            &owner.pen,
            &ConfigSet {
                node: &node.pen.iss,
                key: "by_person",
                value: v1,
                scope: ClaimScope::SelfCollective,
                head: Some(&bound.0),
                replaces: None,
                asserted_at_ms: 10_000,
            },
        )
        .unwrap(),
    )
    .await;
    let removal = evict_device(
        &owner.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            author: Some(&owner.pen.iss),
            for_key_id: None,
            revoked_at_ms: 20_000,
            effective_at_ms: 20_000,
            head: &dev_added.0,
            further_heads: &[],
            cites: &[],
            trusted_through: &[bound.0],
            asserted_at_ms: 20_000,
        },
    )
    .expect("eviction");
    put(e, &sign(&owner, &removal).await).await;
    put(e, &row).await;
    let slot = config_value(dir.as_ref(), &node.pen.iss, "by_person")
        .await
        .expect("the slot reads");
    assert_eq!(
        slot,
        ConfigSlot::Value(v1.clone()),
        "the owner was a device since removed: its person's other device sets the config"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_removed_devices_old_row_counts_where_the_removal_reaches_it() {
    ended_rows_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_removed_devices_old_row_counts_where_the_removal_reaches_it() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    ended_rows_body(&dsn).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_owner_device_removed_since_is_still_its_person() {
    owner_device_removed_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_owner_device_removed_since_is_still_its_person() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    owner_device_removed_body(&dsn).await;
}

/// The person's list is {P, dA, gone}: P its own first key, `gone` a second
/// device that signed the binding of a node in its own name. `gone` is
/// removed, the removal naming the binding or not. The node is still the
/// person's where it is named, and nobody's where it is not.
async fn node_of_a_removed_device_body(dsn: &str, named: bool) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let ps = people(dsn, 1).await;
    let node = &ps[0];
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let _da = second_device_added(e, &owner, dsn).await;
    let (gone, gone_added) = second_device_added(e, &owner, dsn).await;
    let bound = bind(e, &gone, node).await;
    let mine = |nodes: Vec<ciris_persist::ask::audience::OwnedNode>| {
        nodes.iter().any(|n| n.node == node.pen.iss)
    };
    assert!(
        mine(
            owned_nodes(dir.as_ref(), &owner.pen.iss)
                .await
                .expect("read")
        ),
        "before the removal the node is the person's"
    );
    let trusted: Vec<[u8; 32]> = if named { vec![bound.0] } else { Vec::new() };
    let removal = evict_device(
        &owner.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &gone.pen.iss,
            author: Some(&owner.pen.iss),
            for_key_id: None,
            revoked_at_ms: 20_000,
            effective_at_ms: 20_000,
            head: &gone_added.0,
            further_heads: &[],
            cites: &[],
            trusted_through: &trusted,
            asserted_at_ms: 20_000,
        },
    )
    .expect("eviction");
    put(e, &sign(&owner, &removal).await).await;
    let got = mine(
        owned_nodes(dir.as_ref(), &owner.pen.iss)
            .await
            .expect("read"),
    );
    assert_eq!(
        got, named,
        "after the removal the node is the person's exactly where the removal names its binding"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_node_of_a_removed_device_stays_where_its_binding_is_named() {
    node_of_a_removed_device_body("sqlite::memory:", true).await;
    node_of_a_removed_device_body("sqlite::memory:", false).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_node_of_a_removed_device_stays_where_its_binding_is_named() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    node_of_a_removed_device_body(&dsn, true).await;
    node_of_a_removed_device_body(&dsn, false).await;
}

/// A device's own `key:revocation` that does not reach a row it signed in its
/// own name: the row counts for no one. (Where the revocation names the row,
/// the answer is printed, not asserted.)
async fn own_revocation_body(dsn: &str) {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    for named in [false, true] {
        let ps = people(dsn, 1).await;
        let node = &ps[0];
        let e = &node.engine;
        let dir = e.federation_directory();
        let owner = person(dsn).await;
        put(e, &owner.record).await;
        let binding = bind(e, &owner, node).await;
        let (gone, _) = second_device_added(e, &owner, dsn).await;
        let v1 = level();
        let row = sign(
            &gone,
            &config_set(
                &gone.pen,
                &ConfigSet {
                    node: &node.pen.iss,
                    key: "by_gone",
                    value: v1,
                    scope: ClaimScope::SelfCollective,
                    head: Some(&binding.0),
                    replaces: None,
                    asserted_at_ms: 10_000,
                },
            )
            .unwrap(),
        )
        .await;
        let row_id = RowId::of_statement(&row).expect("row id");
        let trusted: Vec<[u8; 32]> = if named { vec![row_id.0] } else { Vec::new() };
        let rev = revoke_key(
            &gone.pen,
            &KeyRevocation {
                revoked_key: &gone.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::SelfScope,
                trusted_through: &trusted,
                asserted_at_ms: 20_000,
            },
        )
        .expect("revocation draft");
        put(e, &sign(&gone, &rev).await).await;
        let _ = e.put_edition2_statement(&row, None).await;
        let slot = config_value(dir.as_ref(), &node.pen.iss, "by_gone")
            .await
            .expect("the slot reads");
        if named {
            assert_eq!(
                slot,
                ConfigSlot::Value(v1.clone()),
                "the key's own revocation names the row: it counts (CC R1)"
            );
        } else {
            assert_eq!(
                slot,
                ConfigSlot::Unset,
                "a revocation of the key that does not reach the row: it counts for no one"
            );
        }
    }
}

/// A node key once bound to the person signs a row naming the person, and its
/// own end reaches the row: it does not count as the person (a node is no key
/// of the person's list).
async fn bound_node_is_not_the_person_body(dsn: &str) {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let ps = people(dsn, 1).await;
    let node = &ps[0];
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let v1 = level();
    let as_owner = Pen {
        kid: node.pen.kid,
        iss: owner.pen.iss.clone(),
    };
    let row = sign(
        node,
        &config_set(
            &as_owner,
            &ConfigSet {
                node: &node.pen.iss,
                key: "by_node",
                value: v1,
                scope: ClaimScope::SelfCollective,
                head: Some(&binding.0),
                replaces: None,
                asserted_at_ms: 10_000,
            },
        )
        .unwrap(),
    )
    .await;
    let row_id = RowId::of_statement(&row).expect("row id");
    let rev = revoke_key(
        &node.pen,
        &KeyRevocation {
            revoked_key: &node.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::SelfScope,
            trusted_through: &[row_id.0],
            asserted_at_ms: 20_000,
        },
    )
    .expect("revocation draft");
    // The door's answer to a node key's statement that names the person is
    // printed: the reading below holds whichever it is.
    let door = e.put_edition2_statement(&row, None).await;
    eprintln!("the door, a node key signing as the person: {door:?}");
    let _ = e
        .put_edition2_statement(&sign(node, &rev).await, None)
        .await;
    let slot = config_value(dir.as_ref(), &node.pen.iss, "by_node").await;
    assert!(
        !matches!(slot, Ok(ConfigSlot::Value(_))),
        "a node key once bound to the person does not speak as the person: {slot:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_keys_own_revocation_that_does_not_reach_a_row() {
    own_revocation_body("sqlite::memory:").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_bound_node_is_not_the_person() {
    bound_node_is_not_the_person_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_keys_own_revocation_that_does_not_reach_a_row() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    own_revocation_body(&dsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_bound_node_is_not_the_person() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    bound_node_is_not_the_person_body(&dsn).await;
}

/// The variant that gets past the door: the node key signs under its OWN name
/// (`iss` = the node key) and its end names the row. The row counts for the
/// node itself or for no one, never for the person.
async fn bound_node_under_its_own_name_body(dsn: &str) {
    use ciris_persist::ask::claims::live_config;
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let ps = people(dsn, 1).await;
    let node = &ps[0];
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let v1 = level();
    let row = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                node: &node.pen.iss,
                key: "by_node_itself",
                value: v1,
                scope: ClaimScope::SelfCollective,
                head: Some(&binding.0),
                replaces: None,
                asserted_at_ms: 10_000,
            },
        )
        .unwrap(),
    )
    .await;
    let row_id = put(e, &row).await;
    let rev = revoke_key(
        &node.pen,
        &KeyRevocation {
            revoked_key: &node.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::SelfScope,
            trusted_through: &[row_id.0],
            asserted_at_ms: 20_000,
        },
    )
    .expect("revocation draft");
    put(e, &sign(node, &rev).await).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("the config reads");
    assert!(
        live.claims.iter().all(|c| c.signer != owner.pen.iss),
        "the node's row speaks for the node itself or no one, never the person: {:?}",
        live.claims
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_bound_node_under_its_own_name_is_not_the_person() {
    bound_node_under_its_own_name_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_bound_node_under_its_own_name_is_not_the_person() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    bound_node_under_its_own_name_body(&dsn).await;
}
