//! v62.0.3 — the reads of `ciris_persist::ask::claims` over a real store,
//! both backends: a node's live config (CIRISServer#899), a room's file heads
//! (Server's revision shape) and consent coverage (CIRISServer#900). Every row
//! is made by the `ask::produce` producers, signed by a person's own key and
//! put through the statement door; every answer is the crate's
//! (`derived::claims`, `consent::may_send` / `replication_set`).
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run, so a shared database holds no earlier run's
//! answer for them.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::claims::{
    config_value, consent_may_send, consent_peers_by_principals, file_heads, live_config,
    ConfigLive, ConfigSlot,
};
use ciris_persist::ask::moderation::{
    refusals_in_force, refuse_peer, refused_at, refused_list, RefusedAt, RefusedPeer,
};
use ciris_persist::ask::produce::{
    claim_withdraw, config_set, consent_grant, content_withdraw, file_move, file_revise, file_row,
    found_room, further_voice, ClaimScope, ConfigSet, ContentFacts, FileAddress, FileBody, Founder,
    Founding, GroupKind, Pen, ReplicationGrant, Retraction, RoomVoice,
};
use ciris_persist::ask::produce::{owner_binding, BindingScope};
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ask-claims").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ask-claims-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ask-claims".into()),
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

// ------------------------------------------------------------------- config

async fn config_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (node, stranger) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let v = |n: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(n))]);
    let (v1, v2, v3) = (v(1), v(2), v(3));
    // The Kernel's `config::config_value`: the value the slot holds.
    let slot = |k: &'static str| {
        let (dir, node) = (dir.clone(), node.pen.iss.clone());
        async move {
            config_value(dir.as_ref(), &node, k)
                .await
                .expect("slot read")
        }
    };
    assert_eq!(slot("load").await, ConfigSlot::Unset, "no row, no value");
    let set = ConfigSet {
        node: &node.pen.iss,
        key: "load",
        value: &v1,
        scope: ClaimScope::SelfCollective,
        head: None,
        replaces: None,
        asserted_at_ms: 1000,
    };
    let first = sign(node, &config_set(&node.pen, &set).unwrap()).await;
    let first_id = put(e, &first).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("load"),
        Some(&ConfigLive::InForce {
            row: first_id,
            author: node.pen.iss.clone()
        }),
        "one row: in force"
    );
    assert_eq!(slot("load").await, ConfigSlot::Value(v1.clone()));
    // A renewal names the row it replaces: the renewal is in force.
    let renewed = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                value: &v2,
                replaces: Some(&first),
                asserted_at_ms: 2000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let renewed_id = put(e, &renewed).await;
    // A stranger's row about the node is read and not counted.
    let rumour = sign(
        stranger,
        &config_set(
            &stranger.pen,
            &ConfigSet {
                value: &v3,
                // A stranger states a head (a row it holds); it owns nothing.
                head: Some(&first_id.0),
                asserted_at_ms: 2500,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let rumour_id = put(e, &rumour).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("load"),
        Some(&ConfigLive::InForce {
            row: renewed_id,
            author: node.pen.iss.clone()
        }),
        "the renewal replaces the row it names"
    );
    assert_eq!(
        slot("load").await,
        ConfigSlot::Value(v2.clone()),
        "the value is the renewal's body; a stranger's row counts for nothing"
    );
    assert_eq!(live.not_counted, vec![rumour_id]);
    // Two rows of one key that do not name each other: no winner.
    let a = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                key: "transport",
                asserted_at_ms: 3000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let b = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                key: "transport",
                value: &v2,
                asserted_at_ms: 3001,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &a).await;
    put(e, &b).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert!(
        matches!(live.live.get("transport"), Some(ConfigLive::Undecided(_))),
        "a split is undecided: {:?}",
        live.live.get("transport")
    );
    // The slot: a signer who says two things (rows none of which names the
    // other) has no claim for the key, so the slot holds nothing.
    assert_eq!(slot("transport").await, ConfigSlot::Unset);
    // The withdrawal of the head: nothing stands.
    let wd = sign(
        node,
        &claim_withdraw(&node.pen, &renewed, None, 4000).unwrap(),
    )
    .await;
    put(e, &wd).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(live.live.get("load"), Some(&ConfigLive::Unset));
    assert_eq!(slot("load").await, ConfigSlot::Unset, "withdrawn: no value");

    // The node's owner sets a key; the node, as the subject, withdraws the
    // owner's row (CC 2.4.1.1 rule 2): nothing stands.
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.owner.as_deref(),
        Some(owner.pen.iss.as_str()),
        "the crate's owner"
    );
    let os = sign(
        &owner,
        &config_set(
            &owner.pen,
            &ConfigSet {
                key: "mode",
                head: Some(&binding.0),
                asserted_at_ms: 5000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    let os_id = put(e, &os).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("mode"),
        Some(&ConfigLive::InForce {
            row: os_id,
            author: owner.pen.iss.clone()
        }),
        "the owner's row counts"
    );
    assert_eq!(slot("mode").await, ConfigSlot::Value(v1.clone()));
    let nw = sign(node, &claim_withdraw(&node.pen, &os, None, 6000).unwrap()).await;
    put(e, &nw).await;
    let live = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("read");
    assert_eq!(
        live.live.get("mode"),
        Some(&ConfigLive::Unset),
        "the subject's withdrawal of its owner's row: {:?}",
        live.live.get("mode")
    );
    assert_eq!(
        slot("mode").await,
        ConfigSlot::Unset,
        "the node withdrew its owner's row (CC 2.4.1.1)"
    );

    // Rule 5 (CC 2.7.7): the owner and the node speak two values of one key,
    // neither naming the other. The owner can end the node's binding and the
    // node cannot end the owner, so the owner's voice settles the contest.
    let ow = sign(
        &owner,
        &config_set(
            &owner.pen,
            &ConfigSet {
                key: "region",
                value: &v2,
                head: Some(&binding.0),
                asserted_at_ms: 7000,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &ow).await;
    assert_eq!(slot("region").await, ConfigSlot::Value(v2.clone()));
    let nr = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                key: "region",
                value: &v3,
                asserted_at_ms: 7100,
                ..set
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &nr).await;
    assert_eq!(
        slot("region").await,
        ConfigSlot::Value(v2.clone()),
        "the owner's row settles a contest with its node"
    );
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

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_live_config_is_the_crates_claim() {
    config_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_live_config_is_the_crates_claim() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_body(&dsn).await;
}

// ------------------------------------------- a person's second device

/// `owner`'s second device, seated on `e` by the owner's own occurrence row.
async fn second_device(e: &Engine, owner: &Person, dsn: &str) -> Person {
    second_device_added(e, owner, dsn).await.0
}

/// [`second_device`], with the device's record row and the row of the
/// owner's list that adds it.
async fn second_device_added(e: &Engine, owner: &Person, dsn: &str) -> (Person, RowId, RowId) {
    let head = RowId::of_statement(&owner.record).expect("row id");
    second_device_added_over(e, owner, dsn, &head).await
}

/// `who`'s yes to the change `row` of `owner`'s list, put on `e`.
async fn says_yes(e: &Engine, who: &Person, owner: &Person, row: &RowId, at: u64) -> RowId {
    let dir = e.federation_directory();
    let d = ciris_persist::ask::moderation::roster_vote(
        dir.as_ref(),
        &who.pen,
        ciris_persist::ask::moderation::VoteState::Assent,
        &owner.pen.iss,
        &row.0,
        &owner.pen.iss,
        None,
        at,
    )
    .await
    .expect("vote draft");
    put(e, &sign(who, &d).await).await
}

/// [`second_device_added`], the add built on the list change `head`.
async fn second_device_added_over(
    e: &Engine,
    owner: &Person,
    dsn: &str,
    head: &RowId,
) -> (Person, RowId, RowId) {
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
    (dev, rec_row, added)
}

/// The owner's settings, spoken from either of its devices: a replacement or
/// a withdrawal by the other device stands for the person, in either order,
/// and a key that only names the person changes nothing.
async fn config_devices_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (node, stranger) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let dev = second_device(e, &owner, dsn).await;
    let as_owner = |p: &Person| Pen {
        kid: p.pen.kid,
        iss: owner.pen.iss.clone(),
    };
    let (first_dev, second_dev) = (as_owner(&owner), as_owner(&dev));
    let v = |n: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(n))]);
    let (v1, v2) = (v(1), v(2));
    let set = |key: &'static str, value: &'static Value, at: u64| ConfigSet {
        node: &node.pen.iss,
        key,
        value,
        scope: ClaimScope::SelfCollective,
        head: Some(&binding.0),
        replaces: None,
        asserted_at_ms: at,
    };
    let v1: &'static Value = Box::leak(Box::new(v1));
    let v2: &'static Value = Box::leak(Box::new(v2));
    let live = |k: &'static str| {
        let (dir, n) = (dir.clone(), node.pen.iss.clone());
        async move {
            live_config(dir.as_ref(), &n)
                .await
                .expect("read")
                .live
                .get(k)
                .cloned()
        }
    };
    let slot = |k: &'static str| {
        let (dir, n) = (dir.clone(), node.pen.iss.clone());
        async move { config_value(dir.as_ref(), &n, k).await.expect("slot") }
    };
    // (writer, other): the row is written by `writer`, then replaced or
    // withdrawn by `other`.
    for (i, (writer, other, wp, op)) in [
        (&first_dev, &second_dev, &owner, &dev),
        (&second_dev, &first_dev, &dev, &owner),
    ]
    .into_iter()
    .enumerate()
    {
        let (kr, kw): (&'static str, &'static str) = if i == 0 {
            ("replaced_a", "withdrawn_a")
        } else {
            ("replaced_b", "withdrawn_b")
        };
        let base = 10_000 * (i as u64 + 1);
        // replaced by the other device
        let r1 = sign(wp, &config_set(writer, &set(kr, v1, base)).unwrap()).await;
        put(e, &r1).await;
        let r2 = sign(
            op,
            &config_set(
                other,
                &ConfigSet {
                    replaces: Some(&r1),
                    ..set(kr, v2, base + 10)
                },
            )
            .unwrap(),
        )
        .await;
        let r2_id = put(e, &r2).await;
        assert_eq!(
            live(kr).await,
            Some(ConfigLive::InForce {
                row: r2_id,
                author: owner.pen.iss.clone()
            }),
            "the person's other device replaces its row (case {i})"
        );
        assert_eq!(slot(kr).await, ConfigSlot::Value(v2.clone()));
        // withdrawn by the other device
        let w1 = sign(wp, &config_set(writer, &set(kw, v1, base + 20)).unwrap()).await;
        put(e, &w1).await;
        assert_eq!(slot(kw).await, ConfigSlot::Value(v1.clone()));
        let wd = sign(op, &claim_withdraw(other, &w1, None, base + 30).unwrap()).await;
        put(e, &wd).await;
        assert_eq!(
            live(kw).await,
            Some(ConfigLive::Unset),
            "the person's other device withdraws its row (case {i})"
        );
        assert_eq!(slot(kw).await, ConfigSlot::Unset);
    }
    // A key that only names the person withdraws nothing.
    let held = sign(
        &owner,
        &config_set(&first_dev, &set("kept", v1, 50_000)).unwrap(),
    )
    .await;
    let held_id = put(e, &held).await;
    let claim = sign(
        stranger,
        &claim_withdraw(&as_owner(stranger), &held, None, 50_010).unwrap(),
    )
    .await;
    let _ = e.put_edition2_statement(&claim, None).await;
    assert_eq!(
        live("kept").await,
        Some(ConfigLive::InForce {
            row: held_id,
            author: owner.pen.iss.clone()
        }),
        "a key that only names the person ends nothing"
    );
    assert_eq!(slot("kept").await, ConfigSlot::Value(v1.clone()));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_persons_other_device_replaces_and_withdraws_its_settings() {
    config_devices_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_persons_other_device_replaces_and_withdraws_its_settings() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_devices_body(&dsn).await;
}

/// The owner's settings, in each device's OWN key's name: a second live device
/// of the person counts as the person; a device the person removed, and a
/// stranger's key that only claims the person, do not.
async fn config_own_key_body(dsn: &str) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let ps = people(dsn, 2).await;
    let (node, stranger) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let (dev, _, dev_added) = second_device_added(e, &owner, dsn).await;
    // One change after the other: `gone` is added over dev's add, and dev says
    // yes to it, so that the removal below names a list of three.
    let (gone, gone_record, gone_added) =
        second_device_added_over(e, &owner, dsn, &dev_added).await;
    let gone_yes = says_yes(e, &dev, &owner, &gone_added, 2_001).await;
    let v1: &'static Value = Box::leak(Box::new(Value::Map(vec![(
        Value::Text("level".into()),
        Value::Uint(1),
    )])));
    let set = |key: &'static str, at: u64| ConfigSet {
        node: &node.pen.iss,
        key,
        value: v1,
        scope: ClaimScope::SelfCollective,
        head: Some(&binding.0),
        replaces: None,
        asserted_at_ms: at,
    };
    let live = |k: &'static str| {
        let (dir, n) = (dir.clone(), node.pen.iss.clone());
        async move {
            live_config(dir.as_ref(), &n)
                .await
                .expect("read")
                .live
                .get(k)
                .cloned()
        }
    };
    let slot = |k: &'static str| {
        let (dir, n) = (dir.clone(), node.pen.iss.clone());
        async move { config_value(dir.as_ref(), &n, k).await.expect("slot") }
    };
    // The second live device, in its own name.
    let row = sign(
        &dev,
        &config_set(&dev.pen, &set("by_device", 10_000)).unwrap(),
    )
    .await;
    let row_id = put(e, &row).await;
    assert!(
        matches!(live("by_device").await, Some(ConfigLive::InForce { row: r, .. }) if r == row_id),
        "a second live device's row, in its own name, is the person's"
    );
    assert_eq!(slot("by_device").await, ConfigSlot::Value(v1.clone()));
    // A stranger's key that claims the person: nothing.
    let claim = sign(
        stranger,
        &config_set(
            &Pen {
                kid: stranger.pen.kid,
                iss: owner.pen.iss.clone(),
            },
            &set("by_stranger", 10_100),
        )
        .unwrap(),
    )
    .await;
    let _ = e.put_edition2_statement(&claim, None).await;
    let own = sign(
        stranger,
        &config_set(&stranger.pen, &set("by_stranger_own", 10_200)).unwrap(),
    )
    .await;
    let _ = e.put_edition2_statement(&own, None).await;
    for k in ["by_stranger", "by_stranger_own"] {
        assert_eq!(
            slot(k).await,
            ConfigSlot::Unset,
            "a stranger's key sets nothing ({k})"
        );
    }
    // A device the person removed: its later row does not count.
    let removal = evict_device(
        &owner.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &gone.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 20_000,
            effective_at_ms: 20_000,
            head: &gone_added.0,
            further_heads: &[],
            cites: &[gone_record.0, gone_added.0, gone_yes.0],
            trusted_through: &[],
            asserted_at_ms: 20_000,
        },
    )
    .expect("eviction");
    let removal_row = put(e, &sign(&owner, &removal).await).await;
    says_yes(e, &dev, &owner, &removal_row, 20_001).await;
    let late = sign(
        &gone,
        &config_set(&gone.pen, &set("by_removed", 30_000)).unwrap(),
    )
    .await;
    let _ = e.put_edition2_statement(&late, None).await;
    assert_eq!(
        slot("by_removed").await,
        ConfigSlot::Unset,
        "a device the person removed sets nothing after its removal"
    );
    assert_eq!(
        live("by_removed").await.unwrap_or(ConfigLive::Unset),
        ConfigLive::Unset
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_second_devices_own_key_row_is_the_persons_a_removed_or_stranger_key_is_not() {
    config_own_key_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_second_devices_own_key_row_is_the_persons_a_removed_or_stranger_key_is_not() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_own_key_body(&dsn).await;
}

/// A config row about the node by a key that is neither the node nor its
/// owner changes no answer, and is not waited on whatever it names; a row of
/// the node that names a row not held still waits.
async fn config_filter_body(dsn: &str) {
    use ciris_persist::ask::seats::AskError;
    let ps = people(dsn, 2).await;
    let (node, stranger) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let v = |n: u64| Value::Map(vec![(Value::Text("level".into()), Value::Uint(n))]);
    let (v1, v2) = (v(1), v(2));
    let set = |key: &'static str, value: &'static Value, at: u64| ConfigSet {
        node: &node.pen.iss,
        key,
        value,
        scope: ClaimScope::SelfCollective,
        head: None,
        replaces: None,
        asserted_at_ms: at,
    };
    let v1: &'static Value = Box::leak(Box::new(v1));
    let v2: &'static Value = Box::leak(Box::new(v2));
    let own = sign(
        node,
        &config_set(&node.pen, &set("load", v1, 1000)).unwrap(),
    )
    .await;
    put(e, &own).await;
    let live_before = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("live");
    let slot_before = config_value(dir.as_ref(), &node.pen.iss, "load")
        .await
        .expect("slot");
    // The stranger's renewal of a row of its own that this node does not hold.
    // A row of a key that is not the node writes `refs.head` (an owner binding
    // it stands on); this one names a row nobody holds.
    let unheld = [0x74u8; 32];
    let s1 = sign(
        stranger,
        &config_set(
            &stranger.pen,
            &ConfigSet {
                head: Some(&unheld),
                ..set("load", v2, 2000)
            },
        )
        .unwrap(),
    )
    .await;
    let s2 = sign(
        stranger,
        &config_set(
            &stranger.pen,
            &ConfigSet {
                head: Some(&unheld),
                replaces: Some(&s1),
                ..set("load", v2, 3000)
            },
        )
        .unwrap(),
    )
    .await;
    let s2_id = put(e, &s2).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &s2).await.expect("reading"),
        VoiceReading::Proven,
        "the stranger's row is proven before the read"
    );
    let live_after = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("a stranger's row is not waited on");
    assert_eq!(live_after.live, live_before.live);
    assert_eq!(live_after.claims, live_before.claims);
    assert!(live_after.not_counted.contains(&s2_id));
    assert_eq!(
        config_value(dir.as_ref(), &node.pen.iss, "load")
            .await
            .expect("slot"),
        slot_before
    );
    // The node's own renewal of a row not held waits.
    let n1 = sign(
        node,
        &config_set(&node.pen, &set("mode", v1, 4000)).unwrap(),
    )
    .await;
    let n2 = sign(
        node,
        &config_set(
            &node.pen,
            &ConfigSet {
                replaces: Some(&n1),
                ..set("mode", v1, 5000)
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &n2).await;
    assert!(matches!(
        live_config(dir.as_ref(), &node.pen.iss).await,
        Err(AskError::Waiting { .. })
    ));
    assert!(matches!(
        config_value(dir.as_ref(), &node.pen.iss, "mode").await,
        Err(AskError::Waiting { .. })
    ));
}

/// The same for the node's FORMER owner: after the owner ends its binding, a
/// config row it writes (naming a row not held) is listed, not counted, and
/// not waited on.
async fn config_former_owner_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (node, owner) = (&ps[0], &ps[1]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let v1: &'static Value = Box::leak(Box::new(Value::Map(vec![(
        Value::Text("level".into()),
        Value::Uint(1),
    )])));
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(owner, &bd).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    let binding = put(e, &o).await;
    put(e, &n).await;
    let set = |at: u64| ConfigSet {
        node: &node.pen.iss,
        key: "load",
        value: v1,
        scope: ClaimScope::SelfCollective,
        head: Some(&binding.0),
        replaces: None,
        asserted_at_ms: at,
    };
    let first = sign(owner, &config_set(&owner.pen, &set(1000)).unwrap()).await;
    put(e, &first).await;
    // The owner ends its binding with the owner's revocation of it.
    let end = ciris_persist::ask::produce::revoke_owner_binding(
        &owner.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &node.pen.iss,
            revoked_after_ms: None,
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 2000,
        },
        &binding.0,
    )
    .expect("draft");
    put(e, &sign(owner, &end).await).await;
    // The owner reading first: the binding is ended, so the renewal below
    // is by a former owner and not by the owner.
    let reading = ciris_persist::ask::accord_root::owner_of(
        dir.as_ref(),
        &node.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("owner reading");
    assert!(
        reading.owner.is_none(),
        "the owner's binding is ended before the main assertion: {reading:?}"
    );
    let before = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("live");
    let unheld_prev = sign(owner, &config_set(&owner.pen, &set(2500)).unwrap()).await;
    let renewal = sign(
        owner,
        &config_set(
            &owner.pen,
            &ConfigSet {
                replaces: Some(&unheld_prev),
                ..set(3000)
            },
        )
        .unwrap(),
    )
    .await;
    let id = put(e, &renewal).await;
    assert_eq!(
        voice_reading(dir.as_ref(), &renewal)
            .await
            .expect("reading"),
        VoiceReading::Proven,
        "the former owner's row is proven before the read"
    );
    let after = live_config(dir.as_ref(), &node.pen.iss)
        .await
        .expect("a former owner's row is not waited on");
    assert_eq!(after.live, before.live);
    assert_eq!(after.claims, before.claims);
    assert!(after.not_counted.contains(&id));
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_former_owners_config_row_is_not_waited_on() {
    config_former_owner_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_former_owners_config_row_is_not_waited_on() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_former_owner_body(&dsn).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_config_row_by_a_key_without_standing_is_not_waited_on() {
    config_filter_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_config_row_by_a_key_without_standing_is_not_waited_on() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    config_filter_body(&dsn).await;
}

// -------------------------------------------------------------------- files

async fn room(p: &Person, q: &Person, name: &str) -> (String, RowId) {
    let founders: Vec<Founder> = [p, q]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name,
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let fa = sign(p, &founded.draft).await;
    let fb = sign(q, &further_voice(&fa, &q.pen).unwrap()).await;
    let head = put(&p.engine, &fa).await;
    put(&p.engine, &fb).await;
    (founded.group, head)
}

async fn files_body(dsn: &str) {
    let ps = people(dsn, 2).await;
    let (a, b) = (&ps[0], &ps[1]);
    let e = &a.engine;
    let dir = e.federation_directory();
    let (ga, ha) = room(a, b, "a").await;
    let (gb, hb) = room(a, b, "b").await;
    let digest = format!("sha256:{}", "ab".repeat(32));
    let d2 = format!("sha256:{}", "cd".repeat(32));
    let facts = |group, head, at| ContentFacts {
        kind: GroupKind::Community,
        group,
        head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = |name| FileBody::Public {
        format: "text/plain",
        name,
        codec: None,
    };
    let f1 = sign(
        a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &body("a.txt"),
            &facts(&ga, &ha.0, 2000),
        )
        .unwrap()
        .draft,
    )
    .await;
    let f1_id = put(e, &f1).await;
    assert_eq!(
        file_heads(dir.as_ref(), &ga).await.unwrap().heads,
        vec![f1_id]
    );
    // A rename: the head is the new row.
    let f2 = sign(
        a,
        &file_revise(
            &a.pen,
            &f1,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &body("b.txt"),
            &facts(&ga, &ha.0, 3000),
        )
        .unwrap()
        .draft,
    )
    .await;
    let f2_id = put(e, &f2).await;
    assert_eq!(
        file_heads(dir.as_ref(), &ga).await.unwrap().heads,
        vec![f2_id]
    );
    // A replace of the rename: the head moves on.
    let f3 = sign(
        a,
        &file_revise(
            &a.pen,
            &f2,
            FileAddress::Digest(&d2),
            30_000,
            None,
            &body("b.txt"),
            &facts(&ga, &ha.0, 4000),
        )
        .unwrap()
        .draft,
    )
    .await;
    let f3_id = put(e, &f3).await;
    let h = file_heads(dir.as_ref(), &ga).await.unwrap();
    assert_eq!(h.heads, vec![f3_id]);
    assert!(h.forks.is_empty());
    // A move to room b: placed there, withdrawn here.
    let mv = file_move(
        &a.pen,
        &f3,
        FileAddress::Digest(&d2),
        30_000,
        None,
        &body("b.txt"),
        &facts(&gb, &hb.0, 5000),
        &ha.0,
        RoomVoice::Public,
    )
    .unwrap();
    let f4_id = put(e, &sign(a, &mv.placed.draft).await).await;
    let w_id = put(e, &sign(a, &mv.withdrawn).await).await;
    let in_a = file_heads(dir.as_ref(), &ga).await.unwrap();
    assert!(in_a.heads.is_empty(), "moved out: {in_a:?}");
    assert_eq!(in_a.withdrawn, vec![w_id]);
    assert_eq!(
        file_heads(dir.as_ref(), &gb).await.unwrap().heads,
        vec![f4_id]
    );
    // Two revisions of one row, neither naming the other: a fork, no head.
    let f4 = mv.placed;
    let f4_st = sign(a, &f4.draft).await;
    let mut forks = Vec::new();
    for (name, at) in [("x.txt", 6000), ("y.txt", 6001)] {
        let st = sign(
            a,
            &file_revise(
                &a.pen,
                &f4_st,
                FileAddress::Digest(&d2),
                30_000,
                None,
                &body(name),
                &facts(&gb, &hb.0, at),
            )
            .unwrap()
            .draft,
        )
        .await;
        forks.push(put(e, &st).await);
    }
    forks.sort();
    let in_b = file_heads(dir.as_ref(), &gb).await.unwrap();
    assert!(in_b.heads.is_empty(), "a fork has no head: {in_b:?}");
    assert_eq!(in_b.forks, vec![forks]);
    // A stranger's withdrawal is not drafted for a row it did not author.
    assert!(content_withdraw(
        &b.pen,
        &Retraction {
            target_statement: &f1,
            head: &ha.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 7000,
        },
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_file_heads_follow_the_revision_chain() {
    files_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_file_heads_follow_the_revision_chain() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    files_body(&dsn).await;
}

// ------------------------------------------------------------------ consent

async fn consent_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (node, peer, other) = (&ps[0], &ps[1], &ps[2]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let g = ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:"],
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::SelfCollective,
        cites: &[],
        cohorts: None,
        asserted_at_ms: 1000,
        replaces: None,
    };
    let grant = sign(node, &consent_grant(&node.pen, &g).unwrap()).await;
    let grant_id = put(e, &grant).await;
    let now = Some(10_000);
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .expect("coverage");
    assert_eq!(cov.grant, Some(grant_id), "the grant covers the class");
    assert_eq!(cov.grants, vec![grant_id]);
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "capacity:cpu:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "a class the grant does not name");
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &other.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "a peer the grant does not name");
    // A grant signed by another key moves none of the node's rows.
    let alien = sign(
        other,
        &consent_grant(
            &other.pen,
            &ReplicationGrant {
                classes: &["capacity:"],
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &alien).await;
    assert_eq!(
        consent_peers_by_principals(dir.as_ref(), &node.pen.iss, None, now)
            .await
            .unwrap(),
        vec![peer.pen.iss.clone()]
    );
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "capacity:cpu:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        cov.grant, None,
        "another key's grant moves none of the node's rows"
    );
    // A term: in force before `valid_until`, not after.
    let termed = sign(
        node,
        &consent_grant(
            &node.pen,
            &ReplicationGrant {
                peer: &other.pen.iss,
                valid_until_ms: Some(5000),
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    let termed_id = put(e, &termed).await;
    for (t, want) in [(4000, Some(termed_id)), (6000, None)] {
        let cov = consent_may_send(
            dir.as_ref(),
            &node.pen.iss,
            &other.pen.iss,
            "trace:x:v1",
            None,
            Some(t),
        )
        .await
        .unwrap();
        assert_eq!(cov.grant, want, "term at {t}");
    }
    // The node withdraws its grant: nothing moves.
    let wd = sign(
        node,
        &claim_withdraw(&node.pen, &grant, None, 2000).unwrap(),
    )
    .await;
    put(e, &wd).await;
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        None,
        now,
    )
    .await
    .unwrap();
    assert_eq!(cov.grant, None, "withdrawn");
    assert!(
        consent_peers_by_principals(dir.as_ref(), &node.pen.iss, None, now)
            .await
            .unwrap()
            .is_empty()
    );
}

async fn federation_body(dsn: &str) {
    let ps = people(dsn, 4).await;
    let (node, peer, owner_n, owner_p) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let g = ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:"],
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::Federation,
        cites: &[[0xC1; 32], [0xC2; 32]],
        cohorts: None,
        asserted_at_ms: 1000,
        replaces: None,
    };
    // Citing bindings this node does not hold: the grant is kept and the read
    // waits on them, never a pass.
    let early = sign(node, &consent_grant(&node.pen, &g).unwrap()).await;
    let early_id = put(e, &early).await;
    let early_read = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        None,
        None,
    )
    .await;
    assert!(
        matches!(&early_read, Ok(c) if c.grant.is_none() && c.waiting.contains(&early_id)),
        "a grant citing unheld bindings waits and moves nothing: {early_read:?}"
    );
    // Both nodes announced (their federation owner-bindings), cited by a grant.
    let bn = bind(e, owner_n, node).await;
    let bp = bind(e, owner_p, peer).await;
    let cites = [bn.0, bp.0];
    let grant = sign(
        node,
        &consent_grant(
            &node.pen,
            &ReplicationGrant {
                cites: &cites,
                asserted_at_ms: 2000,
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    let grant_id = put(e, &grant).await;
    let cov = consent_may_send(
        dir.as_ref(),
        &node.pen.iss,
        &peer.pen.iss,
        "trace:x:v1",
        Some(&grant_id),
        None,
    )
    .await
    .expect("coverage");
    assert_eq!(cov.grant, Some(grant_id), "placed at federation: {cov:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_federation_grant_moves_rows_once_both_nodes_are_announced() {
    federation_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_federation_grant_moves_rows_once_both_nodes_are_announced() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    federation_body(&dsn).await;
}

/// A key's own `key:revocation` naming its last trusted rows
/// (`refs.trusted_through`), at `at`. `bound`: `revoked_after`, the instant
/// before which the key's rows in the revocation's past keep their voice;
/// `None` revokes all (well formed: the honest choice when the revoker cannot
/// vouch for the past, CC).
async fn revoke(p: &Person, last: &[RowId], at: u64, bound: Option<u64>) -> Vec<u8> {
    use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
    let t = |s: &str| Value::Text(s.to_owned());
    let mut members = vec![
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(&p.pen.iss)),
        // CC 2.1 at pre12: placement REQUIRED (`key:revocation`: commons or a room).
        (t("cohort_scope"), t("federation")),
    ];
    if let Some(b) = bound {
        members.push((t("revoked_after"), Value::Uint(b)));
    }
    members.push((
        t("refs"),
        // A key's own revocation keeps what is in its past: it cites the
        // rows it holds good as well as trusting them.
        sorted_map(vec![
            (
                t("also"),
                sorted_map(vec![(
                    t("cites"),
                    Value::Array(
                        last.iter()
                            .map(|r| ciris_verify_core::edition2::row_ref(&r.0))
                            .collect(),
                    ),
                )]),
            ),
            (
                t("trusted_through"),
                Value::Array(
                    last.iter()
                        .map(|r| ciris_verify_core::edition2::row_ref(&r.0))
                        .collect(),
                ),
            ),
        ]),
    ));
    let payload = sorted_map(members);
    let d = draft_row(
        &p.pen.kid,
        &p.pen.iss,
        &p.pen.iss,
        "scores",
        "key:revocation",
        &payload,
    )
    .expect("revocation draft");
    sign(p, &d).await
}

/// The Kernel's consent replay (the K14 retraction): an honest revocation
/// names the key's last rows; the owner withdraws a revoked node's grant, and
/// it ends; a node whose key revoked itself has no live owner, so an owner's
/// grant for it sends nothing.
async fn revocation_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (node, owner, peer) = (&ps[0], &ps[1], &ps[2]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let binding = bind(e, owner, node).await;
    let g = ReplicationGrant {
        peer: &peer.pen.iss,
        classes: &["trace:"],
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::SelfCollective,
        cites: &[],
        cohorts: None,
        asserted_at_ms: 1000,
        replaces: None,
    };
    let read = |class: &'static str| {
        let dir = dir.clone();
        let (n, p) = (node.pen.iss.clone(), peer.pen.iss.clone());
        async move {
            consent_may_send(dir.as_ref(), &n, &p, class, None, Some(10_000))
                .await
                .expect("coverage")
                .grant
        }
    };
    // The node's grant, the node's honest revocation naming it, then the
    // owner's withdrawal of the revoked node's grant, standing on its binding.
    let ng = sign(node, &consent_grant(&node.pen, &g).unwrap()).await;
    let ng_id = put(e, &ng).await;
    put(e, &revoke(node, &[ng_id], 1500, Some(1500)).await).await;
    assert_eq!(
        read("trace:x:v1").await,
        Some(ng_id),
        "the node's grant in its revocation's past keeps its voice"
    );
    put(
        e,
        &sign(
            owner,
            &claim_withdraw(&owner.pen, &ng, Some(&binding.0), 2000).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        read("trace:x:v1").await,
        None,
        "the owner withdraws a revoked node's grant, and it ends"
    );
    // The owner's grant for its node, then the owner's honest revocation of
    // its own (only) key naming that grant.
    let og = sign(
        owner,
        &consent_grant(
            &owner.pen,
            &ReplicationGrant {
                for_key: Some(&node.pen.iss),
                classes: &["capacity:"],
                asserted_at_ms: 3000,
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    let og_id = put(e, &og).await;
    // The node's own key revoked itself above: a node whose key ended has no
    // live owner (`seat::live_binding` reads the node key's own end), so the
    // owner's grant for it sends nothing.
    assert_eq!(
        read("capacity:cpu:v1").await,
        None,
        "a node whose key revoked itself has no live owner: nothing sends"
    );
    put(e, &revoke(owner, &[og_id], 3500, Some(3500)).await).await;
    // The owner's only key revoked itself as well: still nothing sends.
    assert_eq!(
        read("capacity:cpu:v1").await,
        None,
        "the owner's last key revoked itself too: nothing sends"
    );
    // A revocation with no bound revokes all (well formed): the peer's own
    // grant to the node, named by it, loses its voice.
    let pg = sign(
        peer,
        &consent_grant(
            &peer.pen,
            &ReplicationGrant {
                peer: &node.pen.iss,
                asserted_at_ms: 4000,
                ..g
            },
        )
        .unwrap(),
    )
    .await;
    let pg_id = put(e, &pg).await;
    let peer_read = || async {
        consent_may_send(
            dir.as_ref(),
            &peer.pen.iss,
            &node.pen.iss,
            "trace:x:v1",
            None,
            Some(10_000),
        )
        .await
        .expect("coverage")
        .grant
    };
    assert_eq!(peer_read().await, Some(pg_id), "before the revocation");
    put(e, &revoke(peer, &[pg_id], 4500, None).await).await;
    assert_eq!(peer_read().await, None, "an absent bound revokes all");
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_revocation_keeps_its_past_and_the_owner_withdraws() {
    revocation_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_revocation_keeps_its_past_and_the_owner_withdraws() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    revocation_body(&dsn).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_consent_coverage_is_the_crates() {
    consent_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_consent_coverage_is_the_crates() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    consent_body(&dsn).await;
}

// ------------------------------------------------- a node's refusals of peers

/// CC 3.4, "A node's refusal of a peer": one `config:refused_peer` row per
/// peer, signed by the node or its live owner. Two naming one peer both
/// stand, each ends only by its own withdrawal, the owner withdraws its
/// node's row and the node its owner's, and the refused signer is the peer,
/// a device of theirs or a node they own.
async fn refusals_body(dsn: &str) {
    // In parts, each boxed: one function of all of them filled the stack of a
    // test thread by itself.
    let ps = Box::pin(people(dsn, 4)).await;
    let r2 = Box::pin(the_nodes_own_refusals(&ps)).await;
    let owner = Box::pin(the_owners_refusals(&ps, &r2, dsn)).await;
    Box::pin(who_a_refused_signer_is(&ps, &owner, dsn)).await;
}

/// Two refusals of `b` by the node, one withdrawn: the other, still standing,
/// is returned.
async fn the_nodes_own_refusals(ps: &[Person]) -> Vec<u8> {
    let (node, b, c, stranger) = (&ps[0], &ps[1], &ps[2], &ps[3]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let n = node.pen.iss.clone();
    let at = |who: &Person| {
        let (dir, n, k) = (dir.clone(), n.clone(), who.pen.iss.clone());
        async move { refused_at(dir.as_ref(), &n, &k).await.expect("refused_at") }
    };
    let list = || {
        let (dir, n) = (dir.clone(), n.clone());
        async move { refused_list(dir.as_ref(), &n).await.expect("list") }
    };
    let refusal = |peer: &Person, head: Option<&RowId>, at: u64| RefusedPeer {
        node: &node.pen.iss,
        peer: Box::leak(peer.pen.iss.clone().into_boxed_str()),
        head: head.map(|h| Box::leak(Box::new(h.0)) as &[u8; 32]),
        asserted_at_ms: at,
    };

    // Nothing held: nobody is refused.
    assert!(list().await.is_empty());
    assert_eq!(at(b).await, RefusedAt::No);

    // The node refuses b. Only b is refused.
    let r1 = sign(
        node,
        &refuse_peer(&node.pen, &refusal(b, None, 1000)).unwrap(),
    )
    .await;
    let r1_id = put(e, &r1).await;
    assert_eq!(
        at(b).await,
        RefusedAt::Refused {
            peer: b.pen.iss.clone(),
            rows: vec![r1_id]
        }
    );
    assert_eq!(at(c).await, RefusedAt::No, "a refusal names one peer");
    // A refusal is no config slot.
    let live = live_config(dir.as_ref(), &n).await.expect("live config");
    assert!(
        !live.live.contains_key("refused_peer"),
        "a refusal is not a slot: {:?}",
        live.live
    );

    // A second refusal of b supersedes nothing: both stand.
    let r2 = sign(
        node,
        &refuse_peer(&node.pen, &refusal(b, None, 2000)).unwrap(),
    )
    .await;
    let r2_id = put(e, &r2).await;
    let mut both = vec![r1_id, r2_id];
    both.sort();
    assert_eq!(list().await.get(&b.pen.iss), Some(&both));

    // Withdrawing one leaves the other: b is still refused.
    let w1 = sign(node, &claim_withdraw(&node.pen, &r1, None, 3000).unwrap()).await;
    put(e, &w1).await;
    assert_eq!(
        at(b).await,
        RefusedAt::Refused {
            peer: b.pen.iss.clone(),
            rows: vec![r2_id]
        },
        "each refusal ends only by its own withdrawal"
    );

    // A stranger's refusal row about the node refuses nobody.
    let sr = sign(
        stranger,
        &refuse_peer(&stranger.pen, &refusal(c, Some(&RowId(fresh())), 3500)).unwrap(),
    )
    .await;
    let kept = e.put_edition2_statement(&sr, None).await.is_ok();
    assert_eq!(at(c).await, RefusedAt::No, "a stranger refuses for no node");
    if kept {
        let all = refusals_in_force(dir.as_ref(), &n).await.expect("read");
        assert!(
            all.not_counted
                .contains(&RowId::of_statement(&sr).expect("id")),
            "the stranger's row is read and not counted: {all:?}"
        );
    }
    r2
}

/// The owner's own refusal, and who withdraws whose. Nothing stands after it.
async fn the_owners_refusals(ps: &[Person], r2: &[u8], dsn: &str) -> Person {
    let (node, b, c) = (&ps[0], &ps[1], &ps[2]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let n = node.pen.iss.clone();
    let at = |who: &Person| {
        let (dir, n, k) = (dir.clone(), n.clone(), who.pen.iss.clone());
        async move { refused_at(dir.as_ref(), &n, &k).await.expect("refused_at") }
    };
    let list = || {
        let (dir, n) = (dir.clone(), n.clone());
        async move { refused_list(dir.as_ref(), &n).await.expect("list") }
    };
    let refusal = |peer: &Person, head: Option<&RowId>, at: u64| RefusedPeer {
        node: &node.pen.iss,
        peer: Box::leak(peer.pen.iss.clone().into_boxed_str()),
        head: head.map(|h| Box::leak(Box::new(h.0)) as &[u8; 32]),
        asserted_at_ms: at,
    };

    // The node's owner refuses c, standing on its binding.
    let owner = person(dsn).await;
    put(e, &owner.record).await;
    let binding = bind(e, &owner, node).await;
    let r3 = sign(
        &owner,
        &refuse_peer(&owner.pen, &refusal(c, Some(&binding), 4000)).unwrap(),
    )
    .await;
    let r3_id = put(e, &r3).await;
    assert_eq!(
        at(c).await,
        RefusedAt::Refused {
            peer: c.pen.iss.clone(),
            rows: vec![r3_id]
        },
        "the owner's refusal counts"
    );

    // The owner withdraws the refusal its node signed: b is taken again.
    let w2 = sign(
        &owner,
        &claim_withdraw(&owner.pen, r2, Some(&binding.0), 5000).unwrap(),
    )
    .await;
    put(e, &w2).await;
    assert_eq!(
        at(b).await,
        RefusedAt::No,
        "the owner withdrew its node's refusal"
    );

    // The node, as the subject, withdraws its owner's refusal about it.
    let w3 = sign(node, &claim_withdraw(&node.pen, &r3, None, 6000).unwrap()).await;
    put(e, &w3).await;
    assert_eq!(at(c).await, RefusedAt::No, "the node withdrew its owner's");
    assert!(
        list().await.is_empty(),
        "nothing stands: {:?}",
        list().await
    );
    owner
}

/// A device of the refused person, and a node they own.
async fn who_a_refused_signer_is(ps: &[Person], owner: &Person, dsn: &str) {
    let (node, c) = (&ps[0], &ps[2]);
    let e = &node.engine;
    let dir = e.federation_directory();
    let n = node.pen.iss.clone();
    let at = |who: &Person| {
        let (dir, n, k) = (dir.clone(), n.clone(), who.pen.iss.clone());
        async move { refused_at(dir.as_ref(), &n, &k).await.expect("refused_at") }
    };
    let refusal = |peer: &Person, head: Option<&RowId>, at: u64| RefusedPeer {
        node: &node.pen.iss,
        peer: Box::leak(peer.pen.iss.clone().into_boxed_str()),
        head: head.map(|h| Box::leak(Box::new(h.0)) as &[u8; 32]),
        asserted_at_ms: at,
    };

    // The refused signer is the peer, a device of theirs, or a node they
    // own. The node refuses its own owner's person: the owner's second
    // device and a node the owner owns are refused with it.
    let r4 = sign(
        node,
        &refuse_peer(&node.pen, &refusal(owner, None, 7000)).unwrap(),
    )
    .await;
    let r4_id = put(e, &r4).await;
    let refused_owner = RefusedAt::Refused {
        peer: owner.pen.iss.clone(),
        rows: vec![r4_id],
    };
    assert_eq!(at(owner).await, refused_owner);
    let dev = second_device(e, owner, dsn).await;
    assert_eq!(at(&dev).await, refused_owner, "a device of the peer");
    let other = person(dsn).await;
    put(e, &other.record).await;
    bind(e, owner, &other).await;
    assert_eq!(at(&other).await, refused_owner, "a node the peer owns");
    assert_eq!(at(c).await, RefusedAt::No, "and nobody else");
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_refusal_names_one_peer_and_ends_by_its_own_withdrawal() {
    refusals_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_refusal_names_one_peer_and_ends_by_its_own_withdrawal() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    refusals_body(&dsn).await;
}

// ------------------------------------------------------- the refusal door

/// Whether the door refused a statement as a refused peer's (CC 3.4).
async fn offered(e: &Engine, st: &[u8]) -> Result<(), String> {
    e.put_edition2_statement(st, None)
        .await
        .map(|_| ())
        .map_err(|err| format!("{err:?}"))
}

fn is_refused(r: &Result<(), String>) -> bool {
    r.as_ref().is_err_and(|m| m.contains("refused_peer"))
}

/// CC 3.4: "The node still takes every row of a room both are in, and the
/// rows it needs to read what it holds." A refused peer's other rows are
/// refused at the door and nothing is kept; the peer's key record and the
/// peer's withdrawal of a row the node holds are still taken; a withdrawal
/// of a row the node does not hold is not; lifting the refusal takes the
/// peer's rows again; another peer is never refused by it.
async fn refusal_door_body(dsn: &str) {
    let ps = people(dsn, 3).await;
    let (node, b, c) = (&ps[0], &ps[1], &ps[2]);
    let e = &node.engine;
    let v = Value::Map(vec![(Value::Text("level".into()), Value::Uint(1))]);
    let own_config = |p: &Person, at: u64| {
        config_set(
            &p.pen,
            &ConfigSet {
                node: Box::leak(p.pen.iss.clone().into_boxed_str()),
                key: "load",
                value: Box::leak(Box::new(v.clone())),
                scope: ClaimScope::SelfCollective,
                head: None,
                replaces: None,
                asserted_at_ms: at,
            },
        )
        .unwrap()
    };

    // Before any refusal, b's row is taken.
    let held = sign(b, &own_config(b, 1000)).await;
    assert_eq!(offered(e, &held).await, Ok(()), "no refusal: taken");

    // The node refuses b.
    let refusal = sign(
        node,
        &refuse_peer(
            &node.pen,
            &RefusedPeer {
                node: &node.pen.iss,
                peer: &b.pen.iss,
                head: None,
                asserted_at_ms: 2000,
            },
        )
        .unwrap(),
    )
    .await;
    put(e, &refusal).await;

    // b's next row is refused, and nothing of it is kept.
    let later = sign(b, &own_config(b, 3000)).await;
    let r = offered(e, &later).await;
    assert!(is_refused(&r), "a refused peer's row: {r:?}");
    let later_id = RowId::of_statement(&later).unwrap();
    assert!(
        e.federation_directory()
            .edition2_voices(&later_id)
            .await
            .unwrap()
            .is_empty(),
        "nothing of a refused row is kept"
    );
    // Another peer's row is taken.
    let other = sign(c, &own_config(c, 3000)).await;
    assert_eq!(offered(e, &other).await, Ok(()), "another peer: taken");

    // The third kind: b's own key record is taken.
    let renewed = sign(
        b,
        &key_record_draft(&b.key, &["user"], 3500, None, None).unwrap(),
    )
    .await;
    assert_eq!(offered(e, &renewed).await, Ok(()), "a key record: taken");

    // The second kind: b's withdrawal of a row the node holds is taken...
    let ends_held = sign(b, &claim_withdraw(&b.pen, &held, None, 4000).unwrap()).await;
    assert_eq!(
        offered(e, &ends_held).await,
        Ok(()),
        "a withdrawal of a held row: taken"
    );
    // ...and one of a row the node does not hold is not.
    let never_held = sign(b, &own_config(b, 4100)).await;
    let ends_unheld = sign(b, &claim_withdraw(&b.pen, &never_held, None, 4200).unwrap()).await;
    let r = offered(e, &ends_unheld).await;
    assert!(is_refused(&r), "a withdrawal of an unheld row: {r:?}");

    // The node lifts the refusal: b's row is taken again.
    let lift = sign(
        node,
        &claim_withdraw(&node.pen, &refusal, None, 5000).unwrap(),
    )
    .await;
    put(e, &lift).await;
    assert_eq!(offered(e, &later).await, Ok(()), "lifted: taken");
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_door_refuses_a_refused_peers_rows_but_what_it_needs() {
    refusal_door_body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_door_refuses_a_refused_peers_rows_but_what_it_needs() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    refusal_door_body(&dsn).await;
}
