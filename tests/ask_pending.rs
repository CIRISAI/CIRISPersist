//! v63.3.0 (CIRISServer#1050) — **the rows waiting on a voice a person may
//! give.** A root grant held with one holder's voice, where two of the three
//! holders are needed, is listed for the other holders' keys with the voice
//! held and the count needed. It is not listed for a key that is no holder,
//! nor for the holder who has voiced it. Once the second voice is put it is no
//! longer listed.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::pending::PendingKind;
use ciris_persist::ask::produce::{further_voice, pipeline_grant, Pen};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "ask-pending").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("ask-pending-{seed}"),
        Some(Arc::new(mldsa)),
        Some("ask-pending".into()),
    ))
}

fn holder_pen(seed: u8) -> Pen {
    Pen {
        kid: kid_of(seed),
        iss: identity_ref_of(seed),
    }
}

fn holder_sign(seed: u8, d: &Draft) -> Vec<u8> {
    d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

fn keys(seeds: &[u8]) -> BTreeSet<String> {
    seeds.iter().map(|s| identity_ref_of(*s)).collect()
}

async fn world(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD4), dsn)
        .await
        .expect("node");
    let node_key = node.local_derived_key_id().await.expect("node key");
    node.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    let dir = node.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    assert!(
        node.pending_for(&keys(&[1, 2, 3]))
            .await
            .expect("read")
            .is_empty(),
        "nothing is held yet"
    );

    // The grant, with the first holder's voice alone: two of three are needed.
    let g = pipeline_grant(
        &holder_pen(1),
        &node_key,
        &["infra:attest"],
        &["agent"],
        &bundle,
        now_ms(),
    )
    .expect("grant");
    let g1 = holder_sign(1, &g);
    node.put_edition2_statement(&g1, None)
        .await
        .expect("the first voice is held");
    let grant = RowId::of_statement(&g1).expect("grant row");

    // CC 3.3.4 (rc24 c31dc103): a root grant short of its count is served
    // with its voices to everyone, as pending.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let dir = node.federation_directory();
        let m = may_receive(dir.as_ref(), &grant, &identity_ref_of(0x7E))
            .await
            .expect("may_receive");
        assert_eq!(m, MayReceive::Yes, "a short root grant goes to anyone");
    }
    let listed = node.pending_for(&keys(&[2])).await.expect("read");
    assert_eq!(listed.len(), 1, "listed for the second holder: {listed:?}");
    let p = &listed[0];
    assert_eq!(p.row, grant);
    assert_eq!(p.voices_held, vec![identity_ref_of(1)]);
    assert_eq!(p.voices_needed, 2);
    assert_eq!(
        p.who_may_voice.iter().cloned().collect::<BTreeSet<_>>(),
        keys(&[2, 3]),
        "the holders who have not voiced"
    );
    assert!(
        matches!(&p.kind, PendingKind::RootGrant { projects, .. } if projects == &["agent"]),
        "{:?}",
        p.kind
    );
    assert_eq!(
        node.pending_for(&keys(&[3])).await.expect("read").len(),
        1,
        "listed for the third holder too"
    );
    assert!(
        node.pending_for(&keys(&[0x7E]))
            .await
            .expect("read")
            .is_empty(),
        "not listed for a key that is no holder"
    );
    assert!(
        node.pending_for(&keys(&[1]))
            .await
            .expect("read")
            .is_empty(),
        "not listed for the holder who has voiced it"
    );

    // The second voice.
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
    node.put_edition2_statement(&g2, None)
        .await
        .expect("the second voice");
    assert!(
        node.pending_for(&keys(&[1, 2, 3, 0x7E]))
            .await
            .expect("read")
            .is_empty(),
        "the count is met: nothing is waiting"
    );
}

/// One party of a binding: a key on an engine of its own, with its pen and
/// the statements of the key record that engine registered for it.
struct Party {
    engine: Engine,
    pen: Pen,
    record: Vec<Vec<u8>>,
}

async fn party(seed: u8, identity_type: &str) -> Party {
    let s = signer(seed);
    let iss = s.federation_id().await;
    let engine = Engine::with_signer(s, "sqlite::memory:")
        .await
        .expect("a party's engine");
    engine
        .register_self_federation_key(identity_type, None, None)
        .await
        .expect("the party's key record");
    let dir = engine.federation_directory();
    let rec = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), "key:record", &iss)
        .await
        .expect("the party's record")[0];
    let record = dir.edition2_voices(&rec).await.expect("voices");
    Party {
        engine,
        pen: Pen::from_identity_ref(&iss).expect("an identity reference"),
        record,
    }
}

/// An owner binding held in one voice of its two is listed for the key whose
/// voice it waits on, and for no other: with the owner's voice alone, for the
/// bound node; with the node's voice alone, for the owner. A statement in the
/// node's name that the node's key did not sign is no voice. Once both voices
/// are held nothing is listed. The store is a third node: it is neither party.
async fn owner_binding(dsn: &str) {
    use ciris_persist::ask::produce::{owner_binding as binding, BindingScope};
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let store_sig = signer(0xD5);
    let store_ref = store_sig.federation_id().await;
    let store = Engine::with_signer_test_genesis(store_sig, dsn)
        .await
        .expect("store");
    store
        .register_self_federation_key("node", None, None)
        .await
        .expect("the store's key record");
    let owner = party(0xA1, "user").await;
    let node = party(0xB2, "node").await;
    let stranger = party(0xC3, "user").await;
    for p in [&owner, &node, &stranger] {
        for st in &p.record {
            store
                .put_edition2_statement(st, None)
                .await
                .expect("a party's key record is held");
        }
    }
    let one = |k: &str| BTreeSet::from([k.to_owned()]);
    let scopes = |s: &str| vec![s.to_owned()];

    // The owner's voice alone.
    let d = binding(
        &owner.pen,
        &node.pen.iss,
        &scopes("infra:serve"),
        &BindingScope::Federation,
        now_ms(),
    )
    .expect("binding");
    let half = owner.engine.sign_draft(&d).await.expect("the owner signs");
    store
        .put_edition2_statement(&half, None)
        .await
        .expect("the owner's half is kept");
    let row = RowId::of_statement(&half).expect("the binding's row");
    let waits_on_node = |listed: &[ciris_persist::ask::pending::PendingVoice], what: &str| {
        assert_eq!(listed.len(), 1, "{what}: {listed:?}");
        let p = &listed[0];
        assert_eq!(p.row, row, "{what}");
        assert_eq!(
            p.kind,
            PendingKind::OwnerBinding {
                subject: node.pen.iss.clone(),
                owner: owner.pen.iss.clone()
            },
            "{what}"
        );
        assert_eq!(p.voices_held, vec![owner.pen.iss.clone()], "{what}");
        assert_eq!(p.voices_needed, 2, "{what}");
        assert_eq!(p.who_may_voice, vec![node.pen.iss.clone()], "{what}");
    };
    let listed = store.pending_for(&one(&node.pen.iss)).await.expect("read");
    waits_on_node(&listed, "listed for the bound node");
    assert_eq!(
        store
            .owner_bindings_pending_for(&one(&node.pen.iss))
            .await
            .expect("read"),
        listed,
        "the owner bindings alone are the same row"
    );
    assert!(
        store
            .pending_for(&one(&owner.pen.iss))
            .await
            .expect("read")
            .is_empty(),
        "not listed for the owner, who has voiced it"
    );
    assert!(
        store
            .pending_for(&BTreeSet::from([store_ref, stranger.pen.iss.clone()]))
            .await
            .expect("read")
            .is_empty(),
        "not listed for a key the binding does not name"
    );

    // A statement in the node's name, signed by another key: the door keeps
    // it, and it is no voice of the node.
    let forged = further_voice(
        &half,
        &Pen {
            kid: stranger.pen.kid,
            iss: node.pen.iss.clone(),
        },
    )
    .expect("voice draft");
    let forged = stranger
        .engine
        .sign_draft(&forged)
        .await
        .expect("the other key signs");
    store
        .put_edition2_statement(&forged, None)
        .await
        .expect("the door keeps it");
    assert_eq!(
        store
            .federation_directory()
            .edition2_voices(&row)
            .await
            .expect("voices")
            .len(),
        2,
        "the row holds the owner's statement and the other key's"
    );
    let listed = store.pending_for(&one(&node.pen.iss)).await.expect("read");
    waits_on_node(
        &listed,
        "a voice the node's key did not sign changes nothing",
    );

    // The node's own voice: both are held.
    let voice = node
        .engine
        .sign_draft(&further_voice(&half, &node.pen).expect("voice draft"))
        .await
        .expect("the node signs");
    store
        .put_edition2_statement(&voice, None)
        .await
        .expect("the node's voice is kept");
    let both = BTreeSet::from([node.pen.iss.clone(), owner.pen.iss.clone()]);
    assert!(
        store.pending_for(&both).await.expect("read").is_empty(),
        "both voices are held: nothing is waiting"
    );

    // Another binding, with the node's voice alone: it waits on the owner.
    let d2 = binding(
        &owner.pen,
        &node.pen.iss,
        &scopes("infra:relay"),
        &BindingScope::Federation,
        now_ms() + 1,
    )
    .expect("binding");
    let first = owner.engine.sign_draft(&d2).await.expect("the owner signs");
    let row2 = RowId::of_statement(&first).expect("the second binding's row");
    assert_ne!(row2, row);
    let voice2 = node
        .engine
        .sign_draft(&further_voice(&first, &node.pen).expect("voice draft"))
        .await
        .expect("the node signs");
    store
        .put_edition2_statement(&voice2, None)
        .await
        .expect("the node's voice is kept");
    let listed = store.pending_for(&one(&owner.pen.iss)).await.expect("read");
    assert_eq!(listed.len(), 1, "listed for the owner: {listed:?}");
    assert_eq!(listed[0].row, row2);
    assert_eq!(listed[0].voices_held, vec![node.pen.iss.clone()]);
    assert_eq!(listed[0].who_may_voice, vec![owner.pen.iss.clone()]);
    assert!(
        store
            .pending_for(&one(&node.pen.iss))
            .await
            .expect("read")
            .is_empty(),
        "not listed for the node, who has voiced it"
    );
    store
        .put_edition2_statement(&first, None)
        .await
        .expect("the owner's voice is kept");
    assert!(
        store.pending_for(&both).await.expect("read").is_empty(),
        "both voices are held: nothing is waiting"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_owner_binding_is_listed_for_the_key_whose_voice_it_waits_on() {
    owner_binding("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_owner_binding_is_listed_for_the_key_whose_voice_it_waits_on() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    owner_binding(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_short_root_grant_is_listed_for_the_holders_who_may_voice_it() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_short_root_grant_is_listed_for_the_holders_who_may_voice_it() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
