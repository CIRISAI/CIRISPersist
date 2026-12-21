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
