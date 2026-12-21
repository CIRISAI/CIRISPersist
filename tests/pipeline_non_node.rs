//! v63.0.0 — the NON-NODE pipeline, end to end, as Server's recipe runs it
//! (Server's `tests/registry_builds.rs` at 62.10): a build pipeline's key is a
//! key record of identity type `node` with no `valid_until`, hosted by NO
//! engine of the store that reads it. Its owner binding waits on the
//! pipeline's own voice (`waits_on_node_voice`, since no engine here holds the
//! pipeline's key), the pipeline voices it through `submit_voice` and it
//! seats; two holders grant `infra:attest` for one project; the owner's
//! acceptance makes the grant in force. Each step answers as stated, on both
//! backends. A postgres leg without `CIRIS_PERSIST_TEST_PG_URL` panics, so a
//! pass means it ran.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

#[path = "common/seat_device.rs"]
mod seat_device;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, pipeline_grant, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "grant-standing").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("grant-standing-{seed}"),
        Some(Arc::new(mldsa)),
        Some("grant-standing".into()),
    ))
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn owner() -> Person {
    let s = signer(0xB2);
    let engine = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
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

/// A person-shaped engine (its own store) whose key record states
/// `identity_types`, `valid_until` unset.
async fn keyed(seed: u8, identity_types: &[&str], record_at_ms: u64) -> Person {
    let s = signer(seed);
    let engine = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&s).await.expect("identity");
    let key = composite_public_key(&s).await.expect("key");
    let rec: Draft =
        key_record_draft(&key, identity_types, record_at_ms, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn recipe(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    // The store that reads: a node of its own, holding the fixture genesis.
    let hub = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("hub");
    let owner = owner().await;
    let pipeline = keyed(0xE7, &["node"], now_ms() - 86_400_000).await;
    assert_ne!(
        hub.local_derived_key_id().await.expect("hub key"),
        pipeline.pen.iss,
        "no engine of the store holds the pipeline's key"
    );
    // 1. The pipeline's key record, `node`, no valid_until; and the owner's.
    for r in [&pipeline.record, &owner.record] {
        let o = hub
            .put_edition2_statement(r, None)
            .await
            .expect("a key record kept");
        eprintln!("record put: {o:?}");
    }

    // 2. The owner binding of the pipeline's key: Waiting on its voice.
    let draft = hub
        .owner_binding_draft(
            &pipeline.pen.iss,
            &["infra:attest".to_owned()],
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            &BindingScope::Federation,
            None,
            now_ms(),
        )
        .await
        .expect("binding draft");
    let binding = owner.engine.sign_draft(&draft).await.expect("owner signs");
    match hub.submit_owner_binding(&binding).await.expect("submitted") {
        VoiceOutcome::Waiting { reason, detail, .. } => {
            assert_eq!(reason, "waits_on_node_voice", "the wait is named");
            assert_eq!(detail, pipeline.pen.iss, "the detail is the pipeline's key");
        }
        other => panic!("the binding waits on the pipeline's voice, got {other:?}"),
    }

    // 3. The pipeline's own voice, through `submit_voice`: Seated.
    let voice = pipeline
        .engine
        .sign_draft(&further_voice(&binding, &pipeline.pen).expect("voice draft"))
        .await
        .expect("the pipeline signs");
    let out = hub.submit_voice(&voice).await.expect("voice submitted");
    if !matches!(out, VoiceOutcome::Seated { .. }) {
        panic!("panicked-detail: the pipeline's voice seats the binding: {out:?}");
    }

    // 4. The grant: infra:attest, one project, voiced by holders 1 and 2.
    let dir = hub.federation_directory();
    let bundle = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force")
        .bundle
        .expect("one bundle")
        .0;
    let g = pipeline_grant(
        &holder_pen(1),
        &pipeline.pen.iss,
        &["infra:attest"],
        &["agent"],
        &bundle,
        now_ms(),
    )
    .expect("grant");
    let g1 = holder_sign(1, &g);
    let g2 = holder_sign(2, &further_voice(&g1, &holder_pen(2)).expect("voice"));
    for st in [&g1, &g2] {
        hub.put_edition2_statement(st, None).await.expect("grant");
    }
    let grant = RowId::of_statement(&g1).expect("grant row");
    let grant_hex = hex::encode(grant.0);
    // Not in force until the owner accepts.
    assert!(
        hub.root_grant_confers(
            &grant_hex,
            "infra:attest:provenance:build_manifest",
            Some("agent")
        )
        .await
        .is_err(),
        "the grant confers nothing before the owner accepts"
    );

    // 4b. Who may be named as the owner when the acceptance is drafted: the
    // person, or one of the person's live devices; not a device the person
    // removed, not a stranger's key.
    let long_ago = now_ms() - 86_000_000;
    let mut devs = Vec::new();
    for seed in [0xB3u8, 0xB4] {
        let d = keyed(seed, &["user"], long_ago).await;
        let key = composite_public_key(&signer(seed)).await.expect("key");
        let (record, added) = seat_device::seat(
            &hub,
            &owner.engine,
            &owner.pen,
            &owner.record,
            &d.engine,
            &d.pen,
            &key,
            long_ago,
        )
        .await;
        devs.push((d, record, added));
    }
    let (live, (gone, gone_record, gone_added)) =
        (&devs[0].0, (&devs[1].0, &devs[1].1, &devs[1].2));
    let removal = seat_device::remove(
        &hub,
        &owner.engine,
        &owner.pen,
        &gone.pen,
        gone_record,
        gone_added,
        // The removal reads the list with the live device on it, so that
        // device's agreement counts.
        &[devs[0].2 .0],
        long_ago + 10_000,
    )
    .await;
    // The person's other device agrees, so the removal lands.
    seat_device::agree(
        &hub,
        &live.engine,
        &live.pen,
        &owner.pen,
        &removal,
        long_ago + 10_001,
    )
    .await;
    let stranger = keyed(0xB5, &["user"], long_ago).await;
    hub.put_edition2_statement(&stranger.record, None)
        .await
        .expect("the stranger's record");
    for (who, accepted, what) in [
        (&owner, true, "the person"),
        (live, true, "a live device of the person"),
        (gone, false, "a device the person removed"),
        (&stranger, false, "a stranger's key"),
    ] {
        let r = hub
            .grant_acceptance_draft(&who.pen.iss, &hex::encode(who.pen.kid), &grant_hex)
            .await;
        assert_eq!(
            r.is_ok(),
            accepted,
            "{what}: the acceptance is drafted for the node's owner only: {:?}",
            r.err()
        );
    }

    // 5. The owner's acceptance, drafted by the host, signed by the owner.
    let acc = hub
        .grant_acceptance_draft(&owner.pen.iss, &hex::encode(owner.pen.kid), &grant_hex)
        .await
        .expect("acceptance draft");
    let acc = owner.engine.sign_draft(&acc).await.expect("owner signs");
    hub.submit_voice(&acc).await.expect("acceptance submitted");

    // A serve node is sent the acceptance as it is sent the grant: both are
    // placed at the federation, so any peer may receive them.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let acc_row = RowId::of_statement(&acc).expect("acceptance row");
        let peer = keyed(0xC3, &["node"], now_ms() - 86_400_000).await.pen.iss;
        let dir = hub.federation_directory();
        for (row, what) in [(grant, "the grant"), (acc_row, "the acceptance")] {
            let m = may_receive(dir.as_ref(), &row, &peer).await.expect("read");
            assert!(
                matches!(m, MayReceive::Yes),
                "{what} to a serve node: {m:?}"
            );
        }
    }

    // The grant reads in force: by its row and by the pipeline's key.
    hub.root_grant_confers(
        &grant_hex,
        "infra:attest:provenance:build_manifest",
        Some("agent"),
    )
    .await
    .expect("the accepted grant confers");
    let k = hub
        .key_confers(
            &pipeline.pen.iss,
            ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE,
            Some("agent"),
        )
        .await
        .expect("read");
    assert!(
        matches!(k, ciris_persist::ask::accord_root::KeyConfers::Yes(..)),
        "the pipeline's key confers: {k:?}"
    );
    let k = hub
        .key_confers(
            &pipeline.pen.iss,
            ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE,
            Some("edge"),
        )
        .await
        .expect("read");
    assert!(
        matches!(k, ciris_persist::ask::accord_root::KeyConfers::No(_)),
        "a project the grant does not list: {k:?}"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_non_node_pipeline_is_seated_granted_and_accepted() {
    recipe("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_non_node_pipeline_is_seated_granted_and_accepted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        panic!("CIRIS_PERSIST_TEST_PG_URL unset, the postgres leg did not run");
    };
    recipe(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// The pipeline's voice on its owner binding, the pipeline's `node` key record
/// asserted at `record_at_ms` with no `valid_until`: the answer `submit_voice`
/// gives. One question, one answer on every backend.
async fn voice_with_record_at(dsn: &str, record_at_ms: u64) -> VoiceOutcome {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let hub = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("hub");
    let owner = owner().await;
    let pipeline = keyed(0xE7, &["node"], record_at_ms).await;
    for r in [&pipeline.record, &owner.record] {
        hub.put_edition2_statement(r, None).await.expect("kept");
    }
    let draft = hub
        .owner_binding_draft(
            &pipeline.pen.iss,
            &["infra:attest".to_owned()],
            &owner.pen.iss,
            &hex::encode(owner.pen.kid),
            &BindingScope::Federation,
            None,
            now_ms(),
        )
        .await
        .expect("binding draft");
    let binding = owner.engine.sign_draft(&draft).await.expect("owner signs");
    hub.submit_owner_binding(&binding).await.expect("submitted");
    let voice = pipeline
        .engine
        .sign_draft(&further_voice(&binding, &pipeline.pen).expect("voice draft"))
        .await
        .expect("the pipeline signs");
    hub.submit_voice(&voice).await.expect("voice submitted")
}

fn must_wait_on_key(label: &str, out: &VoiceOutcome) {
    match out {
        VoiceOutcome::Waiting { reason, detail, .. }
            if reason == "waits_on_key" && detail.contains("CoveringRecord") => {}
        other => panic!("panicked-detail: {label}: the voice answers {other:?}"),
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_node_record_asserted_at_zero_does_not_cover_now() {
    must_wait_on_key("sqlite", &voice_with_record_at("sqlite::memory:", 0).await);
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_node_record_asserted_at_zero_does_not_cover_now() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        panic!("CIRIS_PERSIST_TEST_PG_URL unset, the postgres leg did not run");
    };
    let out = voice_with_record_at(&dsn, 0).await;
    fresh_pg::drop_pg(&base, &name).await;
    must_wait_on_key("postgres", &out);
}
