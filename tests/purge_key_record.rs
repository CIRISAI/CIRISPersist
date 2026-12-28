//! **Can a steward's purge take a key record away?** `src/federation/steward_purge.rs` says "Reach: never a key". A record id
//! `key:...` is refused. This tries the other way: the notice names the **row** of a `key:record`, as `attestation:<row id>`.
//! It pins what Persist answers today on SQLite (CIRISPersist#1389, `design/ceg-store/step2/ERASE.md`).
//!
//! The people, the notice and the clock are as in `tests/steward_purge_v62.rs`.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, steward_purge_notice, Pen, PurgePlacement, StewardPurgeNotice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::steward::row_record;
use ciris_persist::ask::takedown::origin;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, identity_ref_of, kid_of, test_key,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// The system clock moved by an offset the scenario sets.
struct OffsetClock(AtomicI64);

impl ciris_persist::host::clock::Clock for OffsetClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::seconds(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        ciris_persist::host::clock::SystemClock.monotonic()
    }
}

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "steward").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("steward-{seed}"),
        Some(Arc::new(mldsa)),
        Some("steward".into()),
    ))
}

fn holder(seed: u8, d: &Draft) -> Vec<u8> {
    d.assemble(
        test_key(seed)
            .sign(&d.sig_structure)
            .expect("a fixture key signs"),
    )
}

fn pen(seed: u8) -> Pen {
    Pen {
        kid: kid_of(seed),
        iss: identity_ref_of(seed),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steward_purge_that_names_the_row_of_a_key_record_takes_it_away() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let clock = Arc::new(OffsetClock(AtomicI64::new(0)));
    ciris_persist::host::clock::install(clock.clone());

    // a person with a key record, held by the node, and a row the person signed
    let s = signer(0xA1);
    let own = Engine::with_signer_pre_genesis(s.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&s)
        .await
        .expect("key");
    let draft = key_record_draft(&key, &["user"], 0, None, None).expect("draft");
    let record = own.sign_draft(&draft).await.expect("sign");
    let record_row = RowId::of_statement(&record).expect("a row");
    let node = Engine::with_signer_test_genesis(signer(0xD1), "sqlite::memory:")
        .await
        .expect("node");
    node.put_edition2_statement(&record, None)
        .await
        .expect("the door keeps it");
    let dir = node.federation_directory();
    assert_eq!(dir.edition2_voices(&record_row).await.unwrap().len(), 1);

    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force");
    let selection = vec![row_record(&record_row)];
    let notice = steward_purge_notice(
        &pen(1),
        &StewardPurgeNotice {
            lineage: &root.family_key_id.expect("the lineage's name"),
            bundle: &root.bundle.expect("one bundle in force").0,
            selection: &selection,
            selection_counts: None,
            content_holders: &[],
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "a key record",
            expires_at_ms: None,
            placement: PurgePlacement::Commons,
            asserted_at_ms: bundle_v2().asserted_at_ms + 4000,
        },
    )
    .expect("the notice is made");
    let first = holder(1, &notice);
    let second = holder(2, &further_voice(&first, &pen(2)).expect("a second voice"));
    for st in [&first, &second] {
        node.put_edition2_statement(st, None)
            .await
            .expect("the door keeps it");
    }
    let id = RowId::of_statement(&first).expect("a row");
    let done = node
        .steward_purge_execute(&id, &selection, origin::LOCAL)
        .await;
    // It is not refused. The list that is asked for each row has `key:revocation` and not `key:record`.
    let done = done.expect("today it is executed");
    assert!(done.tombstoned && done.records == 1);
    let again = node.put_edition2_statement(&record, None).await;
    let refused =
        matches!(&again, Err(Error::PurgeRefused { token, .. }) if *token == "purge_tombstoned");
    assert!(refused, "the record is refused from now on: {again:?}");
    assert_eq!(
        dir.edition2_voices(&record_row).await.unwrap().len(),
        1,
        "held until the dwell is over"
    );

    clock.0.store(73 * 3600, Ordering::SeqCst);
    let end = node
        .purge_finalize(&done.notice_id)
        .await
        .expect("finalized");
    assert_eq!((end.rows_dropped, end.voided), (1, false));
    assert!(
        dir.edition2_voices(&record_row).await.unwrap().is_empty(),
        "the key record is gone"
    );
    let loaded = load_row(dir.as_ref(), &record_row).await.unwrap();
    assert!(!matches!(loaded, Loaded::Row(_)));
    let again = node.put_edition2_statement(&record, None).await;
    assert!(
        matches!(again, Err(Error::PurgeRefused { .. })),
        "and it cannot come back: {again:?}"
    );
    // The read model of the keys was made from the record, and nothing takes it out of there.
    assert!(dir
        .lookup_public_key(&sub_of(&record))
        .await
        .unwrap()
        .is_some());
}

fn sub_of(statement: &[u8]) -> String {
    ciris_persist::ask::rows::decode_statement(statement)
        .expect("decode")
        .sub
}
