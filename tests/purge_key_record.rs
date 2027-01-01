//! **Can a steward's purge take a key record away?** `src/federation/steward_purge.rs` says "Reach: never a key". A record id
//! `key:...` is refused. This tries the other way: the notice names the **row** of a `key:record`, as `attestation:<row id>`.
//! It pins what Persist answers today on SQLite (CIRISPersist#1389, `design/ceg-store/step2/ERASE.md`).
//!
//! The people, the notice and the clock are as in `tests/steward_purge_v62.rs`.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[path = "common/lose_a_purge.rs"]
mod lose_a_purge;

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

/// The clock is the whole process's, so one test at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A node, its clock, and a person's key record that it holds, with the row of it.
async fn scene() -> (Engine, Arc<OffsetClock>, Vec<u8>, RowId) {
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
    drop(dir);
    (node, clock, record, record_row)
}

/// A steward's notice over this selection, with the voices of two holders of three, held by the node.
async fn counted_notice(node: &Engine, selection: &[String]) -> RowId {
    let dir = node.federation_directory();
    let root = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the genesis in force");
    let notice = steward_purge_notice(
        &pen(1),
        &StewardPurgeNotice {
            lineage: &root.family_key_id.expect("the lineage's name"),
            bundle: &root.bundle.expect("one bundle in force").0,
            selection,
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
    RowId::of_statement(&first).expect("a row")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steward_purge_that_names_the_row_of_a_key_record_takes_it_away() {
    let _one = SERIAL.lock().await;
    let (node, clock, record, record_row) = scene().await;
    let dir = node.federation_directory();
    let selection = vec![row_record(&record_row)];
    let id = counted_notice(&node, &selection).await;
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

/// A purge that names a trace beside a row, on a node that holds no such trace (the CEG store never holds one): the
/// finalize goes on, drops the row and closes. What was deleted of the trace is in no answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_trace_that_is_not_held_stops_no_purge() {
    let _one = SERIAL.lock().await;
    let (node, clock, _, row) = scene().await;
    let dir = node.federation_directory();
    let selection = vec!["trace:a-trace".to_owned(), row_record(&row)];
    let id = counted_notice(&node, &selection).await;
    let done = node
        .steward_purge_execute(&id, &selection, origin::LOCAL)
        .await;
    let notice = done.expect("executed").notice_id;
    // the trace comes first, so an error there would leave the row
    let records = dir.purge_tombstones_of(&notice).await.unwrap();
    let planes: Vec<_> = records.iter().map(|t| t.plane.as_str()).collect();
    assert_eq!(planes, ["trace", "attestation"]);
    let gone = dir.purge_delete_tombstoned_trace("a-trace").await;
    assert_eq!(gone.expect("no error"), (0, 0));
    let gone = dir
        .purge_delete_tombstoned_trace("no tombstone names it")
        .await;
    assert_eq!(gone.expect("no error"), (0, 0));

    clock.0.store(73 * 3600, Ordering::SeqCst);
    let end = node.purge_finalize(&notice).await.expect("finalized");
    assert_eq!(
        (end.rows_dropped, end.blobs_evicted, end.voided),
        (1, 0, false)
    );
    assert!(dir.edition2_voices(&row).await.unwrap().is_empty());
    let header = dir.purge_execution(&notice).await.unwrap().expect("held");
    assert!(header.finalized_at.is_some(), "the purge is closed");
}

/// Is this record refused at the door, under a tombstone?
async fn refused(node: &Engine, record: &[u8]) -> bool {
    match node.put_edition2_statement(record, None).await {
        Ok(_) => false,
        Err(Error::PurgeRefused {
            token: "purge_tombstoned",
            ..
        }) => true,
        Err(e) => panic!("another error: {e:?}"),
    }
}

/// A steward's purge was carried out to its end, and then its records are lost. The notice is still held, and nothing
/// follows from it: a peer's copy of the row is taken in again and served, and no sweep takes it away. Only who has the
/// list can carry the purge out again, and only if the header went too. Carried out twice it ends as once.
#[tokio::test(flavor = "multi_thread")]
async fn a_purge_whose_records_are_lost_does_not_hold() {
    let _one = SERIAL.lock().await;
    let (node, clock, record, row) = scene().await;
    let dir = node.federation_directory();
    let selection = vec![row_record(&row)];
    let id = counted_notice(&node, &selection).await;
    let execute = || node.steward_purge_execute(&id, &selection, origin::LOCAL);
    let notice = execute().await.expect("executed").notice_id;
    clock.0.store(73 * 3600, Ordering::SeqCst);
    let end = node.purge_finalize(&notice).await.expect("finalized");
    assert_eq!(end.rows_dropped, 1);
    assert!(refused(&node, &record).await);

    lose_a_purge::trouble_is(&node, &notice, "none").await;

    // The tombstones alone are lost: the row comes back, and with the header still there nothing writes them again.
    lose_a_purge::lose_a_purge(&node, &notice, false).await;
    assert!(!refused(&node, &record).await, "a peer's copy is taken in");
    let loaded = load_row(dir.as_ref(), &row).await.unwrap();
    assert!(matches!(loaded, Loaded::Row(_)), "and it reads as any row");
    let sweep = node.takedown_sweep().await.expect("sweep");
    assert!(sweep.executed.is_empty());
    let again = execute().await.expect("resumed");
    assert!(!again.tombstoned, "the header says it was done");
    assert!(
        node.purge_finalize(&notice)
            .await
            .unwrap()
            .already_finalized
    );
    assert_eq!(dir.edition2_voices(&row).await.unwrap().len(), 1);
    assert!(!refused(&node, &record).await);

    let missing = "TombstonesMissing { said: 1, held: 0 }, NoDoorToday, steward_purge";
    lose_a_purge::trouble_is(&node, &notice, missing).await;

    // With the header gone too, the same call with the same list does all of it once more.
    assert!(dir.purge_execution(&notice).await.unwrap().is_some());
    lose_a_purge_header(&node, &notice, &selection).await;
    let sweep = node.takedown_sweep().await.expect("sweep");
    assert!(sweep.executed.is_empty(), "no sweep has the list");
    assert!(!refused(&node, &record).await);
    let no_header = "NoHeader, GetTheListAgain, steward_purge";
    lose_a_purge::trouble_is(&node, &notice, no_header).await;
    assert!(execute().await.expect("executed again").tombstoned);
    lose_a_purge::trouble_is(&node, &notice, "none").await;
    assert!(refused(&node, &record).await);
    let early = node.purge_finalize(&notice).await;
    assert!(
        matches!(&early, Err(Error::PurgeRefused { token, .. }) if *token == "purge_not_settled"),
        "the waiting time begins anew: {early:?}"
    );
    clock.0.store(2 * 73 * 3600, Ordering::SeqCst);
    let end = node.purge_finalize(&notice).await.expect("finalized again");
    assert_eq!((end.rows_dropped, end.voided), (1, false));
    assert!(dir.edition2_voices(&row).await.unwrap().is_empty());
    assert!(refused(&node, &record).await);
    clock.0.store(0, Ordering::SeqCst);
}

/// The header of a notice whose tombstones are lost already goes too.
async fn lose_a_purge_header(node: &Engine, notice: &str, selection: &[String]) {
    use ciris_persist::federation::steward_purge::{PurgePlane, PurgeTombstone};
    let dir = node.federation_directory();
    let header = dir.purge_execution(notice).await.unwrap().expect("held");
    let one = PurgeTombstone {
        notice_id: notice.to_owned(),
        ordinal: 0,
        plane: PurgePlane::Attestation,
        record_ref: selection[0].rsplit(':').next().expect("an id").to_owned(),
        derived_from: None,
    };
    dir.put_erasure_execution(&header, &[one])
        .await
        .expect("put");
    lose_a_purge::lose_a_purge(node, notice, true).await;
}
