//! The place a purge's header gets when the clock stands still or goes back (`design/ceg-store/step2/ERASE.md`,
//! CIRISPersist#1389). A test binary of its own, since the clock is the whole process's.
#![cfg(feature = "sqlite")]

use chrono::{DateTime, Utc};
use ciris_persist::federation::steward_purge::PurgeExecution;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::store::{Backend, SqliteBackend};
use std::sync::Arc;

/// The places, in microseconds from the first instant, of headers written when the clock said these nanoseconds.
async fn places(d: &dyn FederationDirectory, clock: &FixedClock, said: &[i64]) -> Vec<i64> {
    let start: DateTime<Utc> = "2026-01-02T03:04:05Z".parse().expect("an instant");
    let mut places = Vec::new();
    for (n, nanos) in said.iter().enumerate() {
        clock.set(start + chrono::Duration::nanoseconds(*nanos));
        let h = PurgeExecution {
            notice_id: format!("{n:064x}"),
            selection_digest: "0".repeat(64),
            claimant_key_id: "claimant".into(),
            legal_basis: "a basis".into(),
            record_count: 0,
            notice_jcs: String::new(),
            cosignatures_json: "[]".into(),
            executed_by: "node".into(),
            origin: "local".into(),
            executed_at: start,
            admitted_at: start,
            finalized_at: None,
        };
        d.put_erasure_execution(&h, &[]).await.expect("put");
        let held = d.purge_execution(&h.notice_id).await.expect("read");
        let place = held.expect("held").admitted_at - start;
        places.push(place.num_microseconds().expect("near"));
    }
    places
}

#[tokio::test(flavor = "multi_thread")]
async fn the_place_goes_on_when_the_clock_does_not() {
    let clock = Arc::new(FixedClock::new(DateTime::UNIX_EPOCH));
    install(clock.clone());
    // It stands still, goes back, goes on by less than a microsecond, and jumps.
    let said = [5_000, 5_000, 1_000, 7_900, 9_000];
    // The fourth is later than the third by its nanoseconds alone, and those are cut off: so two have one place.
    let expected = [5, 6, 7, 7, 9];

    let d = SqliteBackend::open_in_memory().await.expect("open");
    d.run_migrations().await.expect("migrations");
    assert_eq!(places(&d, &clock, &said).await, expected);
    #[cfg(feature = "ceg")]
    {
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let open = || ciris_persist::store::ceg::CegBackend::open(path.clone());
        let d = open().await.expect("open");
        assert_eq!(places(&d, &clock, &said).await, expected);
        // and after an open
        drop(d);
        let d = open().await.expect("open again");
        let again = PurgeExecution {
            notice_id: "f".repeat(64),
            ..d.purge_execution(&"0".repeat(64))
                .await
                .expect("read")
                .expect("held")
        };
        clock.set(DateTime::UNIX_EPOCH);
        d.put_erasure_execution(&again, &[]).await.expect("put");
        let last = d.purge_execution(&format!("{:064x}", 4)).await;
        let now = d.purge_execution(&again.notice_id).await;
        let of = |h: Result<Option<PurgeExecution>, _>| h.expect("read").expect("held").admitted_at;
        assert_eq!(of(now) - of(last), chrono::Duration::microseconds(1));
    }
}
