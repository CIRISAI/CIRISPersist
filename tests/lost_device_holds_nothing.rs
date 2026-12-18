//! A device whose add names a row nobody holds is left out of its person's
//! list by itself: the person's other keys still sign, share and consent. The
//! gap is named by `devices_of_read`, and only the key whose own add is the
//! gap waits. SQLite.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::content_grants::{recipients, Cohort};
use ciris_persist::ask::seats::{devices_of, devices_of_read, gap_adding, AskError};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_devices_row_holds_nothing_up_on_sqlite() {
    let m = "sqlite::memory:";
    let p = person(0xE1, m).await;
    let d = person(0xE2, m).await;
    let lost = person(0xE3, m).await;
    let store = person(0xE4, m).await.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("P's record");
    add_device_at(&store, &p, &d, 600, true, None).await;
    // The lost device's add names a row nobody holds.
    add_device_at(&store, &p, &lost, 700, true, Some([0x77; 32])).await;
    let dir = store.federation_directory();
    let read = devices_of_read(dir.as_ref(), &p.pen.iss, false)
        .await
        .expect("the list answers");
    println!(
        "devices {:?} left out {:?}",
        read.devices.len(),
        read.left_out
    );
    assert!(
        read.devices.iter().any(|x| x.key == d.pen.iss),
        "the good device is on the list: {read:?}"
    );
    assert!(
        !read.devices.iter().any(|x| x.key == lost.pen.iss),
        "the lost device is not: {read:?}"
    );
    let plain = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices_of answers");
    assert_eq!(plain, read.devices);
    // The good device is not held up by the lost one's gap; the lost one is.
    assert!(gap_adding(dir.as_ref(), &read, &p.pen.iss, &d.pen.iss)
        .await
        .expect("gap")
        .is_empty());
    assert!(!gap_adding(dir.as_ref(), &read, &p.pen.iss, &lost.pen.iss)
        .await
        .expect("gap")
        .is_empty());
    // Sharing: the recipients are the known devices, with no wait.
    let r = recipients(dir.as_ref(), &Cohort::Person(p.pen.iss.clone()))
        .await
        .expect("recipients answer");
    println!("recipients {r:?}");
    // Consenting: the good device's refs are built.
    store
        .consent_refs(&d.pen.iss, &d.pen.iss)
        .await
        .expect("the good device's consent refs are built");
    // The lost device's own place is not known: its consent refs WAIT, and the
    // row its add is missing (the invented head) is among the lacks. (The
    // person is read from the key's own record, issued by P.)
    match store.consent_refs(&lost.pen.iss, &lost.pen.iss).await {
        Err(AskError::Waiting { lacks, .. }) => assert!(
            lacks.contains(&RowId([0x77; 32])),
            "the wait names the row its add lacks: {lacks:?}"
        ),
        other => panic!("the lost device's own consent refs wait: {other:?}"),
    }
}
