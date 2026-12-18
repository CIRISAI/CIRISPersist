//! The key that signs reads its own place from the person's list. Where the
//! row that adds it is held but its past is not complete, signing is a WAIT
//! (`is_wait()`, not a backend error); once the missing row arrives, the same
//! call signs with its place. SQLite.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

async fn record_of(p: &Person, dev: &Person, at: u64) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// P's add of `dev` headed at `head`: the statement and the device's voice.
async fn add_of(p: &Person, dev: &Person, head: &RowId, at: u64) -> (Vec<u8>, Vec<u8>) {
    let d = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("add");
    let by_p = p.engine.sign_draft(&d).await.expect("p signs");
    let by_dev = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    (by_p, by_dev)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_whose_add_is_incomplete_waits_then_signs_on_sqlite() {
    let m = "sqlite::memory:";
    let v = person(0xF1, m).await;
    let d = person(0xF2, m).await;
    let d3 = person(0xF3, m).await;
    let e = &d.engine;
    e.put_edition2_statement(&v.record, None).await.expect("V");
    let head = RowId::of_statement(&v.record).unwrap();
    // V adds d3 first; V then adds D, headed at that add.
    let rec3 = record_of(&v, &d3, 500).await;
    let (add1_p, add1_d) = add_of(&v, &d3, &head, 1_000).await;
    let add1 = RowId::of_statement(&add1_p).unwrap();
    let rec_d = record_of(&v, &d, 550).await;
    let (add2_p, add2_d) = add_of(&v, &d, &add1, 2_000).await;
    for st in [&rec_d, &add2_p, &add2_d] {
        e.put_edition2_statement(st, None).await.expect("held");
    }
    let err = e
        .accept_root("root-family-key")
        .await
        .expect_err("D's own add waits for the add before it");
    println!("the wait: {err:?}");
    assert!(err.is_wait(), "a wait, not a backend error: {err:?}");
    assert!(
        format!("{err:?}").contains(&add1.hex()),
        "the wait names the row D's add lacks: {err:?}"
    );
    // The missing row arrives: the same call signs with its place.
    for st in [&rec3, &add1_p, &add1_d] {
        e.put_edition2_statement(st, None).await.expect("arrives");
    }
    e.accept_root("root-family-key")
        .await
        .expect("it signs once its add is complete");
}
