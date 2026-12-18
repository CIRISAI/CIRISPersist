//! v62.0.3 (smalls) — the SEAT BATCH, witnessed over real device adds on BOTH
//! backends (Kernel 0.6.11; the Constitution's ruling: one body's concurrent
//! counted changes by the SAME deciding voices at the same head are ONE
//! batch).
//!
//! A person's seated keys are `ask::seats::person_keys`: the crate's
//! `seat::person_keys` over the held rows. Concurrent device adds name one
//! head (the person's key record); each is the person's voice and the
//! device's own:
//!
//! - 1, 2 and 3 concurrent adds of the SAME device D by person A seat {A, D};
//! - concurrent adds of DISTINCT devices seat A and every device;
//! - 9 concurrent adds answer promptly (a bound well past a quiet run's):
//!   the blow-up this replaces (`/home/emoore/persist_seat_hang_4127690a.jsonl`)
//!   never answered.
//!
//! A device's key record is ISSUED BY THE PERSON (`KeyRecord::issuer`, the
//! device add; `tests/occurrence_plan.rs`), else the add does not conclude.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, occurrence_concluded, person_keys};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "seat-batch").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("seat-batch-{seed}"),
        Some(Arc::new(mldsa)),
        Some("seat-batch".into()),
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

/// A device `d`'s key record, issued by the person `a`, held on `a`'s store.
async fn issue_device(a: &Person, d: &Person) {
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&a.pen.iss),
    })
    .expect("device record draft");
    let st = d.engine.sign_draft(&rec).await.expect("device signs");
    a.engine
        .put_edition2_statement(&st, None)
        .await
        .expect("device record");
}

/// One device add of `d` by `a` at `at`: `head` and `further` are the heads it
/// names. The person's voice, then the device's. Returns the row.
async fn add(a: &Person, d: &Person, head: &RowId, further: &[[u8; 32]], at: u64) -> RowId {
    let occ = occurrence(
        &a.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: at,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: further,
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("device add");
    let by_a = a.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = d
        .engine
        .sign_draft(&further_voice(&by_a, &d.pen).unwrap())
        .await
        .expect("device signs");
    for st in [&by_a, &by_d] {
        a.engine
            .put_edition2_statement(st, None)
            .await
            .expect("occurrence voice");
    }
    RowId::of_statement(&by_a).unwrap()
}

/// What `a`'s store seats for `a`, and how long the answer took.
async fn seated(a: &Person) -> (BTreeSet<String>, Duration) {
    let dir = a.engine.federation_directory();
    let t = Instant::now();
    let keys = person_keys(dir.as_ref(), &a.pen.iss)
        .await
        .expect("person_keys answers");
    (keys, t.elapsed())
}

fn set(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|k| (*k).to_owned()).collect()
}

async fn scenario(dsn: &str) {
    let bound = Duration::from_secs(5);
    let at0 = 2_000;

    // 1, 2, 3 concurrent adds of the SAME device by A: seated {A, D}.
    for n in 1u8..=3 {
        let a = person(0x70 + n, dsn).await;
        let d = person(0x78 + n, "sqlite::memory:").await;
        a.engine
            .put_edition2_statement(&a.record, None)
            .await
            .expect("person record");
        issue_device(&a, &d).await;
        let head = RowId::of_statement(&a.record).unwrap();
        for i in 0..u64::from(n) {
            add(&a, &d, &head, &[], at0 + i).await;
        }
        let (keys, took) = seated(&a).await;
        let want = set(&[&a.pen.iss, &d.pen.iss]);
        assert_eq!(keys, want, "{n} concurrent adds of the same device");
        assert!(took < bound, "{n} adds answered in {took:?}");
    }

    // Distinct devices: A plus every device.
    let a = person(0x7C, dsn).await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("person record");
    let head = RowId::of_statement(&a.record).unwrap();
    let mut devs = Vec::new();
    let mut tips = Vec::new();
    for i in 0u8..3 {
        let d = person(0x90 + i, "sqlite::memory:").await;
        issue_device(&a, &d).await;
        tips.push(add(&a, &d, &head, &[], at0 + u64::from(i)).await);
        devs.push(d);
    }
    let (keys, took) = seated(&a).await;
    let mut want: Vec<&str> = vec![&a.pen.iss];
    want.extend(devs.iter().map(|d| d.pen.iss.as_str()));
    assert_eq!(keys, set(&want), "distinct devices: A and every device");
    assert!(took < bound, "answered in {took:?}");

    // Every tip concluded, and `devices_of` reads the same seat.
    let dir = a.engine.federation_directory();
    for t in &tips {
        assert!(occurrence_concluded(dir.as_ref(), t).await.unwrap());
    }
    let live = devices_of(
        dir.as_ref(),
        &a.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap();
    assert_eq!(
        live.iter().map(|x| x.key.clone()).collect::<BTreeSet<_>>(),
        set(&want),
        "devices_of reads the same seat"
    );

    // NOT witnessed here: a MERGE over the tips (a further add naming them as
    // `head` / `further_heads`). It does not conclude over this fixture (the
    // person's voice and the added device's): the live roster at the merged
    // heads is {A, every device}, and `self_roster_add` counts a strict
    // majority of the others. Open with the lead (see the report).

    // NINE concurrent adds (distinct devices, one head) answer promptly.
    let a = person(0x7D, dsn).await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("person record");
    let head = RowId::of_statement(&a.record).unwrap();
    let mut want: Vec<String> = vec![a.pen.iss.clone()];
    for i in 0u8..9 {
        let d = person(0xA0 + i, "sqlite::memory:").await;
        issue_device(&a, &d).await;
        add(&a, &d, &head, &[], at0 + u64::from(i)).await;
        want.push(d.pen.iss.clone());
    }
    let (keys, took) = seated(&a).await;
    assert_eq!(
        keys,
        want.iter().cloned().collect::<BTreeSet<_>>(),
        "nine concurrent adds"
    );
    assert!(took < bound, "nine concurrent adds answered in {took:?}");

    // NINE concurrent adds of the SAME device.
    let a = person(0x7E, dsn).await;
    let d = person(0xB0, "sqlite::memory:").await;
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("person record");
    issue_device(&a, &d).await;
    let head = RowId::of_statement(&a.record).unwrap();
    for i in 0..9u64 {
        add(&a, &d, &head, &[], at0 + i).await;
    }
    let (keys, took) = seated(&a).await;
    assert_eq!(keys, set(&[&a.pen.iss, &d.pen.iss]));
    assert!(took < bound, "nine adds of one device answered in {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_device_adds_are_one_batch_sqlite() {
    scenario("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_device_adds_are_one_batch_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    scenario(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
