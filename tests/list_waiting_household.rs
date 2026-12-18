//! A household member that holds a device's planned occurrence at the family
//! but not the device's add at `self`: the device list answers with the devices
//! it can name and says what it left out (`devices_of_read`), and `list_waiting` answers with the wait
//! instead of an error. It names the missing add, finds the planned row by the
//! person's key alone (`identity_key_id`), and is complete once the add is
//! put. Both backends; postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::list_owed::list_waiting;
use ciris_persist::ask::produce::{
    found_room, further_voice, key_record, occurrence, BindingScope, Founder, Founding, GroupKind,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::{devices_of, devices_of_read, gap_adding};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "household").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("household-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("household".into()),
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

async fn put(e: &Engine, st: &[u8]) {
    e.put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|x| panic!("kept: {x:?}"));
}

fn add_at<'a>(
    p: &'a Person,
    d: &'a Person,
    head: &'a RowId,
    at: BindingScope<'a>,
) -> Occurrence<'a> {
    Occurrence {
        kind: OccurrenceKind::DeviceUnderPerson {
            bound_key_types: &["user"],
        },
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d.pen.iss,
        device_class: "phone",
        asserted_at_ms: 3_000,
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
        at,
    }
}

async fn a_household_member_holding_the_planned_row_but_not_the_add(dsn: &str) {
    let p = person(dsn).await;
    let d2 = person(dsn).await;
    let m = person(dsn).await;
    let store = m.engine.clone();
    let dir = store.federation_directory();
    // The person's own store makes the rows; the member is given all but the add.
    for st in [&p.record, &m.record] {
        put(&store, st).await;
    }
    let rec = key_record(&KeyRecord {
        key: &d2.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("D2's record draft");
    put(&store, &d2.engine.sign_draft(&rec).await.unwrap()).await;
    let p_rec = RowId::of_statement(&p.record).unwrap();
    let add = occurrence(&p.pen, &add_at(&p, &d2, &p_rec, BindingScope::SelfScope))
        .expect("D2's add at self");
    let add_p = p.engine.sign_draft(&add).await.unwrap();
    let add_d = d2
        .engine
        .sign_draft(&further_voice(&add_p, &d2.pen).unwrap())
        .await
        .unwrap();
    let add_row = RowId::of_statement(&add_p).unwrap();
    // The household and the planned occurrence at the family, naming the add.
    let founders = [
        Founder {
            key: p.pen.iss.clone(),
            role: None,
        },
        Founder {
            key: m.pen.iss.clone(),
            role: None,
        },
    ];
    let nonce = [7u8; 32];
    let fam = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Family,
            name: "household",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found the family");
    let fam_p = p.engine.sign_draft(&fam.draft).await.unwrap();
    let fam_m = m
        .engine
        .sign_draft(&further_voice(&fam_p, &m.pen).unwrap())
        .await
        .unwrap();
    put(&store, &fam_p).await;
    put(&store, &fam_m).await;
    let planned = occurrence(
        &p.pen,
        &add_at(&p, &d2, &add_row, BindingScope::Family(&fam.group)),
    )
    .expect("the planned occurrence");
    let planned_p = p.engine.sign_draft(&planned).await.unwrap();
    let planned_d = d2
        .engine
        .sign_draft(&further_voice(&planned_p, &d2.pen).unwrap())
        .await
        .unwrap();
    let planned_row = RowId::of_statement(&planned_p).unwrap();
    put(&store, &planned_p).await;
    put(&store, &planned_d).await;

    // The list answers with the devices it can name and says what it left out:
    // the planned row stays out until its add is held.
    let read = devices_of_read(dir.as_ref(), &p.pen.iss, false)
        .await
        .expect("devices_of_read answers");
    assert!(
        read.lacks().contains(&add_row),
        "devices_of_read names the missing add: {read:?}"
    );
    assert!(
        read.left_out.iter().any(|l| l.row == planned_row),
        "the planned row is left out: {read:?}"
    );
    let plain = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices_of answers");
    assert_eq!(plain, read.devices, "the plain list is the same devices");
    assert!(
        !plain.iter().any(|d| d.key == d2.pen.iss),
        "the device whose add is missing is not on the list yet: {plain:?}"
    );
    // Only a gap that adds the asking key holds that key up.
    assert!(
        !gap_adding(dir.as_ref(), &read, &p.pen.iss, &d2.pen.iss)
            .await
            .expect("gap")
            .is_empty(),
        "the planned row adds D2: D2's own signing waits"
    );
    assert!(
        gap_adding(dir.as_ref(), &read, &p.pen.iss, &p.pen.iss)
            .await
            .expect("gap")
            .is_empty(),
        "P's own signing does not wait for D2's add"
    );
    // list_waiting answers, with the wait, and finds the row by P's key alone.
    let w = list_waiting(dir.as_ref(), &p.pen.iss, &[])
        .await
        .expect("list_waiting answers where devices_of waits");
    assert!(w.lacks.contains(&add_row), "names the missing add: {w:?}");
    assert!(
        w.waiting.contains(&planned_row),
        "reports the planned row as waiting: {w:?}"
    );
    assert!(!w.is_complete());
    // The add arrives: the list is complete.
    put(&store, &add_p).await;
    put(&store, &add_d).await;
    let w = list_waiting(dir.as_ref(), &p.pen.iss, &[])
        .await
        .expect("list_waiting");
    assert!(w.is_complete(), "nothing waits once the add is held: {w:?}");
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

#[test]
fn a_member_without_the_add_sqlite() {
    big(|| a_household_member_holding_the_planned_row_but_not_the_add("sqlite::memory:"));
}

#[cfg(feature = "postgres")]
#[test]
fn a_member_without_the_add_postgres() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        a_household_member_holding_the_planned_row_but_not_the_add(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}
