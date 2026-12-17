//! v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2; the Constitution's ruling of
//! 2026-12-07) — a `self` key grant to a person's ADDED device concludes when
//! it cites the self roster's heads that `seats::devices_of` reads, and reads
//! as one of the two voids where it does not. The private-room case is
//! `blob_gate_private_room::later_device`; this is the person's own content
//! (the content-grant walk's shape: `sub` the owner, one row per device).
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::key_grants::{grant_reading, ConcludedBy, GrantReading};
use ciris_persist::ask::produce::{
    further_voice, key_grant, key_record, occurrence, BindingScope, GrantAt, GrantAxis, GrantTo,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::seats::devices_of;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "key-grants-self").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("key-grants-self-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("key-grants-self".into()),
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

/// `dev` added to `p` at `self`, both voices held on `store`.
async fn add_device(store: &Engine, p: &Person, dev: &Person) -> RowId {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let dev_record = dev.engine.sign_draft(&rec).await.expect("device signs");
    store
        .put_edition2_statement(&dev_record, None)
        .await
        .expect("device record");
    let head = RowId::of_statement(&p.record).unwrap();
    let occ = occurrence(
        &p.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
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
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    for st in [&by_p, &by_d] {
        store
            .put_edition2_statement(st, None)
            .await
            .expect("add held");
    }
    RowId::of_statement(&by_p).unwrap()
}

/// The owner seals its own content to `to`, and the reading of the held row.
async fn grant(store: &Engine, p: &Person, to: &GrantTo<'_>, n: u8) -> GrantReading {
    // The owner's own row sealed the blob: the sealer of a content grant is
    // the blob's writer.
    let writer_row = RowId::of_statement(&p.record).unwrap();
    store
        .federation_directory()
        .put_disclosure_seal(
            &[n ^ 0xA5; 32],
            &[n; 32],
            &writer_row.hex(),
            "self-wrap",
            "self",
        )
        .await
        .expect("the seal");
    let d = key_grant(
        &p.pen,
        to,
        &GrantAxis::Content {
            at_rest_sha256: [n; 32],
            owner: &p.pen.iss,
        },
        &GrantAt::SelfScope,
        ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
        b"a wrap",
        3_000 + u64::from(n),
    )
    .expect("grant draft");
    let st = p.engine.sign_draft(&d).await.expect("the owner signs");
    let out = store.put_edition2_statement(&st, None).await;
    println!("grant {n} to {}: {out:?}", to.key);
    let _ = out.expect("a grant is held, void or not");
    let id = RowId::of_statement(&st).expect("row id");
    let dir = store.federation_directory();
    grant_reading(dir.as_ref(), &id).await.expect("reading")
}

async fn self_grants(dsn: &str) {
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let store = &p.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("the person's record");
    let add = add_device(store, &p, &dev).await;

    let dir = store.federation_directory();
    let devices = devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    println!("devices: {devices:?}");
    let d = devices
        .iter()
        .find(|d| d.key == dev.pen.iss)
        .expect("the added device is live");
    assert!(
        d.roster_heads.contains(&add),
        "the self roster's heads include the add: {:?}",
        d.roster_heads
    );
    let genesis = devices
        .iter()
        .find(|d| d.key == p.pen.iss)
        .expect("the genesis key is live");
    assert_eq!(
        genesis.roster_heads, d.roster_heads,
        "one roster, one set of heads"
    );

    let concludes = |key: &str| GrantReading::Concludes {
        voice: p.pen.iss.clone(),
        key: key.to_owned(),
        by: ConcludedBy::Sealer,
    };
    for (n, key) in [(1u8, &dev.pen.iss), (2, &p.pen.iss)] {
        let to = GrantTo {
            voice: &p.pen.iss,
            key,
            roster: &d.roster_heads,
        };
        assert_eq!(grant(store, &p, &to, n).await, concludes(key), "to {key}");
    }

    // The voids.
    let founding = RowId::of_statement(&p.record).unwrap();
    for (n, what, to, want) in [
        (
            3u8,
            "the added device, citing nothing",
            GrantTo {
                voice: &p.pen.iss,
                key: &dev.pen.iss,
                roster: &[],
            },
            GrantReading::KeyNotOfVoice,
        ),
        (
            4,
            "the added device, citing only the roster's founding",
            GrantTo {
                voice: &p.pen.iss,
                key: &dev.pen.iss,
                roster: std::slice::from_ref(&founding),
            },
            GrantReading::KeyNotOfVoice,
        ),
        (
            5,
            "a voice that is not the content's owner",
            GrantTo {
                voice: &dev.pen.iss,
                key: &dev.pen.iss,
                roster: &d.roster_heads,
            },
            GrantReading::NotSeat,
        ),
    ] {
        let r = grant(store, &p, &to, n).await;
        assert_eq!(r, want, "{what}");
        assert!(r.void_token().is_some(), "{what} names its void");
    }
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $f("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $f(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
        }
    };
}

both!(a_self_grant_to_an_added_device, self_grants);
