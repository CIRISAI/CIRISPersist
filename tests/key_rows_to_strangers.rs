//! 63.2.0 -- the rows a stranger must be able to fetch: a person's key
//! record, a second device's key record, the device-add (occurrence) row, and
//! a key's revocation are each placed for every peer by the Kernel's copy
//! route, so `may_receive` answers `Yes` for a stranger's key and
//! `statement_for_peer_by_statement` hands the statement over as stored.
//! Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, revoke_key, BindingScope, GrantPlacement, KeyRecord,
    KeyRevocation, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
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

/// A key of identity type `ty`.
async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "mls-reads").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("mls-reads-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("mls-reads".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

/// Add `dev` under `p` (the person issues the device's record; the person and
/// the device voice the occurrence), into `store`.
async fn add_device(store: &Engine, p: &Person, dev: &Person, at_ms: u64) -> RowId {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 0,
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
            asserted_at_ms: at_ms,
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
            at: BindingScope::Federation,
        },
    )
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    store
        .put_edition2_statement(&by_p, None)
        .await
        .expect("add held");
    match store
        .put_edition2_statement(&by_d, None)
        .await
        .expect("add held")
    {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the device add: {other:?}"),
    }
}

use ciris_persist::ask::audience::{may_receive, MayReceive};

async fn stranger_asks(store: &Engine, who: &str, row: RowId, stmt: &[u8], x: &Person) {
    let dir = store.federation_directory();
    let got = may_receive(dir.as_ref(), &row, &x.pen.iss)
        .await
        .unwrap_or_else(|e| panic!("assert {who}: may_receive errs: {e:?}"));
    assert!(
        matches!(got, MayReceive::Yes),
        "assert {who}: a stranger is placed it: {got:?}"
    );
    let id = ciris_persist::federation::edition2::receipts::statement_id_of(stmt).expect("id");
    let served = store
        .statement_for_peer_by_statement(&x.pen.iss, &id)
        .await
        .unwrap_or_else(|e| panic!("assert {who}: serve errs: {e:?}"));
    assert_eq!(
        served.as_deref(),
        Some(stmt),
        "assert {who}: served as stored"
    );
}

async fn rows_a_stranger_fetches(dsn: &str) {
    let p = person(dsn, "user").await;
    let dev = person(dsn, "user").await;
    let x = person(dsn, "user").await;
    let e = &p.engine;
    let rid = |s: &[u8]| RowId::of_statement(s).expect("row");
    e.put_edition2_statement(&p.record, None)
        .await
        .expect("record");
    stranger_asks(e, "key record", rid(&p.record), &p.record, &x).await;
    let occ = add_device(e, &p, &dev, 3_000).await;
    let dev_record = e
        .federation_directory()
        .edition2_voices(&occ)
        .await
        .expect("voices");
    assert!(!dev_record.is_empty(), "assert the device add is held");
    // the second device's own key record
    let drow = {
        let rec = key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 0,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("device record draft");
        dev.engine.sign_draft(&rec).await.expect("signs")
    };
    stranger_asks(e, "device key record", rid(&drow), &drow, &x).await;
    stranger_asks(e, "device add", occ, &dev_record[0], &x).await;
    let rev = revoke_key(
        &p.pen,
        &KeyRevocation {
            revoked_key: &dev.pen.iss,
            revoked_after_ms: Some(3_500),
            placement: GrantPlacement::Federation,
            trusted_through: &[],
            asserted_at_ms: 5_000,
        },
    )
    .expect("revocation");
    let rev = p.engine.sign_draft(&rev).await.expect("signs");
    e.put_edition2_statement(&rev, None).await.expect("held");
    stranger_asks(e, "revocation", rid(&rev), &rev, &x).await;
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

both!(strangers_fetch_key_rows, rows_a_stranger_fetches);
