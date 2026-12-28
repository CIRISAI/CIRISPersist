//! A held content grant that cannot be projected into the at-rest table is
//! counted, once, and only then. Both backends. Its own file: the count is the
//! process's.
#![cfg(feature = "sqlite")]
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    further_voice, key_grant, key_record, occurrence, BindingScope, GrantAt, GrantAxis, GrantTo,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "late-list").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("late-list-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("late-list".into()),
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

/// `dev`'s key record, issued by `p` and signed by `dev`.
async fn device_record(p: &Person, dev: &Person) -> Vec<u8> {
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
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// The statements of `dev` added to `p` at `self`: the person's, then the
/// device's own voice. Nothing is put.
async fn add_of(p: &Person, dev: &Person, head: &RowId, at: u64) -> [Vec<u8>; 2] {
    let occ = occurrence(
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
    .expect("device add");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    [by_p, by_d]
}

async fn slot(e: &Engine, sha: &[u8; 32], key: &str) -> Option<(String, String, Option<String>)> {
    use ciris_persist::federation::BlobStorage;
    if let Some(b) = e.sqlite_backend() {
        return b.get_at_rest_grant_row(sha, key).await.expect("slot");
    }
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
        return b.get_at_rest_grant_row(sha, key).await.expect("slot");
    }
    #[cfg(feature = "postgres")]
    {
        if let Some(b) = e.postgres_backend() {
            return b.get_at_rest_grant_row(sha, key).await.expect("slot");
        }
    }
    panic!("no backend");
}

/// `draft` with its `wrap_algorithm` replaced, re-encoded and ready to sign.
fn with_wrap_algorithm(draft: &Draft, alg: &str) -> Draft {
    use ciris_verify_core::cde::{self, Value};
    let Value::Map(mut m) = cde::decode(&draft.payload).expect("payload cbor") else {
        panic!("a payload is a map");
    };
    for (k, v) in &mut m {
        if k.as_text() == Some("wrap_algorithm") {
            *v = Value::Text(alg.to_owned());
        }
    }
    let payload = cde::encode(&Value::Map(m));
    Draft {
        protected: draft.protected.clone(),
        sig_structure: ciris_verify_core::edition2::sig_structure(&draft.protected, &payload),
        payload,
    }
}

async fn seal(p: &Person, sha: [u8; 32]) {
    p.engine
        .federation_directory()
        .put_disclosure_seal(
            &fresh(),
            &sha,
            &RowId::of_statement(&p.record).unwrap().hex(),
            "self-wrap",
            "self",
        )
        .await
        .expect("the seal");
}

/// A held content grant that cannot be projected into the at-rest table is
/// counted, once, and only then: a grant that projects counts nothing, and
/// neither does an unrelated row. (The table takes one wrap algorithm; the
/// grant here states the other, which the door admits.)
async fn unprojected_counted(dsn: &str) {
    let counted = || ciris_persist::ask::counters::counters().content_grants_unprojected;
    let p = person(dsn).await;
    let dev = person(dsn).await;
    let stranger = person(dsn).await;
    let store = &p.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("record");
    store
        .put_edition2_statement(&device_record(&p, &dev).await, None)
        .await
        .expect("the device's record");
    let first = RowId::of_statement(&p.record).unwrap();
    let [add_p, add_d] = add_of(&p, &dev, &first, 2_000).await;
    for st in [&add_p, &add_d] {
        store.put_edition2_statement(st, None).await.expect("add");
    }
    let add = RowId::of_statement(&add_p).unwrap();
    let grant = |sha: [u8; 32], n: u64| {
        key_grant(
            &p.pen,
            &GrantTo {
                voice: &p.pen.iss,
                key: &dev.pen.iss,
                roster: std::slice::from_ref(&add),
            },
            &GrantAxis::Content {
                at_rest_sha256: sha,
                owner: &p.pen.iss,
            },
            &GrantAt::SelfScope,
            ciris_persist::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
            b"a wrap",
            3_000 + n,
        )
        .expect("grant draft")
    };
    let before = counted();
    // A grant that projects counts nothing.
    let ok_sha = fresh();
    seal(&p, ok_sha).await;
    let g = p.engine.sign_draft(&grant(ok_sha, 1)).await.expect("sign");
    store.put_edition2_statement(&g, None).await.expect("held");
    assert!(slot(store, &ok_sha, &dev.pen.iss).await.is_some());
    assert_eq!(counted(), before, "a projected grant is not counted");
    // One that cannot be projected counts once.
    let bad_sha = fresh();
    seal(&p, bad_sha).await;
    let other = with_wrap_algorithm(&grant(bad_sha, 2), "xwing_hpke_aes256_gcm_hkdf_sha256");
    let g = p.engine.sign_draft(&other).await.expect("sign");
    store.put_edition2_statement(&g, None).await.expect("held");
    assert!(slot(store, &bad_sha, &dev.pen.iss).await.is_none());
    assert_eq!(counted(), before + 1, "the grant that cannot be projected");
    // An unrelated row counts nothing more.
    store
        .put_edition2_statement(&stranger.record, None)
        .await
        .expect("record");
    assert_eq!(counted(), before + 1, "nothing else is counted");
}

/// One test: the count is the process's, so the backends run one after
/// another.
#[tokio::test(flavor = "multi_thread")]
async fn an_unprojected_content_grant_is_counted_once() {
    unprojected_counted("sqlite::memory:").await;
    #[cfg(feature = "postgres")]
    {
        if let Some((dsn, base, name)) = fresh_pg::fresh_pg().await {
            unprojected_counted(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        } else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        }
    }
}
