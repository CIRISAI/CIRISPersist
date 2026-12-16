//! v63.2.0 (CC 5.1, *The handshake as rows*) -- **who the signer of an
//! `mls:*` row speaks for**, read by the Kernel's `statement_voice_at` over
//! the row's own causal past (`Engine::mls_row_voice`):
//!
//! - an agent key's row, naming no `also.voice`, speaks for the agent itself
//!   and is admitted;
//! - a person's roster key's row that names no voice head speaks for no
//!   party and is refused;
//! - the same key's row that names the roster head seating it speaks for the
//!   person.
//!
//! Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::MlsError;
use ciris_persist::ask::mls_voice::MlsRowVoice;
use ciris_persist::ask::produce::mls::{leaf_vouch, LeafVouchFacts, VouchPlacement};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, BindingScope, KeyRecord, Occurrence, OccurrenceKind,
    Pen, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref;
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

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "seated-voice").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("seated-voice-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("seated-voice".into()),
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// A device's own record, issued by `issuer`.
async fn device_record(dev: &Person, issuer: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&issuer.pen.iss),
    })
    .expect("device record draft");
    dev.engine.sign_draft(&rec).await.expect("device signs")
}

/// `p` adds `dev` as a device (both voices stored); the person's row id.
async fn occurrence_of(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    head: RowId,
    cites: &[RowId],
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|c| c.0).collect();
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
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = p.engine.sign_draft(&occ).await.expect("person signs");
    // The device's own statement is its proof of possession: it keeps the
    // key's own reference.
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

/// V with one device D (bound at `occ`) and the store.
struct World {
    store: Engine,
    v: Person,
    d: Person,
    occ: RowId,
}

async fn world(dsn: &str) -> World {
    let na = person(dsn, "node").await;
    let v = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let store = na.engine.clone();
    for st in [&na.record, &v.record] {
        put(&store, st).await;
    }
    let v_head = RowId::of_statement(&v.record).unwrap();
    let r = put(&store, &device_record(&d, &v).await).await;
    let occ = occurrence_of(&store, &v, &d, 2_000, v_head, &[r]).await;
    World { store, v, d, occ }
}

fn dref(p: &Person) -> String {
    identity_ref(&p.pen.kid)
}

fn room() -> String {
    format!("group-{}", hex::encode([0x5au8; 32]))
}

/// A leaf vouch signed by `signer` under `pen`, holding `voice`; its row id,
/// held in `store`.
async fn vouch_row(
    store: &Engine,
    signer: &Person,
    pen: &Pen,
    voice: RoomVoice<'_>,
    at_ms: u64,
) -> RowId {
    let room = room();
    let leaf = [0x33u8; 32];
    let bd = leaf_vouch(
        pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&leaf[..], room.as_str())],
            valid_from_ms: at_ms,
            valid_until_ms: at_ms + 1_000_000,
            placement: VouchPlacement::SelfCollective,
            voice,
            asserted_at_ms: at_ms,
        },
    )
    .expect("vouch draft");
    let st = signer.engine.sign_draft(&bd.draft).await.expect("sign");
    put(store, &st).await
}

/// An agent key: no roster seats it, its row names no voice head, and it
/// speaks for itself.
async fn agent_speaks_for_itself(dsn: &str) {
    let w = world(dsn).await;
    let a = person(dsn, "agent").await;
    put(&w.store, &a.record).await;
    let row = vouch_row(&w.store, &a, &a.pen, RoomVoice::Public, 5_000).await;
    let got = w.store.mls_row_voice(&row).await.expect("read");
    assert_eq!(got, MlsRowVoice::SpeaksFor(a.pen.iss.clone()));
    assert!(got.admitted(), "an agent's row is admitted");
}

/// A person's roster key signing as the person, its row naming no voice head:
/// no seat is in the row's past, so it speaks for no party.
async fn roster_key_without_a_voice_head_is_refused(dsn: &str) {
    let w = world(dsn).await;
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let row = vouch_row(&w.store, &w.d, &pen, RoomVoice::Public, 5_000).await;
    let got = w.store.mls_row_voice(&row).await.expect("read");
    assert_eq!(
        got,
        MlsRowVoice::NoParty {
            why: "kid_not_of_iss"
        }
    );
    assert!(!got.admitted(), "a row whose signer speaks for no party");
}

/// The same key naming the roster head that seats it speaks for the person.
async fn roster_key_with_its_voice_head_speaks_for_the_person(dsn: &str) {
    let w = world(dsn).await;
    let head = w
        .store
        .mls_signer_voice(&dref(&w.d))
        .await
        .expect("voice head")
        .expect("a seated key has a voice head");
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let row = vouch_row(&w.store, &w.d, &pen, RoomVoice::Roster(&head.0), 5_000).await;
    let got = w.store.mls_row_voice(&row).await.expect("read");
    assert_eq!(got, MlsRowVoice::SpeaksFor(w.v.pen.iss.clone()));
    assert!(got.admitted());
}

/// A row not held waits; a row that is not an `mls:*` row is not read.
async fn waits_and_refuses_other_rows(dsn: &str) {
    let w = world(dsn).await;
    assert!(matches!(
        w.store.mls_row_voice(&RowId([0x9d; 32])).await,
        Err(MlsError::Waiting(_))
    ));
    assert!(matches!(
        w.store.mls_row_voice(&w.occ).await,
        Err(MlsError::NotRow(_))
    ));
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

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $body(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(agent_voice, agent_speaks_for_itself);
both!(
    roster_key_no_head,
    roster_key_without_a_voice_head_is_refused
);
both!(
    roster_key_with_head,
    roster_key_with_its_voice_head_speaks_for_the_person
);
both!(other_rows, waits_and_refuses_other_rows);
