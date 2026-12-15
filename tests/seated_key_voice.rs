//! v63.1.0 -- a key bound under an identity signs as that identity, and a
//! statement's voice is read with the Kernel's answer over the row's own past.
//!
//! The producer half: [`signer_pen`] names the identity a seated key signs
//! as; an unbound key, the identity key itself, and a key's own rows keep the
//! key's own reference. The door half: [`statement_voice_at`] answers one
//! variant of the Kernel's `StatementVoice` per case, and waits where the
//! row's past is not held. Both backends; postgres runs on a database of its
//! own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::party::statement_voice_at;
use ciris_persist::ask::produce::{
    claim_withdraw, device_grant, further_voice, key_record, occurrence, BindingScope, DeviceGrant,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::AskError;
use ciris_persist::ask::withdrawals::withdrawn_over;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{
    composite_public_key, signer_identity, signer_pen,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

type Voice = ciris_persist::present::k5::seat::StatementVoice<String>;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    signer: Arc<LocalSigner>,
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
        signer,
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

/// V with one device D (bound at `occ`), a bystander U, and the store.
struct World {
    store: Engine,
    v: Person,
    d: Person,
    u: Person,
    occ: RowId,
}

async fn world(dsn: &str) -> World {
    let na = person(dsn, "node").await;
    let v = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let u = person(dsn, "user").await;
    let store = na.engine.clone();
    for st in [&na.record, &v.record, &u.record] {
        put(&store, st).await;
    }
    let v_head = RowId::of_statement(&v.record).unwrap();
    let r = put(&store, &device_record(&d, &v).await).await;
    let occ = occurrence_of(&store, &v, &d, 2_000, v_head, &[r]).await;
    World {
        store,
        v,
        d,
        u,
        occ,
    }
}

fn dref(p: &Person) -> String {
    identity_ref(&p.pen.kid)
}

async fn voice(w: &World, at: &RowId, kid: &str, iss: &str, own: bool) -> Result<Voice, AskError> {
    let dir = w.store.federation_directory();
    statement_voice_at(dir.as_ref(), at, &kid.to_owned(), &iss.to_owned(), own).await
}

async fn seated_key_signs_as_its_identity(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    // The seated key signs as the identity it is bound under, kid its own.
    let (kid, iss) = signer_pen(dir.as_ref(), &w.d.signer, false)
        .await
        .expect("seated pen");
    assert_eq!(kid, w.d.pen.kid, "kid stays the key's own");
    assert_eq!(iss, w.v.pen.iss, "a seated key signs as its identity");
    // Its two own rows keep the key's own reference.
    let (_, own) = signer_pen(dir.as_ref(), &w.d.signer, true)
        .await
        .expect("own-row pen");
    assert_eq!(own, w.d.pen.iss, "its proof of possession is its own");
    // The identity's genesis key and an unbound key sign as themselves.
    let (_, v_iss) = signer_pen(dir.as_ref(), &w.v.signer, false)
        .await
        .expect("identity pen");
    assert_eq!(v_iss, w.v.pen.iss);
    let (_, u_iss) = signer_pen(dir.as_ref(), &w.u.signer, false)
        .await
        .expect("unbound pen");
    assert_eq!(u_iss, w.u.pen.iss, "an unbound key signs as itself");
}

async fn voice_speaks_for(dsn: &str) {
    let w = world(dsn).await;
    let got = voice(&w, &w.occ, &dref(&w.d), &w.v.pen.iss, false)
        .await
        .expect("answer");
    assert_eq!(got, Voice::SpeaksFor(w.v.pen.iss.clone()));
    assert_eq!(got.as_str(), "speaks_for");
}

async fn voice_kid_not_of_iss(dsn: &str) {
    let w = world(dsn).await;
    let got = voice(&w, &w.occ, &dref(&w.d), &w.u.pen.iss, false)
        .await
        .expect("answer");
    assert_eq!(got, Voice::KidNotOfIss);
    assert_eq!(got.as_str(), "kid_not_of_iss");
}

async fn voice_seated_key_signs_as_itself(dsn: &str) {
    let w = world(dsn).await;
    let got = voice(&w, &w.occ, &dref(&w.d), &dref(&w.d), false)
        .await
        .expect("answer");
    assert_eq!(got, Voice::SeatedKeySignsAsItself);
    assert_eq!(got.as_str(), "seated_key_signs_as_itself");
}

async fn voice_own_row(dsn: &str) {
    let w = world(dsn).await;
    let got = voice(&w, &w.occ, &dref(&w.d), &dref(&w.d), true)
        .await
        .expect("answer");
    assert_eq!(got, Voice::OwnRow);
    assert_eq!(got.as_str(), "own_row");
}

/// D seated under V and again under U: two persons, so no voice.
async fn voice_no_voice(dsn: &str) {
    let w = world(dsn).await;
    let u_head = RowId::of_statement(&w.u.record).unwrap();
    let occ2 = occurrence_of(&w.store, &w.u, &w.d, 3_000, u_head, &[w.occ]).await;
    let got = voice(&w, &occ2, &dref(&w.d), &w.v.pen.iss, false)
        .await
        .expect("answer");
    assert_eq!(got, Voice::NoVoice);
    assert_eq!(got.as_str(), "no_voice");
}

/// A row whose past is not held is waited on, never read as a voice.
async fn voice_waits_on_an_unheld_past(dsn: &str) {
    let w = world(dsn).await;
    let unheld = RowId([0x5a; 32]);
    let got = voice(&w, &unheld, &dref(&w.d), &w.v.pen.iss, false).await;
    assert!(
        matches!(got, Err(AskError::Waiting { .. })),
        "an unheld row waits: {got:?}"
    );
}

/// V's own device grant (the target) and a withdrawal of it signed by D with
/// `iss`; `head` is the withdrawal's `refs.head`. Returns both loaded.
async fn withdrawal_by_d(
    w: &World,
    iss: &str,
    head: Option<[u8; 32]>,
) -> (
    ciris_persist::present::PRow,
    ciris_persist::present::PRow,
    Vec<u8>,
) {
    // V's own device grant to the bystander U: V's own row (rule 1 for V's
    // identity), held once V's engine signs it.
    let delegate = w.u.pen.iss.clone();
    let grant = device_grant(
        &w.v.pen,
        &DeviceGrant {
            delegate: &delegate,
            scope: &["message_io"],
            purpose: Some("seated voice witness"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: None,
            asserted_at_ms: 4_000,
        },
    )
    .expect("grant draft");
    let target_st = w.v.engine.sign_draft(&grant).await.expect("sign target");
    let tid = put(&w.store, &target_st).await;
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: iss.to_owned(),
    };
    let wd = claim_withdraw(&pen, &target_st, head.as_ref(), 5_000).expect("withdraw draft");
    let wst = w.d.engine.sign_draft(&wd).await.expect("sign withdrawal");
    let wid = put(&w.store, &wst).await;
    let dir = w.store.federation_directory();
    let t = match load_row(dir.as_ref(), &tid)
        .await
        .unwrap_or_else(|e| panic!("panicked-detail target: {e:?}"))
    {
        Loaded::Row(t) => t,
        other => panic!("panicked-detail the target is presented: {other:?}"),
    };
    let r = match load_row(dir.as_ref(), &wid)
        .await
        .unwrap_or_else(|e| panic!("panicked-detail withdrawal: {e:?}"))
    {
        Loaded::Row(r) => r,
        other => panic!("panicked-detail the withdrawal is presented: {other:?}"),
    };
    (*t, *r, wst)
}

/// A withdrawal by a seated key signing as the identity (its head the seat's
/// own row, so the seat is in the withdrawal's past) counts as the
/// identity's; signing as itself it counts for no one, though Verify's recheck
/// admits it (its kid is of its own `iss`).
async fn withdrawal_by_a_seated_key(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let (t, r, _) = withdrawal_by_d(&w, &w.v.pen.iss, Some(w.occ.0)).await;
    let got = withdrawn_over(dir.as_ref(), &t, std::slice::from_ref(&r))
        .await
        .expect("read");
    assert!(
        matches!(got, Ok(Some(_))),
        "panicked-detail as its identity the withdrawal counts: {got:?}"
    );
    let w2 = world(dsn).await;
    let dir2 = w2.store.federation_directory();
    let (t, r, _) = withdrawal_by_d(&w2, &dref(&w2.d), Some(w2.occ.0)).await;
    let concluded = ciris_persist::ask::concluded::SeatsConcluded::new(dir2.as_dyn_directory());
    let recheck = ciris_persist::ask::admit::recheck(
        dir2.as_ref(),
        &r.voices[0].statement_id,
        &concluded,
        10_000,
    )
    .await;
    assert!(
        recheck.is_ok(),
        "panicked-detail the recheck admits it: {recheck:?}"
    );
    let got = withdrawn_over(dir2.as_ref(), &t, std::slice::from_ref(&r))
        .await
        .expect("read");
    assert!(
        matches!(got, Ok(None)),
        "panicked-detail signing as itself counts for no one: {got:?}"
    );
}

/// A withdrawal whose past is not held makes the reading wait.
async fn withdrawal_with_unheld_past_waits(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let unheld = [0x5a; 32];
    let (t, r, _) = withdrawal_by_d(&w, &w.v.pen.iss, Some(unheld)).await;
    let got = withdrawn_over(dir.as_ref(), &t, std::slice::from_ref(&r))
        .await
        .expect("read");
    assert!(
        matches!(got, Err(ref wait) if wait.0 == RowId(unheld)),
        "panicked-detail an unheld past waits, on that row: {got:?}"
    );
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

both!(producer_signs_as_identity, seated_key_signs_as_its_identity);
both!(speaks_for, voice_speaks_for);
both!(kid_not_of_iss, voice_kid_not_of_iss);
both!(seated_signs_as_itself, voice_seated_key_signs_as_itself);
both!(own_row, voice_own_row);
both!(no_voice, voice_no_voice);
both!(waits_on_unheld_past, voice_waits_on_an_unheld_past);
both!(withdrawal_seated, withdrawal_by_a_seated_key);
both!(withdrawal_waits, withdrawal_with_unheld_past_waits);
