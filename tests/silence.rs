//! v63.1.0 -- a device asked to leave signs nothing by itself until its
//! person answers (the Constitution's persons-and-devices page, D3). Both
//! backends. The reads are `Engine::removal_asked_of`,
//! `Engine::may_sign_by_itself` and `Engine::acknowledge_removal_request`.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::produce::{
    claim_withdraw, evict_device, further_voice, key_record, occurrence, BindingScope, Eviction,
    GrantPlacement, KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::{Engine, RemovalAsk, Silence};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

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

async fn person_from(seed: [u8; 32], dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "silence").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("silence-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("silence".into()),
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
        signer,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn person(dsn: &str) -> Person {
    person_from(fresh(), dsn).await
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    match e.put_edition2_statement(st, None).await.expect("door") {
        StatementOutcome::Row { row_id, .. }
        | StatementOutcome::KeyPlane { row_id, .. }
        | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the door did not keep the row: {other:?}"),
    }
}

/// Add `dev` under `p` on the list's head `head`, into `store`: the add row
/// and the device's record row.
async fn add_device_on(
    store: &Engine,
    p: &Person,
    dev: &Person,
    head: &RowId,
    at_ms: u64,
) -> (RowId, RowId) {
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
    let record_row = RowId::of_statement(&dev_record).expect("record row");
    store
        .put_edition2_statement(&dev_record, None)
        .await
        .expect("device record");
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
    store
        .put_edition2_statement(&by_p, None)
        .await
        .expect("add held");
    match store
        .put_edition2_statement(&by_d, None)
        .await
        .expect("add held")
    {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::Pending { row_id, .. } => {
            (row_id, record_row)
        }
        other => panic!("the device add: {other:?}"),
    }
}

/// A request by `asker` that `target` (a device of `person`) be removed, in
/// `store`: the signed statement and its row.
async fn request(
    store: &Engine,
    asker: &Person,
    person: &Person,
    target: &Person,
    head: &RowId,
    cites: &[[u8; 32]],
    at: u64,
) -> (Vec<u8>, RowId) {
    let ev = evict_device(
        &asker.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &person.pen.iss,
            occurrence_key_id: &target.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &head.0,
            further_heads: &[],
            cites,
            trusted_through: &[],
            asserted_at_ms: at,
        },
    )
    .expect("eviction draft");
    let st = asker.engine.sign_draft(&ev).await.expect("asker signs");
    let row = put(store, &st).await;
    (st, row)
}

/// P (the person), D (the device this node is: its engine is `store`), the
/// device D reports as its own key.
struct Scene {
    p: Person,
    d: Person,
    add_d: RowId,
    cites: Vec<[u8; 32]>,
}

async fn scene(dsn: &str) -> Scene {
    let p = person(dsn).await;
    let d = person(dsn).await;
    let store = &d.engine;
    store
        .put_edition2_statement(&p.record, None)
        .await
        .expect("P's record");
    let p_rec = RowId::of_statement(&p.record).unwrap();
    let (add_d, rec_d) = add_device_on(store, &p, &d, &p_rec, 2_000).await;
    let cites = vec![p_rec.0, rec_d.0, add_d.0];
    store
        .set_local_device_keys(BTreeSet::from([d.pen.iss.clone()]))
        .await
        .expect("report keys");
    Scene { p, d, add_d, cites }
}

fn silent(s: &Silence) -> bool {
    matches!(s, Silence::Silent { .. })
}

async fn the_silence(dsn: &str) {
    let s = scene(dsn).await;
    let store = &s.d.engine;
    let dk = s.d.pen.iss.clone();

    // no request: free, and nothing asked
    assert_eq!(store.removal_asked_of(&dk).await.unwrap(), RemovalAsk::None);
    assert_eq!(
        store.may_sign_by_itself(&dk).await.unwrap(),
        Silence::Free,
        "no request: everything as before"
    );

    // (e) a stranger's request (a person with its own list) asks nothing
    let stranger = person(dsn).await;
    store
        .put_edition2_statement(&stranger.record, None)
        .await
        .expect("stranger");
    let s_rec = RowId::of_statement(&stranger.record).unwrap();
    request(store, &stranger, &stranger, &s.d, &s_rec, &[s_rec.0], 2_500).await;
    assert_eq!(
        store.removal_asked_of(&dk).await.unwrap(),
        RemovalAsk::None,
        "a stranger's row asks nothing"
    );
    assert_eq!(store.may_sign_by_itself(&dk).await.unwrap(), Silence::Free);

    // the person asks: this device is silent
    let (req_st, req) = request(store, &s.p, &s.p, &s.d, &s.add_d, &s.cites, 3_000).await;
    match store.removal_asked_of(&dk).await.unwrap() {
        RemovalAsk::Asked {
            request,
            asked_by,
            since_ms,
            landed,
        } => {
            assert_eq!(request, req);
            assert_eq!(asked_by, s.p.pen.iss);
            assert_eq!(since_ms, 3_000);
            assert!(!landed, "no landing is held yet");
        }
        other => panic!("the request is held: {other:?}"),
    }
    let v = store.may_sign_by_itself(&dk).await.unwrap();
    assert!(silent(&v), "{v:?}");
    // silent for any key of the device, as the host reported the device keys
    let other = "urn:ietf:params:oauth:ckt:sha-256:room-key-of-this-device";
    let v = store.may_sign_by_itself(&other.to_owned()).await.unwrap();
    assert!(silent(&v), "a room key of the device is silent too: {v:?}");

    // (b) the host reported no key of this device: a request against D says
    // nothing about an unrelated key, and the node key is exempt
    store.set_local_device_keys(BTreeSet::new()).await.unwrap();
    assert_eq!(
        store.may_sign_by_itself(&other.to_owned()).await.unwrap(),
        Silence::Free,
        "no reported key is asked about"
    );
    assert_eq!(
        store.may_sign_by_itself(&dk).await.unwrap(),
        Silence::Free,
        "the node key is exempt unless it is a reported device key"
    );
    store
        .set_local_device_keys(BTreeSet::from([dk.clone()]))
        .await
        .unwrap();

    // a request against a key that is not this device's: refused to answer
    assert!(
        store
            .acknowledge_removal_request(&RowId(fresh()))
            .await
            .is_err(),
        "an id that is no request held against this device is refused"
    );

    // (c) the person answers: signs again, and the request no longer shows
    store.acknowledge_removal_request(&req).await.unwrap();
    assert_eq!(store.removal_asked_of(&dk).await.unwrap(), RemovalAsk::None);
    assert_eq!(store.may_sign_by_itself(&dk).await.unwrap(), Silence::Free);

    // a NEW request starts silent again
    let (_, req2) = request(store, &s.p, &s.p, &s.d, &s.add_d, &s.cites, 4_000).await;
    match store.may_sign_by_itself(&dk).await.unwrap() {
        Silence::Silent { request, .. } => assert_eq!(request, req2),
        other => panic!("a new request is silent: {other:?}"),
    }

    // a withdrawn request is gone: P withdraws the newer one; the first stays answered
    let wd = claim_withdraw(&s.p.pen, &req_st, None, 5_000).expect("withdraw draft");
    let _ = put(store, &s.p.engine.sign_draft(&wd).await.expect("p signs")).await;
    let (st2, _) = {
        // the withdrawal of the second request
        let ev2 = request_statement_of(store, &req2).await;
        (ev2, req2)
    };
    let wd2 = claim_withdraw(&s.p.pen, &st2, None, 5_100).expect("withdraw draft");
    let _ = put(store, &s.p.engine.sign_draft(&wd2).await.expect("p signs")).await;
    assert_eq!(
        store.may_sign_by_itself(&dk).await.unwrap(),
        Silence::Free,
        "request withdrawn: signs again"
    );
}

async fn request_statement_of(store: &Engine, row: &RowId) -> Vec<u8> {
    store
        .federation_directory()
        .edition2_voices(row)
        .await
        .expect("read")
        .into_iter()
        .next()
        .expect("held")
}

/// (d) the request has landed and the device is off the list: still silent
/// until the person answers, and it stays off the list.
async fn landed_and_still_silent(dsn: &str) {
    let p = person(dsn).await;
    let d = person(dsn).await;
    let h = person(dsn).await;
    let store = &d.engine;
    store.put_edition2_statement(&p.record, None).await.unwrap();
    let p_rec = RowId::of_statement(&p.record).unwrap();
    let (add_d, rec_d) = add_device_on(store, &p, &d, &p_rec, 2_000).await;
    let (add_h, rec_h) = add_device_on(store, &p, &h, &add_d, 2_050).await;
    // D assents to H's add (two devices on the list)
    let dir_d = d.engine.federation_directory();
    let yes = roster_vote(
        dir_d.as_ref(),
        &d.pen,
        VoteState::Assent,
        &p.pen.iss,
        &add_h.0,
        &p.pen.iss,
        None,
        2_051,
    )
    .await
    .expect("assent draft");
    let yes_row = put(store, &d.engine.sign_draft(&yes).await.unwrap()).await;
    store
        .set_local_device_keys(BTreeSet::from([d.pen.iss.clone()]))
        .await
        .unwrap();
    // P asks that D be removed; H assents: the removal lands
    let cites: Vec<[u8; 32]> = [p_rec, rec_d, rec_h, add_d, add_h, yes_row]
        .iter()
        .map(|r| r.0)
        .collect();
    let (_, req) = request(store, &p, &p, &d, &add_h, &cites, 3_000).await;
    let dir_h = h.engine.federation_directory();
    let vote = roster_vote(
        dir_h.as_ref(),
        &h.pen,
        VoteState::Assent,
        &p.pen.iss,
        &req.0,
        &p.pen.iss,
        None,
        3_001,
    )
    .await
    .expect("assent draft");
    put(store, &h.engine.sign_draft(&vote).await.unwrap()).await;
    let dir = store.federation_directory();
    let keys = ciris_persist::ask::seats::person_keys(dir.as_ref(), &p.pen.iss)
        .await
        .unwrap();
    assert!(
        !keys.contains(&d.pen.iss) && keys.contains(&h.pen.iss),
        "set-up: D was removed: {keys:?}"
    );
    let v = store.may_sign_by_itself(&d.pen.iss).await.unwrap();
    assert!(silent(&v), "landed and off the list: still silent: {v:?}");
    assert!(
        matches!(v, Silence::Silent { landed: true, .. }),
        "the landing is held: {v:?}"
    );
    store.acknowledge_removal_request(&req).await.unwrap();
    assert_eq!(
        store.may_sign_by_itself(&d.pen.iss).await.unwrap(),
        Silence::Free
    );
    let keys = ciris_persist::ask::seats::person_keys(dir.as_ref(), &p.pen.iss)
        .await
        .unwrap();
    assert!(!keys.contains(&d.pen.iss), "it stays off the list");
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

both!(a_device_asked_to_leave_signs_nothing_by_itself, the_silence);
both!(
    a_landed_removal_stays_silent_until_the_person_answers,
    landed_and_still_silent
);

/// (f) the answer survives a restart: the same store, the same key.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_survives_a_restart() {
    let home = tempfile::tempdir().unwrap();
    let dsn = format!("sqlite:///{}", home.path().join("silence.db").display());
    let seed = fresh();
    let d = person_from(seed, &dsn).await;
    let p = person(&dsn).await;
    d.engine
        .put_edition2_statement(&p.record, None)
        .await
        .unwrap();
    let p_rec = RowId::of_statement(&p.record).unwrap();
    let (add_d, rec_d) = add_device_on(&d.engine, &p, &d, &p_rec, 2_000).await;
    let cites = vec![p_rec.0, rec_d.0, add_d.0];
    let dk = d.pen.iss.clone();
    d.engine
        .set_local_device_keys(BTreeSet::from([dk.clone()]))
        .await
        .unwrap();
    let (_, req) = request(&d.engine, &p, &p, &d, &add_d, &cites, 3_000).await;
    assert!(silent(&d.engine.may_sign_by_itself(&dk).await.unwrap()));
    d.engine.acknowledge_removal_request(&req).await.unwrap();
    drop(d);
    // restart: the same store, the same key; the host reports its keys again
    let d2 = person_from(seed, &dsn).await;
    d2.engine
        .set_local_device_keys(BTreeSet::from([dk.clone()]))
        .await
        .unwrap();
    assert_eq!(
        d2.engine.may_sign_by_itself(&dk).await.unwrap(),
        Silence::Free,
        "the person's answer was kept"
    );
    let _ = d2.signer.clone();
}

/// One damaged request row does not keep a healthy device silent: it is
/// skipped (a verdict line, no error), and while it stays damaged a later
/// request against the same list silences nothing either. A host that never reported its keys is read as having reported
/// none: free unless the request is against the signing key itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_row_does_not_keep_a_healthy_device_silent() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("damaged.db");
    let dsn = format!("sqlite:///{}", path.display());
    let p = person(&dsn).await;
    let d = person(&dsn).await;
    let store = &d.engine;
    store.put_edition2_statement(&p.record, None).await.unwrap();
    let p_rec = RowId::of_statement(&p.record).unwrap();
    let (add_d, rec_d) = add_device_on(store, &p, &d, &p_rec, 2_000).await;
    let cites = vec![p_rec.0, rec_d.0, add_d.0];
    let dk = d.pen.iss.clone();
    // free unless the request is against the key itself
    let (_, bad) = request(store, &p, &p, &d, &add_d, &cites, 3_000).await;
    let other = "urn:ietf:params:oauth:ckt:sha-256:another-key".to_owned();
    assert_eq!(
        store.may_sign_by_itself(&other).await.unwrap(),
        Silence::Free,
        "never reported: a request against another key says nothing"
    );
    // D is this store's node key: the host reports it as the device's key,
    // else the node key is exempt.
    store
        .set_local_device_keys(BTreeSet::from([dk.clone()]))
        .await
        .unwrap();
    assert!(
        silent(&store.may_sign_by_itself(&dk).await.unwrap()),
        "the request against the signing key itself silences"
    );
    // damage the request's statement on disk
    #[cfg(feature = "ceg-under-test")]
    if let ciris_persist::BackendDispatch::Ceg(b) = store.backend() {
        assert_eq!(b.for_tests().damage_row(&bad.0).await.unwrap(), 1);
        assert_eq!(
            store.may_sign_by_itself(&dk).await.expect("no error"),
            Silence::Free,
            "the damaged row is missing, not an error and not a silence"
        );
        // Here it is not "a row that cannot be read", which on SQLite keeps the whole list from being read. It is
        // missing, as if it had never come, until a peer offers it again. So the list is read, and a later request counts.
        let _ = request(store, &p, &p, &d, &add_d, &cites, 4_000).await;
        assert!(
            silent(&store.may_sign_by_itself(&dk).await.expect("no error")),
            "a later request silences"
        );
        return;
    }
    let raw = rusqlite::Connection::open(&path).unwrap();
    let n = raw
        .execute(
            "UPDATE ceg_statements SET bytes = X'00' WHERE row_id = ?1",
            rusqlite::params![bad.0.to_vec()],
        )
        .unwrap();
    assert!(n >= 1, "the request was stored");
    drop(raw);
    assert_eq!(
        store.may_sign_by_itself(&dk).await.expect("no error"),
        Silence::Free,
        "the one damaged row is skipped, not an error and not a silence"
    );
    // A removal request is a row of the person's list (63.1.0): while one of
    // the list's rows does not decode, the list is not read (never skipped),
    // so a later request cannot be judged either and silences nothing.
    let _ = request(store, &p, &p, &d, &add_d, &cites, 4_000).await;
    assert_eq!(
        store.may_sign_by_itself(&dk).await.expect("no error"),
        Silence::Free,
        "a list with a damaged row silences no device"
    );
}
