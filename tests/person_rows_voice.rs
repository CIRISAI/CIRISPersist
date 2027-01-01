//! v62.8 -- `person_rows` lists an occurrence only under its identity's own
//! voice.
//!
//! A row of the family `identity:occurrence` is listed for an identity only
//! when a statement of it states the identity as its issuer and its signing
//! key is proven a key of that identity. Rows that name the identity (or one
//! of its devices) in a member the writer fills in are not listed for it.
//! Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]
#![allow(dead_code)]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, key_record, occurrence,
    propose_member, BindingScope, Change, Founder, Founding, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, with_member, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "lane-author").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("lane-author-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("lane-author".into()),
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

/// A room key's record: the room, and the person behind it by commitment.
async fn room_key(p: &Person, group: &str, person: &str, nonce: u8, at: u64) -> (Vec<u8>, RowId) {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[nonce; 32])
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let st = p.engine.sign_draft(&rec).await.expect("sign");
    let id = RowId::of_statement(&st).unwrap();
    (st, id)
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
    let by_d = dev
        .engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs");
    let id = put(store, &by_p).await;
    put(store, &by_d).await;
    id
}

/// V (`pa`) with two devices; a private room of V's room key and W's.
struct World {
    store: Engine,
    v: Person,
    stranger: Person,
    someone: Person,
    d1: Person,
    d2: Person,
    occ1: RowId,
    occ2: RowId,
    v_head: RowId,
    ra: Person,
    rb: Person,
    group: String,
    head_a: RowId,
}

async fn world(dsn: &str) -> World {
    let ra = person(dsn, "user").await;
    let rb = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let v = person(dsn, "user").await;
    let w = person(dsn, "user").await;
    let stranger = person(dsn, "user").await;
    let someone = person(dsn, "user").await;
    let d1 = person(dsn, "user").await;
    let d2 = person(dsn, "user").await;
    let store = na.engine.clone();
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let (rec_a, head_a) = room_key(&ra, &group, &v.pen.iss, 5, 900).await;
    let (rec_b, head_b) = room_key(&rb, &group, &w.pen.iss, 6, 1100).await;
    let founders = [Founder {
        key: ra.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[head_a.0],
            voice: Some(&head_a.0),
        },
    )
    .expect("private found_room");
    let fst = ra.engine.sign_draft(&f.draft).await.expect("sign");
    let founding = RowId::of_statement(&fst).unwrap();
    let prop = propose_member(
        &ra.pen,
        &rb.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Private(&head_a.0),
        },
    )
    .expect("proposal");
    let prop_st = ra.engine.sign_draft(&prop).await.expect("sign");
    let prop_row = RowId::of_statement(&prop_st).unwrap();
    let acc = accept_invitation(
        &rb.pen,
        GroupKind::Community,
        &group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_b.0),
        &[],
        1_300,
    )
    .expect("acceptance");
    let acc_st = rb.engine.sign_draft(&acc).await.expect("sign");
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    let wid = counted_widening(
        &ra.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            member: &rb.pen.iss,
            head: &founding.0,
            further_heads: &[],
            effective_at_ms: 1_400,
            asserted_at_ms: 1_400,
            voice: RoomVoice::Private(&head_a.0),
        },
        &acc_row.0,
        None,
        1_400,
    )
    .expect("widening");
    let wid_st = ra.engine.sign_draft(&wid).await.expect("sign");
    for st in [
        &na.record,
        &v.record,
        &w.record,
        &stranger.record,
        &someone.record,
        &rec_a,
        &rec_b,
        &fst,
        &prop_st,
        &acc_st,
        &wid_st,
    ] {
        put(&store, st).await;
    }
    let v_head = RowId::of_statement(&v.record).unwrap();
    let r1 = put(&store, &device_record(&d1, &v).await).await;
    let r2 = put(&store, &device_record(&d2, &v).await).await;
    let occ1 = occurrence_of(&store, &v, &d1, 2_000, v_head, &[r1]).await;
    let occ2 = occurrence_of(&store, &v, &d2, 2_100, v_head, &[r2]).await;
    World {
        store,
        v,
        stranger,
        someone,
        d1,
        d2,
        occ1,
        occ2,
        v_head,
        ra,
        rb,
        group,
        head_a,
    }
}

/// The rows `person_rows` lists for V to `peer`, in order.
async fn listed(w: &World, peer: &str) -> Vec<RowId> {
    let v = w.v.pen.iss.clone();
    let peer = peer.to_owned();
    let page = w
        .store
        .person_rows(&v, &peer, 256, None)
        .await
        .expect("person_rows");
    page.rows.iter().map(|r| r.row).collect()
}

/// V's listing to V itself and to an unrelated peer.
async fn both_listings(w: &World) -> (Vec<RowId>, Vec<RowId>) {
    (
        listed(w, &w.v.pen.iss).await,
        listed(w, &w.someone.pen.iss).await,
    )
}

async fn unchanged(w: &World, label: &str, before: &(Vec<RowId>, Vec<RowId>)) {
    let now = both_listings(w).await;
    assert_eq!(
        now.0, before.0,
        "{label}: person_rows(V) as V moved: before {:?} now {:?}",
        before.0, now.0
    );
    assert_eq!(
        now.1, before.1,
        "{label}: person_rows(V) as another peer moved"
    );
}

/// A hand-drafted occurrence row: the payload of `by`'s own row with the
/// named members replaced, drafted for the signer `signer` under `iss`, at
/// `sub`.
async fn hand_drafted(
    w: &World,
    signer: &Person,
    iss: &str,
    author: &str,
    identity: &str,
    occ_key: &str,
    sub: &str,
) -> Vec<u8> {
    let own = occurrence(
        &signer.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &signer.pen.iss,
            occurrence_key_id: &w.someone.pen.iss,
            device_class: "phone",
            asserted_at_ms: 3_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &RowId::of_statement(&signer.record).unwrap().0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let mut p = cde::decode(&own.payload).expect("payload");
    p = with_member(p, "author", Value::Text(author.to_owned())).expect("member");
    p = with_member(p, "identity_key_id", Value::Text(identity.to_owned())).expect("member");
    p = with_member(p, "occurrence_key_id", Value::Text(occ_key.to_owned())).expect("member");
    let d = draft_row(&signer.pen.kid, iss, sub, "scores", OCCURRENCE_FAMILY, &p).expect("draft");
    signer.engine.sign_draft(&d).await.expect("signs")
}

/// Put what the door will take; a refusal leaves the store as it was.
async fn offer(w: &World, label: &str, st: &[u8]) {
    match w.store.put_edition2_statement(st, None).await {
        Ok(out) => eprintln!("{label}: stored {out:?}"),
        Err(e) => eprintln!("{label}: not stored: {e:?}"),
    }
}

async fn a_baseline(dsn: &str) {
    let w = world(dsn).await;
    let (own, other) = both_listings(&w).await;
    assert!(own.contains(&w.occ1), "V's own occurrence 1 is listed");
    assert!(own.contains(&w.occ2), "V's own occurrence 2 is listed");
    eprintln!(
        "baseline listed to V: {}, to another: {}",
        own.len(),
        other.len()
    );
}

/// The subs a hand-drafted row may carry: the stranger, V, and V's device.
fn subs(w: &World) -> Vec<String> {
    vec![
        w.stranger.pen.iss.clone(),
        w.v.pen.iss.clone(),
        w.d1.pen.iss.clone(),
    ]
}

/// (i) a row by an unrelated key S: author S, iss S, naming V as identity.
async fn shape_i(dsn: &str) {
    let w = world(dsn).await;
    let before = both_listings(&w).await;
    for sub in subs(&w) {
        let st = hand_drafted(
            &w,
            &w.stranger,
            &w.stranger.pen.iss,
            &w.stranger.pen.iss,
            &w.v.pen.iss,
            &w.someone.pen.iss,
            &sub,
        )
        .await;
        offer(&w, "(i)", &st).await;
        unchanged(&w, "(i) author S, iss S, identity V", &before).await;
    }
}

/// (ii) author V, iss S.
async fn shape_ii(dsn: &str) {
    let w = world(dsn).await;
    let before = both_listings(&w).await;
    for sub in subs(&w) {
        let st = hand_drafted(
            &w,
            &w.stranger,
            &w.stranger.pen.iss,
            &w.v.pen.iss,
            &w.v.pen.iss,
            &w.someone.pen.iss,
            &sub,
        )
        .await;
        offer(&w, "(ii)", &st).await;
        unchanged(&w, "(ii) author V, iss S", &before).await;
    }
}

/// (iii) author V, iss V, signed by S's key.
async fn shape_iii(dsn: &str) {
    let w = world(dsn).await;
    let before = both_listings(&w).await;
    for sub in subs(&w) {
        let st = hand_drafted(
            &w,
            &w.stranger,
            &w.v.pen.iss,
            &w.v.pen.iss,
            &w.v.pen.iss,
            &w.someone.pen.iss,
            &sub,
        )
        .await;
        offer(&w, "(iii)", &st).await;
        unchanged(&w, "(iii) author V, iss V, signed by S", &before).await;
    }
}

/// One device voice of V's occurrence for `dev` (the identity's voice is not
/// put): drafted by V, signed by the device.
async fn device_voice_only(w: &World, dev: &Person, rec: RowId) -> Vec<u8> {
    let occ = occurrence(
        &w.v.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.v.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 4_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.v_head.0,
            further_heads: &[],
            cites: &[rec.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_p = w.v.engine.sign_draft(&occ).await.expect("person signs");
    dev.engine
        .sign_draft(&further_voice(&by_p, &dev.pen).expect("voice"))
        .await
        .expect("device signs")
}

/// (iv) only the device's own voice, never the identity's.
async fn shape_iv(dsn: &str) {
    let w = world(dsn).await;
    let d3 = person(dsn, "user").await;
    let rec3 = device_record(&d3, &w.v).await;
    put(&w.store, &rec3).await;
    let rec3_id = RowId::of_statement(&rec3).unwrap();
    // The record is a row of V's device and is listed on its own; the
    // baseline is taken after it.
    let before = both_listings(&w).await;
    let st = device_voice_only(&w, &d3, rec3_id).await;
    offer(&w, "(iv)", &st).await;
    let row = RowId::of_statement(&st).unwrap();
    let now = both_listings(&w).await;
    assert!(
        !now.0.contains(&row),
        "(iv) a device voice alone is listed for V"
    );
    assert_eq!(now.0, before.0, "(iv) V's listing moved");
    assert_eq!(now.1, before.1, "(iv) another peer's listing moved");
}

/// (v) S's row for S's OWN identity naming V's device key as the occurrence key.
async fn shape_v(dsn: &str) {
    let w = world(dsn).await;
    let before = both_listings(&w).await;
    for sub in [
        w.stranger.pen.iss.clone(),
        w.d1.pen.iss.clone(),
        w.v.pen.iss.clone(),
    ] {
        let st = hand_drafted(
            &w,
            &w.stranger,
            &w.stranger.pen.iss,
            &w.stranger.pen.iss,
            &w.stranger.pen.iss,
            &w.d1.pen.iss,
            &sub,
        )
        .await;
        offer(&w, "(v)", &st).await;
        unchanged(&w, "(v) S's own identity naming V's device", &before).await;
    }
}

/// Positive: the identity voice and the device voice, either arrival order,
/// and a later device's room-key placement that cites held room rows.
async fn positives(dsn: &str) {
    let w = world(dsn).await;
    // identity voice first, then the device's
    let d3 = person(dsn, "user").await;
    let rec3 = device_record(&d3, &w.v).await;
    let r3 = put(&w.store, &rec3).await;
    let occ3 = occurrence_of(&w.store, &w.v, &d3, 4_000, w.v_head, &[r3]).await;
    // device voice first, then the identity's
    let d4 = person(dsn, "user").await;
    let rec4 = device_record(&d4, &w.v).await;
    let r4 = put(&w.store, &rec4).await;
    let occ_d = device_voice_only(&w, &d4, r4).await;
    // the same payload, so the same row
    put(&w.store, &occ_d).await;
    let by_p = {
        // the identity's voice over the device's row: the same draft, signed by V
        let occ = occurrence(
            &w.v.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &w.v.pen.iss,
                occurrence_key_id: &d4.pen.iss,
                device_class: "phone",
                asserted_at_ms: 4_000,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &w.v_head.0,
                further_heads: &[],
                cites: &[r4.0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("draft");
        w.v.engine.sign_draft(&occ).await.expect("signs")
    };
    let occ4 = put(&w.store, &by_p).await;
    // a later device's room-key placement citing held room rows
    let d5 = person(dsn, "user").await;
    let rec5 = device_record(&d5, &w.v).await;
    let r5 = put(&w.store, &rec5).await;
    let xw = vec![0x42u8; 1216];
    let occ = occurrence(
        &w.v.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.v.pen.iss,
            occurrence_key_id: &d5.pen.iss,
            device_class: "phone",
            asserted_at_ms: 4_200,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.v_head.0,
            further_heads: &[],
            cites: &[r5.0, w.head_a.0],
            room_binding_xwing_pubkey: Some(&xw),
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("room-key occurrence draft");
    let by_p5 = w.v.engine.sign_draft(&occ).await.expect("signs");
    let by_d5 = d5
        .engine
        .sign_draft(&further_voice(&by_p5, &d5.pen).expect("voice"))
        .await
        .expect("signs");
    put(&w.store, &by_d5).await;
    let occ5 = put(&w.store, &by_p5).await;
    let own = listed(&w, &w.v.pen.iss).await;
    for (label, id) in [
        ("occ1", w.occ1),
        ("occ2", w.occ2),
        ("identity then device", occ3),
        ("device then identity", occ4),
        ("room-key placement", occ5),
    ] {
        assert!(own.contains(&id), "{label}: V's own occurrence is listed");
    }
}

/// A held occurrence that waits on its own cite: it is in the identity's
/// voice, so it is listed and delivered (a reader holds it and waits on the
/// cite as this node does), and the list reports it left out with the row it
/// lacks.
async fn an_unconcluded_own_occurrence(dsn: &str) {
    let w = world(dsn).await;
    let d6 = person(dsn, "user").await;
    let rec6 = device_record(&d6, &w.v).await;
    let r6 = RowId::of_statement(&rec6).unwrap();
    let occ6 = occurrence_of(&w.store, &w.v, &d6, 5_000, w.v_head, &[r6]).await;
    let v = w.v.pen.iss.clone();
    // An occurrence that names a row nobody holds is left out of the key list
    // and reported; the list is read.
    let rows = w.store.person_rows(&v, &v, 256, None).await;
    assert!(
        rows.is_ok(),
        "the list reads: {:?}",
        rows.as_ref().map(|p| p.rows.len())
    );
    let (own, _) = both_listings(&w).await;
    assert!(
        own.contains(&occ6),
        "listed while its cite is not held: a reader holds it and waits"
    );
    let dir = w.store.federation_directory();
    let read = ciris_persist::ask::seats::person_keys_read(dir.as_ref(), &v)
        .await
        .expect("the list reads");
    assert!(
        read.left_out
            .iter()
            .any(|l| l.row == occ6 && l.lacks.contains(&r6)),
        "the occurrence is reported with the row it lacks: {:?}",
        read.left_out
    );
    // Once the row is held the occurrence is listed to V, and (a self row)
    // to no one else.
    put(&w.store, &rec6).await;
    let (own, other) = both_listings(&w).await;
    assert!(own.contains(&occ6), "listed once its references are held");
    assert!(!other.contains(&occ6), "a self row is not another's");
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

both!(baseline, a_baseline);
both!(shape_i_test, shape_i);
both!(shape_ii_test, shape_ii);
both!(shape_iii_test, shape_iii);
both!(shape_iv_test, shape_iv);
both!(shape_v_test, shape_v);
both!(positive_cases, positives);
both!(unconcluded_own, an_unconcluded_own_occurrence);
