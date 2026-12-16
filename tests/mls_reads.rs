//! v62.0.5 -- the two reads Edge's MLS door compares persons with, both
//! backends: `Engine::party_at` (who a row's signer speaks for AT that row,
//! the Kernel's `party_of`) and `Engine::mls_leaf_vouches` (the vouches of a
//! leaf key in a room, each `Live`, `Lapsed` by its term alone, or `NotLive`,
//! read at a held row).
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::{
    LeafVouchAt, MlsError, PresentedVouch, VouchEnd, VouchEndHow, VouchStatus,
};
use ciris_persist::ask::party::Party;
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, leaf_vouch_withdraw, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement,
};
use ciris_persist::ask::produce::{
    consent_row, found_room, further_voice, key_record, occurrence, owner_binding, revoke_key,
    BindingScope, ClaimScope, ConsentStatement, Founder, Founding, GrantPlacement, GroupKind,
    KeyRecord, KeyRevocation, Occurrence, OccurrenceKind, Pen, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    match e.put_edition2_statement(st, None).await.expect("door") {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::KeyPlane { row_id, .. } => row_id,
        other => panic!("the door did not admit the row: {other:?}"),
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
        StatementOutcome::Row { row_id, .. } | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the device add: {other:?}"),
    }
}

/// The device ends its own key (the key lane): the eviction as the fixtures
/// can state it.
async fn end_key(store: &Engine, dev: &Person, at: u64) -> RowId {
    // v62.0.5 (CC M10.6, Kernel 0.6.20 `author_person_at`): an end names, in
    // `refs.trusted_through`, the newest rows of the ended key it holds good;
    // a row it does not reach speaks for no party. The fixture's end used to
    // name none (a bare revocation); it now names what production names.
    let tips: Vec<[u8; 32]> = store
        .trusted_through_of(&dev.pen.iss)
        .await
        .expect("the tips")
        .iter()
        .map(|r| r.0)
        .collect();
    let rev = revoke_key(
        &dev.pen,
        &KeyRevocation {
            revoked_key: &dev.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Federation,
            trusted_through: &tips,
            asserted_at_ms: at,
        },
    )
    .expect("revocation draft");
    let rs = dev.engine.sign_draft(&rev).await.expect("device signs");
    put(store, &rs).await
}

/// A consent row of `by` for its own series (a row of any kind would do: it
/// is a row `by` signs at `at`), refs as the substrate computes them.
async fn row_by(store: &Engine, by: &Person, at: u64, names: &[RowId]) -> RowId {
    let refs = store
        .consent_refs(&by.pen.iss, &by.pen.iss)
        .await
        .expect("the refs");
    let head = refs.head.map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let prev = refs.prev.map(|h| h.0);
    let mut cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    cites.extend(names.iter().map(|n| n.0));
    cites.sort_unstable();
    let d = consent_row(
        &by.pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &by.pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: at,
        },
    )
    .expect("the producer makes the row");
    let st = by.engine.sign_draft(&d).await.expect("sign");
    put(store, &st).await
}

fn person_of(k: &str) -> Party<String> {
    Party::Person(k.to_owned())
}

async fn party(store: &Engine, who: &Person, row: &RowId) -> Party<String> {
    store.party_at(&who.pen.iss, row).await.expect("party_at")
}

async fn party_cases(dsn: &str) {
    let k = person(dsn, "node").await; // the store under test
    let w = person(dsn, "user").await; // the human
    let ag = person(dsn, "agent").await; // an agent w owns
    let d = person(dsn, "user").await; // w's second device
    let e = person(dsn, "user").await; // w's device, later evicted
    let f = person(dsn, "user").await; // w's device, later revoked
    let store = &k.engine;
    for p in [&k, &w, &ag] {
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let bd = owner_binding(
        &w.pen,
        &ag.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = w.engine.sign_draft(&bd).await.expect("sign");
    let n = ag
        .engine
        .sign_draft(&further_voice(&o, &ag.pen).expect("voice"))
        .await
        .expect("sign");
    put(store, &o).await;
    put(store, &n).await;
    // Each device is added, then signs: the row names the newest roster head
    // it can (`also.voice`), which is the add that seated it.
    add_device(store, &w, &d, 600).await;
    let r_w = row_by(store, &w, 1_000, &[]).await;
    let r_d = row_by(store, &d, 1_100, &[]).await;
    add_device(store, &w, &e, 700).await;
    let r_e1 = row_by(store, &e, 1_200, &[]).await;
    add_device(store, &w, &f, 800).await;
    let r_f1 = row_by(store, &f, 1_250, &[]).await;
    let r_ag = row_by(store, &ag, 1_300, &[]).await;
    let rev_e = end_key(store, &e, 5_000).await;
    let rev_f = end_key(store, &f, 5_000).await;
    // a row after the eviction whose past holds it (it names the revocation)
    let r_e2 = row_by(store, &e, 6_000, &[rev_e]).await;
    let r_f2 = row_by(store, &f, 6_000, &[rev_f]).await;

    // (a) a person's second device speaks for the person.
    assert_eq!(
        party(store, &w, &r_w).await,
        person_of(&w.pen.iss),
        "a: the person itself"
    );
    assert_eq!(
        party(store, &d, &r_d).await,
        person_of(&w.pen.iss),
        "a: second device"
    );
    // (b) an evicted device: a row predating the eviction is still the
    //     person's; a row of that device AFTER it is not.
    assert_eq!(
        party(store, &e, &r_e1).await,
        person_of(&w.pen.iss),
        "b: before the eviction"
    );
    assert_ne!(
        party(store, &e, &r_e2).await,
        person_of(&w.pen.iss),
        "b: after the eviction"
    );
    // (c) an agent key is itself, never its owner.
    assert_eq!(
        party(store, &ag, &r_ag).await,
        person_of(&ag.pen.iss),
        "c: an agent is itself"
    );
    assert_ne!(
        party(store, &ag, &r_ag).await,
        person_of(&w.pen.iss),
        "c: never its owner"
    );
    // (e) a revoked key at a row after its revocation resolves to no person.
    assert_eq!(
        party(store, &f, &r_f1).await,
        person_of(&w.pen.iss),
        "e: before the revocation"
    );
    assert_eq!(
        party(store, &f, &r_f2).await,
        Party::Unresolved(f.pen.iss.clone()),
        "e: after the revocation"
    );
    // (f) a row not held waits.
    let nowhere = RowId([0x9d; 32]);
    assert!(
        matches!(
            store.party_at(&w.pen.iss, &nowhere).await,
            Err(AskError::Waiting { .. })
        ),
        "f: a row not held is Waiting"
    );
}

/// (d) a private room's voice: the voice's FIRST room key speaks for the
/// voice itself, never the human's genesis key.
async fn room_key_case(dsn: &str) {
    let k = person(dsn, "node").await;
    let w = person(dsn, "user").await;
    let r1 = person(dsn, "user").await; // the voice's first room key
    let store = &k.engine;
    for p in [&k, &w] {
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let nonce: [u8; 32] = sha2::Sha256::digest(b"mls-reads-room-key").into();
    let founded = found_room(
        &w.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room-key room",
            founders: &[Founder {
                key: w.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fp = w.engine.sign_draft(&founded.draft).await.expect("sign");
    put(store, &fp).await;
    let (xw, commit_d) = (vec![0x42u8; 1216], [0x43u8; 32]);
    let rec = key_record(&KeyRecord {
        key: &r1.key,
        identity_types: &["user"],
        asserted_at_ms: 1_100,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &founded.group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commit_d,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    let st = r1.engine.sign_draft(&rec).await.expect("sign");
    store
        .put_edition2_statement(&st, None)
        .await
        .expect("room key record");
    let r_w = row_by(store, &w, 2_000, &[]).await;
    let r_r1 = row_by(store, &r1, 2_100, &[]).await;
    let got = party(store, &r1, &r_r1).await;
    println!(
        "ROOM-KEY ANSWER: {got:?}; voice first room key {:?}; human genesis {:?}",
        r1.pen.iss, w.pen.iss
    );
    assert_eq!(got, person_of(&r1.pen.iss), "d: the voice's first room key");
    assert_ne!(
        got,
        person_of(&w.pen.iss),
        "d: never the human's genesis key"
    );
    assert_ne!(
        got,
        party(store, &w, &r_w).await,
        "d: not the human's own device's party"
    );
}

// ---------------------------------------------------------------- the vouches

const DAY: u64 = 86_400_000;

/// A founded room with a spent KeyPackage and a Commit at 5_000.
struct Room {
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    kp: RowId,
    at: RowId,
}

fn room_of(group: &str) -> MlsRoom<'_> {
    MlsRoom {
        kind: GroupKind::Community,
        group,
    }
}

/// `st` into every store; the row id (the same in each).
async fn put_all(stores: &[&Engine], st: &[u8]) -> RowId {
    let mut id = None;
    for e in stores {
        id = Some(
            match e.put_edition2_statement(st, None).await.expect("door") {
                StatementOutcome::Row { row_id, .. }
                | StatementOutcome::KeyPlane { row_id, .. }
                | StatementOutcome::Pending { row_id, .. } => row_id,
                other => panic!("the door did not hold the row: {other:?}"),
            },
        );
    }
    id.expect("a store")
}

/// Found a room of `p` and `a` (the tag is for the failure text only), with a
/// KeyPackage of `a` and a Commit of `p` that spends it, into every store.
async fn found_in(stores: &[&Engine], p: &Person, a: &Person, tag: &str) -> Room {
    let founders: Vec<Founder> = [p, a]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(format!("{tag}{}", uuid::Uuid::new_v4())).into();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "mls reads",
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
    .expect("found_room");
    let fp = p.engine.sign_draft(&founded.draft).await.expect("p signs");
    let fa = a
        .engine
        .sign_draft(&further_voice(&fp, &a.pen).expect("voice"))
        .await
        .expect("a signs");
    let head = RowId::of_statement(&fp).unwrap().0;
    for e in stores {
        e.put_edition2_statement(&fp, None).await.expect("fp");
        e.put_edition2_statement(&fa, None).await.expect("fa");
    }
    let group = founded.group.clone();
    let gid = group_id32(&group).expect("group id");
    let kp = key_package(
        &a.pen,
        &KeyPackageFacts {
            room: room_of(&group),
            message: b"key-package-of-a",
            voice: RoomVoice::Public,
            suite: 77,
            last_resort: false,
            kem_xwing_pubkey: None,
            joined_at: None,
            asserted_at_ms: 3_000,
        },
    )
    .expect("key_package draft");
    let kp_st = a.engine.sign_draft(&kp).await.expect("sign");
    let kp_id = put_all(stores, &kp_st).await;
    let at = commit_in(stores, p, &group, &head, &[kp_id], 5_000).await;
    Room {
        group,
        gid,
        head,
        kp: kp_id,
        at,
    }
}

/// A Commit of `p` in the room whose past holds `names` (it cites them),
/// asserted at `at_ms`: the `at` a reader asks at when an end must be in the
/// row's past.
async fn commit_in(
    stores: &[&Engine],
    p: &Person,
    group: &str,
    head: &[u8; 32],
    names: &[RowId],
    at_ms: u64,
) -> RowId {
    commit_in_suite(stores, p, group, head, names, at_ms, 77).await
}

/// [`commit_in`] stating `mls = {gen: 0, suite}`.
async fn commit_in_suite(
    stores: &[&Engine],
    p: &Person,
    group: &str,
    head: &[u8; 32],
    names: &[RowId],
    at_ms: u64,
    suite: u64,
) -> RowId {
    let cites: Vec<[u8; 32]> = names.iter().map(|n| n.0).collect();
    let c = commit(
        &p.pen,
        &CommitFacts {
            room: room_of(group),
            message: &at_ms.to_be_bytes(),
            head,
            prev: None,
            further_prev: &[],
            spends: &cites,
            follows: &[],
            mls: CommitMls { gen: 0, suite },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at_ms,
        },
    )
    .expect("commit draft");
    let st = p.engine.sign_draft(&c).await.expect("sign");
    put_all(stores, &st).await
}

struct Vw {
    p: Person,
    a: Person,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    kp: RowId,
    at: RowId,
    s: Room,
    /// The leaf credentials of the tree presented to every read.
    pres: std::cell::RefCell<Vec<PresentedVouch>>,
}

struct Made {
    id: RowId,
    /// One credential per room, in the order the rooms were given.
    creds: Vec<PresentedVouch>,
}

/// A vouch of `leaf` for `rooms`, authored by `pen.iss` and signed by
/// `signer`; the statement with its openings goes to `with`, without them to
/// `without`.
#[allow(clippy::too_many_arguments)]
async fn make_vouch(
    signer: &Person,
    pen: &Pen,
    with: &[&Engine],
    without: &[&Engine],
    leaf: [u8; 32],
    rooms: &[&str],
    when: (u64, u64, u64),
    voice: RoomVoice<'_>,
) -> Made {
    make_vouch_suite(signer, pen, with, without, &leaf, 77, rooms, when, voice).await
}

/// [`make_vouch`] for a leaf key of either width and either suite.
#[allow(clippy::too_many_arguments)]
async fn make_vouch_suite(
    signer: &Person,
    pen: &Pen,
    with: &[&Engine],
    without: &[&Engine],
    leaf: &[u8],
    suite: u64,
    rooms: &[&str],
    (from, until, asserted): (u64, u64, u64),
    voice: RoomVoice<'_>,
) -> Made {
    let entries: Vec<(&[u8], &str)> = rooms.iter().map(|r| (leaf, *r)).collect();
    let bd = leaf_vouch(
        pen,
        &LeafVouchFacts {
            suite,
            rooms: &entries,
            valid_from_ms: from,
            valid_until_ms: until,
            placement: VouchPlacement::SelfCollective,
            voice,
            asserted_at_ms: asserted,
        },
    )
    .expect("leaf_vouch draft");
    let signed = signer
        .engine
        .sign_draft(&bd.draft)
        .await
        .expect("sign vouch");
    let presented = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
    let mut id = None;
    for e in with {
        id = Some(put(e, &presented).await);
    }
    for e in without {
        id = Some(put(e, &signed).await);
    }
    // the disclosures come in the order of the rooms (the padding is not here)
    let creds = bd
        .disclosures
        .disclosures
        .iter()
        .map(|opening| PresentedVouch {
            statement: signed.clone(),
            opening: opening.clone(),
        })
        .collect();
    let id = id.unwrap_or_else(|| RowId::of_statement(&signed).expect("row id"));
    Made { id, creds }
}

/// A vouch of the founder, for this world's room, presented in the tree.
async fn vouch(
    w: &Vw,
    leaf: [u8; 32],
    from: u64,
    until: u64,
    asserted: u64,
    voice: RoomVoice<'_>,
) -> RowId {
    let m = make_vouch(
        &w.p,
        &w.p.pen,
        &[&w.p.engine],
        &[],
        leaf,
        &[&w.group],
        (from, until, asserted),
        voice,
    )
    .await;
    w.pres.borrow_mut().extend(m.creds);
    m.id
}

/// The founder's withdrawal of `vouch`, placed at the room `group`'s scope.
async fn withdraw_by(w: &Vw, by: &Person, vouch: &RowId, group: &str, at: u64) -> RowId {
    let wd = leaf_vouch_withdraw(&by.pen, &vouch.0, room_of(group), at).expect("withdraw draft");
    let st = by.engine.sign_draft(&wd).await.expect("sign");
    put(&w.p.engine, &st).await
}

/// The founder's withdrawal.
async fn withdraw_at(w: &Vw, vouch: &RowId, group: &str, at: u64) -> RowId {
    withdraw_by(w, &w.p, vouch, group, at).await
}

async fn commit_naming(w: &Vw, names: &[RowId], at_ms: u64) -> RowId {
    commit_in(&[&w.p.engine], &w.p, &w.group, &w.head, names, at_ms).await
}

async fn world(dsn: &str) -> Vw {
    let p = person(dsn, "user").await;
    let a = person(dsn, "user").await;
    for x in [&p, &a] {
        p.engine
            .put_edition2_statement(&x.record, None)
            .await
            .expect("record");
    }
    let r = found_in(&[&p.engine], &p, &a, "R").await;
    let s = found_in(&[&p.engine], &p, &a, "S").await;
    Vw {
        group: r.group,
        gid: r.gid,
        head: r.head,
        kp: r.kp,
        at: r.at,
        p,
        a,
        s,
        pres: std::cell::RefCell::new(Vec::new()),
    }
}

async fn read_at(w: &Vw, leaf: [u8; 32], at: &RowId) -> Vec<LeafVouchAt> {
    let pres = w.pres.borrow().clone();
    w.p.engine
        .mls_leaf_vouches(&w.gid, &leaf, at, &pres)
        .await
        .expect("mls_leaf_vouches")
}

async fn read(w: &Vw, leaf: [u8; 32]) -> Vec<LeafVouchAt> {
    read_at(w, leaf, &w.at).await
}

async fn ends_at(w: &Vw, at: &RowId) -> Vec<VouchEnd> {
    let pres = w.pres.borrow().clone();
    w.p.engine
        .mls_vouch_ends(&w.gid, at, &pres)
        .await
        .expect("mls_vouch_ends")
}

fn only(v: &[LeafVouchAt], id: RowId, signer: &str, status: VouchStatus, case: &str) {
    assert_eq!(
        v,
        &[LeafVouchAt {
            vouch: id,
            signer: signer.to_owned(),
            status,
            suite: 77,
        }],
        "{case}"
    );
}

fn end_of(v: &[VouchEnd], id: RowId) -> Option<VouchEndHow> {
    v.iter().find(|e| e.vouch == id).map(|e| e.how)
}

/// A vouch never held, a live one and a withdrawn one read three ways: the
/// withdrawn one is an end that names its withdrawal, the live one is no end,
/// the one never held is not read.
async fn withdrawn_is_not_never_held(dsn: &str) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];
    // never held: the statement is presented, no node stored it
    let ghost = make_vouch(
        &w.p,
        &w.p.pen,
        &[],
        &[],
        l(0x31),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    let got = w.p.engine.mls_vouch_ends(&w.gid, &w.at, &ghost.creds).await;
    assert!(
        matches!(&got, Err(MlsError::PresentedVouch { vouch: Some(v), .. }) if *v == ghost.id),
        "never held is not read: {got:?}"
    );
    // live: no end
    let live = vouch(&w, l(0x32), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    // withdrawn: an end naming the withdrawal, at a row with it in its past
    let gone = vouch(&w, l(0x33), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let wid = withdraw_at(&w, &gone, &w.group, 3_000).await;
    let before = ends_at(&w, &w.at).await;
    assert_eq!(
        end_of(&before, gone),
        None,
        "no end where the past lacks it"
    );
    let at_w = commit_naming(&w, &[wid], 5_100).await;
    let after = ends_at(&w, &at_w).await;
    assert_eq!(end_of(&after, live), None, "a live vouch ends nothing");
    assert_eq!(end_of(&after, gone), Some(VouchEndHow::Withdrawn));
    let e = after.iter().find(|e| e.vouch == gone).expect("the end");
    assert_eq!(e.withdrawals, vec![wid], "the end names its withdrawal");
}

async fn vouch_cases(dsn: &str) {
    let w = world(dsn).await;
    let me = w.p.pen.iss.clone();
    let l = |b: u8| [b; 32];
    // a live vouch is found, with its signer; a vouch for another leaf key is
    // not returned.
    let live = vouch(&w, l(0x11), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x11)).await,
        live,
        &me,
        VouchStatus::Live,
        "live",
    );
    assert!(read(&w, l(0x99)).await.is_empty(), "another leaf key: none");
    // CC M11'': a withdrawal binds a row only where it is in the row's past.
    let wd = vouch(&w, l(0x12), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let wid = withdraw_at(&w, &wd, &w.group, 3_000).await;
    only(
        &read(&w, l(0x12)).await,
        wd,
        &me,
        VouchStatus::Live,
        "withdrawal not in at's past",
    );
    let at_w = commit_naming(&w, &[wid], 5_100).await;
    only(
        &read_at(&w, l(0x12), &at_w).await,
        wd,
        &me,
        VouchStatus::NotLive,
        "withdrawal in at's past",
    );
    // a vouch whose term ended before `at` is Lapsed.
    let lap = vouch(&w, l(0x13), 500, 4_000, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x13)).await,
        lap,
        &me,
        VouchStatus::Lapsed,
        "lapsed",
    );
    let wl = vouch(&w, l(0x14), 500, 4_000, 2_000, RoomVoice::Public).await;
    let wid14 = withdraw_at(&w, &wl, &w.group, 3_000).await;
    only(
        &read(&w, l(0x14)).await,
        wl,
        &me,
        VouchStatus::Lapsed,
        "lapsed, withdrawal not in at's past",
    );
    let at_wl = commit_naming(&w, &[wid14], 5_110).await;
    only(
        &read_at(&w, l(0x14), &at_wl).await,
        wl,
        &me,
        VouchStatus::NotLive,
        "withdrawn then lapsed",
    );
    // a vouch not yet valid at `at` is NotLive.
    let early = vouch(&w, l(0x15), 6_000, 6_000 + DAY, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x15)).await,
        early,
        &me,
        VouchStatus::NotLive,
        "not yet valid",
    );
    // two concurrent vouches of one device are both returned, none picked.
    let c1 = vouch(&w, l(0x16), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let c2 = vouch(&w, l(0x16), 600, 600 + 10 * DAY, 2_100, RoomVoice::Public).await;
    let mut want = vec![c1, c2];
    want.sort();
    let got = read(&w, l(0x16)).await;
    assert_eq!(
        got.iter().map(|v| v.vouch).collect::<Vec<_>>(),
        want,
        "concurrent: both, by id"
    );
    assert!(
        got.iter().all(|v| v.status == VouchStatus::Live),
        "concurrent: both live"
    );
    // No replacement (CC pre17): no row names an `mls:leaf_vouch` in refs but
    // its withdrawal, so a later vouch of the device ends no earlier one; the
    // former witnesses of a replacing vouch are gone with the rule.

    // ---- mls_vouch_ends: every presented leaf, one pass (CC pre17)
    let base = ends_at(&w, &w.at).await;
    assert_eq!(
        end_of(&base, lap),
        Some(VouchEndHow::Lapsed),
        "ends: lapsed"
    );
    assert_eq!(
        end_of(&base, wl),
        Some(VouchEndHow::Lapsed),
        "ends: lapsed (withdrawal outside the past)"
    );
    assert_eq!(
        end_of(&base, wd),
        None,
        "ends: a withdrawal outside the past ends nothing"
    );
    assert_eq!(end_of(&base, live), None, "ends: a live vouch ends nothing");
    assert_eq!(end_of(&base, early), None, "ends: not yet valid is no end");
    let lk = base.iter().find(|e| e.vouch == lap).expect("lapsed end");
    assert_eq!(
        (lk.leaf_key.as_slice(), lk.signer.as_str()),
        (&l(0x13)[..], me.as_str())
    );
    assert_eq!(
        end_of(&ends_at(&w, &at_w).await, wd),
        Some(VouchEndHow::Withdrawn)
    );
    assert_eq!(
        end_of(&ends_at(&w, &at_wl).await, wl),
        Some(VouchEndHow::Withdrawn)
    );
    let ids: Vec<RowId> = base.iter().map(|e| e.vouch).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "ends sorted by vouch id");

    // ---- a withdrawal ends a vouch only for the room whose scope it is
    // placed at: a vouch presented for R and S, withdrawn at R's scope.
    let both = make_vouch(
        &w.p,
        &w.p.pen,
        &[&w.p.engine],
        &[],
        l(0x20),
        &[&w.group, &w.s.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    let wr = withdraw_at(&w, &both.id, &w.group, 3_000).await;
    w.pres.borrow_mut().extend(both.creds.clone());
    let at_r = commit_naming(&w, &[wr], 5_130).await;
    let at_s = commit_in(&[&w.p.engine], &w.p, &w.s.group, &w.s.head, &[wr], 5_130).await;
    let pres = w.pres.borrow().clone();
    let r_ends =
        w.p.engine
            .mls_vouch_ends(&w.gid, &at_r, &pres)
            .await
            .expect("R ends");
    assert_eq!(
        end_of(&r_ends, both.id),
        Some(VouchEndHow::Withdrawn),
        "R: withdrawn at R's scope"
    );
    let s_ends =
        w.p.engine
            .mls_vouch_ends(&w.s.gid, &at_s, &pres)
            .await
            .expect("S ends");
    assert_eq!(
        end_of(&s_ends, both.id),
        None,
        "S: a withdrawal placed at R's scope ends nothing"
    );
    let s_read =
        w.p.engine
            .mls_leaf_vouches(&w.s.gid, &l(0x20), &at_s, &pres)
            .await
            .expect("S read");
    only(
        &s_read,
        both.id,
        &me,
        VouchStatus::Live,
        "S: the vouch is live",
    );

    // ---- the draft form: a draft over the parents of a Commit reads as the
    // Commit placed over them (the roster head is a parent too).
    let parents = [RowId(w.head), w.kp, wid, wid14];
    let placed = commit_naming(&w, &[w.kp, wid, wid14], 5_300).await;
    let draft =
        w.p.engine
            .mls_vouch_ends_draft(&w.gid, &parents, 5_300, &pres)
            .await
            .expect("draft");
    assert_eq!(draft, ends_at(&w, &placed).await, "draft == placed");
    assert!(!draft.is_empty(), "the draft reads some end");
    assert!(matches!(
        w.p.engine
            .mls_vouch_ends_draft(&w.gid, &[RowId([0x66; 32])], 5_300, &[])
            .await,
        Err(MlsError::Waiting(r)) if r == RowId([0x66; 32])
    ));

    // A held Commit whose past names an unheld row stalls only the reads whose
    // past holds it: every read below still answers.
    // ---- a Commit citing an unheld withdrawal waits, naming the row, in both
    // reads (never MlsError::Ask).
    let missing = RowId([0x77; 32]);
    let cw = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: b"waiting",
            head: &w.head,
            prev: None,
            further_prev: &[],
            spends: &[missing.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_400,
        },
    )
    .expect("commit draft");
    let cws = w.p.engine.sign_draft(&cw).await.expect("sign");
    let at_wait = match w
        .p
        .engine
        .put_edition2_statement(&cws, None)
        .await
        .expect("door")
    {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the door: {other:?}"),
    };
    assert!(
        matches!(
            w.p.engine.mls_vouch_ends(&w.gid, &at_wait, &pres).await,
            Err(MlsError::Waiting(r)) if r == missing
        ),
        "ends: waiting names the unheld row"
    );
    assert!(
        matches!(
            w.p.engine.mls_leaf_vouches(&w.gid, &l(0x11), &at_wait, &pres).await,
            Err(MlsError::Waiting(r)) if r == missing
        ),
        "leaf_vouches: waiting names the unheld row"
    );

    // ---- a withdrawal counts only from the vouch's author (Kernel `admits`,
    // CC 2.4.1.1): a member's withdrawal of another's vouch ends nothing.
    let au = vouch(&w, l(0x21), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let stranger = withdraw_by(&w, &w.a, &au, &w.group, 3_000).await;
    let at_str = commit_naming(&w, &[stranger], 5_500).await;
    only(
        &read_at(&w, l(0x21), &at_str).await,
        au,
        &me,
        VouchStatus::Live,
        "a stranger's withdrawal ends nothing",
    );
    assert_eq!(
        end_of(&ends_at(&w, &at_str).await, au),
        None,
        "ends: a stranger's withdrawal"
    );
    let own = withdraw_by(&w, &w.p, &au, &w.group, 3_100).await;
    let at_own = commit_naming(&w, &[stranger, own], 5_510).await;
    only(
        &read_at(&w, l(0x21), &at_own).await,
        au,
        &me,
        VouchStatus::NotLive,
        "the author's own withdrawal ends it",
    );
    assert_eq!(
        end_of(&ends_at(&w, &at_own).await, au),
        Some(VouchEndHow::Withdrawn),
        "ends: the author's withdrawal"
    );

    // ---- a presented vouch persist cannot read is an error naming it
    let good = pres[0].clone();
    let other = pres[1].clone();
    for (case, bad) in [
        (
            "statement does not decode",
            PresentedVouch {
                statement: vec![1, 2, 3],
                opening: good.opening.clone(),
            },
        ),
        (
            "opening of another vouch",
            PresentedVouch {
                statement: good.statement.clone(),
                opening: other.opening.clone(),
            },
        ),
        (
            "opening is not an opening",
            PresentedVouch {
                statement: good.statement.clone(),
                opening: vec![0xff; 8],
            },
        ),
    ] {
        let r =
            w.p.engine
                .mls_vouch_ends(&w.gid, &w.at, &[good.clone(), bad])
                .await;
        assert!(
            matches!(r, Err(MlsError::PresentedVouch { index: 1, .. })),
            "{case}: {r:?}"
        );
    }
    let unheld = make_vouch(
        &w.p,
        &w.p.pen,
        &[],
        &[],
        l(0x30),
        &[&w.group],
        (500, 500 + DAY, 2_000),
        RoomVoice::Public,
    )
    .await
    .creds[0]
        .clone();
    assert!(matches!(
        w.p.engine.mls_vouch_ends(&w.gid, &w.at, &[unheld]).await,
        Err(MlsError::PresentedVouch {
            index: 0,
            vouch: Some(_),
            ..
        })
    ));

    // a vouch whose DEVICE KEY is revoked is NotLive: Live first (the
    // control), NotLive once a row whose past holds the revocation is `at`.
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen = Pen {
        kid: dev.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let dvm = make_vouch(
        &dev,
        &pen,
        &[&w.p.engine],
        &[],
        l(0x18),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    let dv = dvm.id;
    w.pres.borrow_mut().extend(dvm.creds);
    let pres = w.pres.borrow().clone();
    let at2 = commit_naming(&w, &[add], 5_600).await;
    only(
        &read_at(&w, l(0x18), &at2).await,
        dv,
        &dev.pen.iss,
        VouchStatus::Live,
        "device vouch, live",
    );
    let rev = end_key(&w.p.engine, &dev, 4_000).await;
    let at3 = commit_naming(&w, &[add, rev], 5_700).await;
    only(
        &read_at(&w, l(0x18), &at3).await,
        dv,
        &dev.pen.iss,
        VouchStatus::NotLive,
        "device revocation in at's past",
    );
    assert!(matches!(
        w.p.engine
            .mls_leaf_vouches(&w.gid, &l(0x11), &RowId([0x9d; 32]), &pres)
            .await,
        Err(MlsError::Waiting(_))
    ));
    // a leaf key is 32 or 1984 bytes: a 1984-byte key (suite 61517) matches
    // nothing on the pinned Verify, and is no error; any other width is refused.
    assert_eq!(
        w.p.engine
            .mls_leaf_vouches(&w.gid, &[0x11u8; 1984][..], &w.at, &pres)
            .await
            .expect("a 1984-byte key is a valid argument"),
        Vec::<LeafVouchAt>::new(),
        "a 1984-byte key matches nothing"
    );
    for n in [0usize, 31, 33, 1983, 1985] {
        assert!(
            matches!(
                w.p.engine
                    .mls_leaf_vouches(&w.gid, &vec![0x11u8; n], &w.at, &pres)
                    .await,
                Err(MlsError::LeafKeyWidth(width)) if width == n
            ),
            "a {n}-byte leaf key is refused"
        );
    }
    let _ = &w.a;
}

/// An opening held outside the tree changes no reading (CC pre17): two nodes
/// with the SAME rows, only node X holding the opening of v2 (a later vouch of
/// the same device, in Commit C's past); v2 is not in the
/// tree. Read at C with v1 presented, both nodes answer alike: v1 is Live.
async fn two_nodes(dsn_x: &str, dsn_y: &str) {
    let p = person(dsn_x, "user").await;
    let a = person(dsn_x, "user").await;
    let y = person(dsn_y, "user").await;
    let (ex, ey) = (&p.engine, &y.engine);
    for x in [&p, &a] {
        for e in [ex, ey] {
            e.put_edition2_statement(&x.record, None)
                .await
                .expect("record");
        }
    }
    let r = found_in(&[ex, ey], &p, &a, "X").await;
    let leaf = [0x44u8; 32];
    let v1 = make_vouch(
        &p,
        &p.pen,
        &[ex, ey],
        &[],
        leaf,
        &[&r.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    // v2 is a later vouch of the same device; only X holds its opening
    let v2 = make_vouch(
        &p,
        &p.pen,
        &[ex],
        &[ey],
        leaf,
        &[&r.group],
        (600, 600 + 10 * DAY, 2_200),
        RoomVoice::Public,
    )
    .await;
    let c = commit_in(&[ex, ey], &p, &r.group, &r.head, &[v2.id], 5_200).await;
    let tree = v1.creds.clone();
    let x = ex
        .mls_leaf_vouches(&r.gid, &leaf, &c, &tree)
        .await
        .expect("X");
    let yy = ey
        .mls_leaf_vouches(&r.gid, &leaf, &c, &tree)
        .await
        .expect("Y");
    assert_eq!(x, yy, "the same answer on both nodes");
    assert_eq!(x.len(), 1);
    assert_eq!(
        x[0].status,
        VouchStatus::Live,
        "v2 is not in the tree: it is not read"
    );
    assert_eq!(
        ex.mls_vouch_ends(&r.gid, &c, &tree).await.expect("X ends"),
        ey.mls_vouch_ends(&r.gid, &c, &tree).await.expect("Y ends"),
    );
}

/// Another holder's copy of a leaf vouch survives its signer's withdrawal:
/// the cut its admission runs there stands and the row stays held.
async fn withdrawn_vouch_kept_elsewhere(dsn_x: &str, dsn_y: &str) {
    let p = person(dsn_x, "user").await;
    let a = person(dsn_x, "user").await;
    let y = person(dsn_y, "user").await;
    let (ex, ey) = (&p.engine, &y.engine);
    for x in [&p, &a] {
        for e in [ex, ey] {
            e.put_edition2_statement(&x.record, None)
                .await
                .expect("record");
        }
    }
    let r = found_in(&[ex, ey], &p, &a, "K").await;
    let v = make_vouch(
        &p,
        &p.pen,
        &[ex, ey],
        &[],
        [0x55u8; 32],
        &[&r.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    let wd = leaf_vouch_withdraw(&p.pen, &v.id.0, room_of(&r.group), 3_000).expect("withdraw");
    let wd = p.engine.sign_draft(&wd).await.expect("sign");
    for e in [ex, ey] {
        put(e, &wd).await;
    }
    let dir = ey.federation_directory();
    assert!(
        matches!(
            ciris_persist::ask::rows::load_row(dir.as_ref(), &v.id).await,
            Ok(ciris_persist::ask::rows::Loaded::Row(_))
        ),
        "assert the vouch stays held"
    );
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

both!(party_at_each_row_its_own_person, party_cases);
both!(a_room_key_speaks_for_its_voice, room_key_case);
both!(a_leafs_vouches_read_at_a_row, vouch_cases);
both!(
    a_withdrawn_vouch_is_not_a_vouch_never_held,
    withdrawn_is_not_never_held
);

/// 63.2.0 (P1): a vouch's suite is the one its entry states. A 1984-byte key
/// vouched under 61517 reads Live with `suite` 61517 at a Commit that states
/// 61517, and a 32-byte key under 77 with 77 at a Commit that states 77; read
/// at a Commit that states the other suite, each is NotLive.
async fn vouch_suite_cases(dsn: &str) {
    let w = world(dsn).await;
    let me = w.p.pen.iss.clone();
    let wide = [0x21u8; 1984];
    let narrow = [0x22u8; 32];
    let mut ids = Vec::new();
    for (leaf, suite) in [(&wide[..], 61517u64), (&narrow[..], 77u64)] {
        let m = make_vouch_suite(
            &w.p,
            &w.p.pen,
            &[&w.p.engine],
            &[],
            leaf,
            suite,
            &[&w.group],
            (500, 500 + 10 * DAY, 2_000),
            RoomVoice::Public,
        )
        .await;
        w.pres.borrow_mut().extend(m.creds);
        ids.push(m.id);
    }
    let pres = w.pres.borrow().clone();
    let at = |key: &'static [u8], row: RowId| {
        let (e, g, p) = (&w.p.engine, w.gid, pres.clone());
        async move {
            e.mls_leaf_vouches(&g, key, &row, &p)
                .await
                .expect("mls_leaf_vouches")
        }
    };
    let want = |id: RowId, status, suite| {
        vec![LeafVouchAt {
            vouch: id,
            signer: me.clone(),
            status,
            suite,
        }]
    };
    let wide: &'static [u8] = Box::leak(wide.to_vec().into_boxed_slice());
    let narrow: &'static [u8] = Box::leak(narrow.to_vec().into_boxed_slice());
    // read at a Commit of each suite: only the vouch of its suite counts
    let c77 = commit_in_suite(&[&w.p.engine], &w.p, &w.group, &w.head, &[], 5_000, 77).await;
    let c61 = commit_in_suite(&[&w.p.engine], &w.p, &w.group, &w.head, &[], 5_001, 61517).await;
    assert_eq!(at(narrow, c77).await, want(ids[1], VouchStatus::Live, 77));
    assert_eq!(
        at(wide, c77).await,
        want(ids[0], VouchStatus::NotLive, 61517),
        "a 61517 vouch does not count at a 77 Commit"
    );
    assert_eq!(at(wide, c61).await, want(ids[0], VouchStatus::Live, 61517));
    assert_eq!(
        at(narrow, c61).await,
        want(ids[1], VouchStatus::NotLive, 77),
        "a 77 vouch does not count at a 61517 Commit"
    );
}

both!(a_vouchs_suite_is_its_entrys, vouch_suite_cases);

macro_rules! both2 {
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $f("sqlite::memory:", "sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dx, base, nx)) = fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                let (dy, _, ny) = fresh_pg::fresh_pg().await.expect("second db");
                $f(&dx, &dy).await;
                fresh_pg::drop_pg(&base, &nx).await;
                fresh_pg::drop_pg(&base, &ny).await;
            }
        }
    };
}

/// A Commit with a `prev` nobody holds stalls at every node. A read whose past
/// does not hold it answers (the same on both nodes); one whose past holds it
/// waits, naming the unheld row.
async fn stalled_commit(dsn_x: &str, dsn_y: &str) {
    let p = person(dsn_x, "user").await;
    let a = person(dsn_x, "user").await;
    let y = person(dsn_y, "user").await;
    let (ex, ey) = (&p.engine, &y.engine);
    for x in [&p, &a] {
        for e in [ex, ey] {
            e.put_edition2_statement(&x.record, None)
                .await
                .expect("record");
        }
    }
    let r = found_in(&[ex, ey], &p, &a, "stall").await;
    let leaf = [0x45u8; 32];
    let v1 = make_vouch(
        &p,
        &p.pen,
        &[ex, ey],
        &[],
        leaf,
        &[&r.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    // Mallory (a member) places a Commit whose prev is unheld.
    let missing = RowId([0x55; 32]);
    let m = commit(
        &a.pen,
        &CommitFacts {
            room: room_of(&r.group),
            message: b"mallory",
            head: &r.head,
            prev: Some(&missing.0),
            further_prev: &[],
            spends: &[],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_050,
        },
    )
    .expect("commit draft");
    let ms = a.engine.sign_draft(&m).await.expect("sign");
    let mid = put_all(&[ex, ey], &ms).await;
    // an honest Commit on the other line, placed after the stall
    let honest = commit_in(&[ex, ey], &p, &r.group, &r.head, &[r.kp], 5_100).await;
    let tree = v1.creds.clone();
    let parents = [RowId(r.head), r.kp];
    for at in [&r.at, &honest] {
        let x = ex
            .mls_leaf_vouches(&r.gid, &leaf, at, &tree)
            .await
            .expect("X reads");
        let yy = ey
            .mls_leaf_vouches(&r.gid, &leaf, at, &tree)
            .await
            .expect("Y reads");
        assert_eq!(x, yy, "the same answer on both nodes");
        assert_eq!(x.len(), 1);
        assert_eq!(x[0].status, VouchStatus::Live);
        let xe = ex.mls_vouch_ends(&r.gid, at, &tree).await.expect("X ends");
        assert_eq!(
            xe,
            ey.mls_vouch_ends(&r.gid, at, &tree).await.expect("Y ends")
        );
    }
    let dx = ex
        .mls_vouch_ends_draft(&r.gid, &parents, 5_200, &tree)
        .await
        .expect("X draft");
    let dy = ey
        .mls_vouch_ends_draft(&r.gid, &parents, 5_200, &tree)
        .await
        .expect("Y draft");
    assert_eq!(dx, dy, "the draft answers alike on both nodes");
    // a read whose past holds the stalled Commit waits, naming the row
    let after = commit_in(&[ex, ey], &p, &r.group, &r.head, &[mid], 5_300).await;
    for e in [ex, ey] {
        assert!(
            matches!(
                e.mls_leaf_vouches(&r.gid, &leaf, &after, &tree).await,
                Err(MlsError::Waiting(w)) if w == missing
            ),
            "leaf_vouches: a stall in the past waits"
        );
        assert!(
            matches!(
                e.mls_vouch_ends(&r.gid, &after, &tree).await,
                Err(MlsError::Waiting(w)) if w == missing
            ),
            "ends: a stall in the past waits"
        );
        assert!(
            matches!(
                e.mls_vouch_ends_draft(&r.gid, &[mid], 5_300, &tree).await,
                Err(MlsError::Waiting(w)) if w == missing
            ),
            "draft: a stall in the parents' past waits"
        );
    }
}

both2!(
    a_stalled_commit_outside_the_past_touches_no_answer,
    stalled_commit
);
both2!(
    an_opening_held_outside_the_tree_changes_no_reading,
    two_nodes
);
both2!(
    a_withdrawn_vouch_stays_held_by_another_holder,
    withdrawn_vouch_kept_elsewhere
);
