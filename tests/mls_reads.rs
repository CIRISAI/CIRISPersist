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
use ciris_persist::ask::admit::{voice_reading, VoiceReading};
use ciris_persist::ask::mls::{
    LeafVouchAt, MlsError, MlsGroup, MlsState, PresentedVouch, Trees, VouchEnd, VouchEndHow,
    VouchStatus,
};
use ciris_persist::ask::moderation::{roster_vote, VoteState};
use ciris_persist::ask::party::Party;
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, leaf_vouch_withdraw, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement,
};
use ciris_persist::ask::produce::{
    consent_row, evict_device, found_room, further_voice, key_record, occurrence, owner_binding,
    revoke_key, BindingScope, ClaimScope, ConsentStatement, Eviction, Founder, Founding,
    GrantPlacement, GroupKind, KeyRecord, KeyRevocation, Occurrence, OccurrenceKind, Pen,
    RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::present::k5::mls::CommitHead;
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

/// [`put`], and a row the door holds pending (its past not all held) too: a
/// vouch that names a roster row not held is kept, and not yet admitted.
async fn put_held(e: &Engine, st: &[u8]) -> RowId {
    match e.put_edition2_statement(st, None).await.expect("door") {
        StatementOutcome::Row { row_id, .. }
        | StatementOutcome::KeyPlane { row_id, .. }
        | StatementOutcome::Pending { row_id, .. } => row_id,
        other => panic!("the door did not keep the row: {other:?}"),
    }
}

/// Add `dev` under `p` (the person issues the device's record; the person and
/// the device voice the occurrence), into `store`.
async fn add_device(store: &Engine, p: &Person, dev: &Person, at_ms: u64) -> RowId {
    let head = RowId::of_statement(&p.record).unwrap();
    add_device_on(store, p, dev, &head, at_ms).await.0
}

/// [`add_device`] standing on the list's head `head`; the add row and the
/// device's record row.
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
    (
        seat_device(store, p, dev, head, &[], at_ms).await,
        record_row,
    )
}

/// The occurrence that seats `dev` on `p`'s list at the head `head`, voiced
/// by the person and the device: the add row. The device's record is held
/// already (a first add, or a device added back). `cites`: the answers
/// through which `head` landed, where they are not in its past.
async fn seat_device(
    store: &Engine,
    p: &Person,
    dev: &Person,
    head: &RowId,
    cites: &[RowId],
    at_ms: u64,
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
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
            cites: &[],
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
    let holder = [p.pen.iss.as_str()];
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "mls reads",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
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
    let cites: Vec<[u8; 32]> = names.iter().map(|n| n.0).collect();
    let c = commit(
        &p.pen,
        &CommitFacts {
            room: room_of(group),
            message: &at_ms.to_be_bytes(),
            head,
            prev: None,
            further_heads: &[],
            further_prev: &[],
            spends: &cites,
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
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

/// [`make_vouch`] for a leaf key of any width and the suite its entry names.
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
        id = Some(put_held(e, &presented).await);
    }
    for e in without {
        id = Some(put_held(e, &signed).await);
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
    let held =
        w.p.engine
            .federation_directory()
            .edition2_voices(vouch)
            .await
            .expect("read");
    let wd = leaf_vouch_withdraw(&by.pen, &held[0], room_of(group), at).expect("withdraw draft");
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

/// v63.8.0 — an end of a busy device names its vouches though more than 64 newer
/// rows of it are tips: without them every Commit whose tree held the device
/// stops standing.
async fn an_old_vouch_is_named(w: &Vw) {
    let old = vouch(w, [0x71; 32], 500, 500 + 10 * DAY, 1_500, RoomVoice::Public).await;
    let on = [&w.p.engine];
    for i in 0..70 {
        commit_in(&on, &w.p, &w.group, &w.head, &[], 500_000 + i).await;
    }
    let dir = w.p.engine.federation_directory();
    let named = ciris_persist::ask::party::trusted_through_of(dir.as_ref(), &w.p.pen.iss).await;
    let named = named.expect("the rows an end names");
    assert_eq!(named.len(), 64);
    assert!(named.contains(&old), "the vouch is among them");
}

async fn vouch_cases(dsn: &str) {
    an_old_vouch_is_named(&world(dsn).await).await;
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
        ends_at(&w, &at_w)
            .await
            .iter()
            .find(|e| e.vouch == wd)
            .and_then(|e| e.by),
        Some(wid),
        "ends: a withdrawn vouch names the withdrawal row"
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
            further_heads: &[],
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

/// The test body on a thread with room for it: a debug build's nested fixture
/// futures and the ML-DSA key check at the door pass the 2 MiB a test thread
/// has by default.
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
    ($name:ident, $f:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| async { $f("sqlite::memory:").await });
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    $f(&dsn).await;
                    fresh_pg::drop_pg(&base, &name).await;
                });
            }
        }
    };
}

both!(party_at_each_row_its_own_person, party_cases);
both!(a_room_key_speaks_for_its_voice, room_key_case);
both!(a_leafs_vouches_read_at_a_row, vouch_cases);

/// What a removal scene holds: person p (the world's founder) with devices b
/// and h; h and p removed b from the list. `vouch` is b's leaf vouch.
struct Removal {
    b: Person,
    h: Person,
    add_b: RowId,
    add_h: RowId,
    yes_row: RowId,
    ev_row: RowId,
    vote_row: RowId,
    vouch: RowId,
}

async fn removal_scene(dsn: &str, w: &Vw, leaf: u8) -> Removal {
    removal_that_names(dsn, w, leaf, true).await
}

/// The same, and whether the removal holds b's vouch good.
async fn removal_that_names(dsn: &str, w: &Vw, leaf: u8, the_vouch: bool) -> Removal {
    let l = |b: u8| [b; 32];
    let p_rec = RowId::of_statement(&w.p.record).unwrap();
    let b = person(dsn, "user").await;
    let h = person(dsn, "user").await;
    let (add_b, rec_b) = add_device_on(&w.p.engine, &w.p, &b, &p_rec, 2_000).await;
    let (add_h, rec_h) = add_device_on(&w.p.engine, &w.p, &h, &add_b, 2_050).await;
    // two devices are on the list: b assents to h's add
    let dir_b = b.engine.federation_directory();
    let yes = roster_vote(
        dir_b.as_ref(),
        &b.pen,
        VoteState::Assent,
        &w.p.pen.iss,
        &add_h.0,
        &w.p.pen.iss,
        None,
        2_051,
    )
    .await
    .expect("assent draft");
    let yes_st = b.engine.sign_draft(&yes).await.expect("b signs");
    let yes_row = put(&w.p.engine, &yes_st).await;
    let pen_b = Pen {
        kid: b.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let mb = make_vouch(
        &b,
        &pen_b,
        &[&w.p.engine],
        &[],
        l(leaf),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(mb.creds);
    let held_good = [mb.id.0];
    // the person removes b: p proposes, h assents
    let cites: Vec<[u8; 32]> = [p_rec, rec_b, rec_h, add_b, add_h, yes_row]
        .iter()
        .map(|r| r.0)
        .collect();
    let ev = evict_device(
        &w.p.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.p.pen.iss,
            occurrence_key_id: &b.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 3_000,
            effective_at_ms: 3_000,
            head: &add_h.0,
            further_heads: &[],
            cites: &cites,
            // b's vouch is held good (Kernel 0.7.4: a removal disowns the
            // removed device's acts it does not name), so a Commit that
            // seated b before the removal still stands.
            trusted_through: if the_vouch { &held_good } else { &[] },
            asserted_at_ms: 3_000,
        },
    )
    .expect("eviction draft");
    let ev_st = w.p.engine.sign_draft(&ev).await.expect("p signs");
    let ev_row = put(&w.p.engine, &ev_st).await;
    let dir_h = h.engine.federation_directory();
    let vote = roster_vote(
        dir_h.as_ref(),
        &h.pen,
        VoteState::Assent,
        &w.p.pen.iss,
        &ev_row.0,
        &w.p.pen.iss,
        None,
        3_001,
    )
    .await
    .expect("assent draft");
    let vote_st = h.engine.sign_draft(&vote).await.expect("h signs");
    let vote_row = put(&w.p.engine, &vote_st).await;
    // set-up: the removal landed (b is off the list)
    let dir_p = w.p.engine.federation_directory();
    let keys = ciris_persist::ask::seats::person_keys(dir_p.as_ref(), &w.p.pen.iss)
        .await
        .expect("the person's keys");
    assert!(
        !keys.contains(&b.pen.iss) && keys.contains(&h.pen.iss),
        "set-up: b was removed by h and p: {keys:?}"
    );
    Removal {
        b,
        h,
        add_b,
        add_h,
        yes_row,
        ev_row,
        vote_row,
        vouch: mb.id,
    }
}

/// **A removed device leaves its room's group a head, also where the removal names none of its acts**
/// (CC 2.7.10, CC 3.3.6.4; Kernel 0.16.0). The Commit that seated it was made while it was on the
/// list, and stands. Whoever goes on makes the next one without it, and that one stands, too.
async fn a_removal_leaves_the_group_a_head(dsn: &str) {
    for (the_vouch, leaf) in [(true, 0x75), (false, 0x76)] {
        let w = world(dsn).await;
        let l = |b: u8| [b; 32];
        let chat = MlsGroup::Chat { gen: 0 };
        let me = w.p.pen.iss.clone();
        let vp = vouch(
            &w,
            l(leaf + 4),
            500,
            500 + 10 * DAY,
            2_000,
            RoomVoice::Public,
        )
        .await;
        let r = removal_that_names(dsn, &w, leaf, the_vouch).await;
        let pen_h = Pen {
            kid: r.h.pen.kid,
            iss: me.clone(),
        };
        let mh = make_vouch(
            &r.h,
            &pen_h,
            &[&w.p.engine],
            &[],
            l(leaf + 8),
            &[&w.group],
            (500, 500 + 10 * DAY, 2_100),
            RoomVoice::Public,
        )
        .await;
        w.pres.borrow_mut().extend(mh.creds.clone());
        let with_b = commit_naming(&w, &[r.add_b, r.add_h, r.yes_row], 6_000).await;
        let mut st = MlsState {
            trees: [(
                with_b,
                vec![me.clone(), r.b.pen.iss.clone(), r.h.pen.iss.clone()],
            )]
            .into_iter()
            .collect(),
            vouches: [vp, r.vouch, mh.id].into_iter().collect(),
        };
        let e = &w.p.engine;
        let what = format!("the removal names the vouch: {the_vouch}");
        let head = e
            .mls_commit_head(&w.gid, &[], chat, Trees::Stated(&st))
            .await
            .expect("read");
        assert_eq!(head, CommitHead::One(with_b), "{what}");
        let ended = e
            .mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st))
            .await
            .expect("read");
        let ended: Vec<_> = ended
            .into_iter()
            .filter(|x| x.device == r.b.pen.iss)
            .collect();
        assert_eq!(ended.len(), 1, "{what}: {ended:?}");
        let without_b = commit_after(&w, &with_b, &ended[0].cite, 6_110).await;
        st.trees
            .insert(without_b, vec![me.clone(), r.h.pen.iss.clone()]);
        let head = e
            .mls_commit_head(&w.gid, &[], chat, Trees::Stated(&st))
            .await
            .expect("read");
        assert_eq!(head, CommitHead::One(without_b), "{what}");
    }
}

both!(
    a_removed_device_leaves_its_group_a_head,
    a_removal_leaves_the_group_a_head
);

/// A vouch whose SIGNING KEY was ended is at its end: `VouchEndHow::KeyEnded`,
/// where the ending is in the anchor's causal past (CC M11''), whether the key
/// revoked itself or the person's other device removed it from the list. A
/// Commit whose past does not hold the ending is read as before.
async fn ended_key_cases(dsn: &str) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];

    // ---- a device that revoked itself
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen = Pen {
        kid: dev.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let m = make_vouch(
        &dev,
        &pen,
        &[&w.p.engine],
        &[],
        l(0x41),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(m.creds);
    let rev = end_key(&w.p.engine, &dev, 4_000).await;
    let before = commit_naming(&w, &[add], 5_810).await;
    let after = commit_naming(&w, &[add, rev], 5_820).await;
    assert_eq!(
        end_of(&ends_at(&w, &before).await, m.id),
        None,
        "a Commit whose past does not hold the revocation is untouched"
    );
    let e = ends_at(&w, &after).await;
    assert_eq!(
        end_of(&e, m.id),
        Some(VouchEndHow::KeyEnded),
        "self-revoked"
    );
    assert_eq!(
        e.iter().find(|x| x.vouch == m.id).and_then(|x| x.by),
        Some(rev),
        "the end names the revocation row"
    );

    let r = removal_scene(dsn, &w, 0x42).await;
    let (add_b, add_h, yes_row, ev_row, vote_row) =
        (r.add_b, r.add_h, r.yes_row, r.ev_row, r.vote_row);
    let mb_id = r.vouch;
    let stands = commit_naming(&w, &[add_b, add_h, yes_row], 5_830).await;
    let gone = commit_naming(&w, &[add_b, add_h, yes_row, ev_row, vote_row], 5_840).await;
    assert_eq!(
        end_of(&ends_at(&w, &stands).await, mb_id),
        None,
        "a Commit whose past does not hold the removal is untouched"
    );
    assert_eq!(
        end_of(&ends_at(&w, &gone).await, mb_id),
        Some(VouchEndHow::KeyEnded),
        "removed from the person's list"
    );
}

both!(a_vouch_of_an_ended_key_is_at_its_end, ended_key_cases);

/// A device removed from the person's list AFTER the anchor still counts at
/// the anchor; one removed in the anchor's past does not. The vouch is read
/// over the anchor's own rows, with the links of their own reading.
async fn removed_after_the_anchor(dsn: &str) {
    let w = world(dsn).await;
    let r = removal_scene(dsn, &w, 0x43).await;
    let leaf = [0x43; 32];
    let stands = commit_naming(&w, &[r.add_b, r.add_h, r.yes_row], 5_850).await;
    let gone = commit_naming(
        &w,
        &[r.add_b, r.add_h, r.yes_row, r.ev_row, r.vote_row],
        5_860,
    )
    .await;
    only(
        &read_at(&w, leaf, &stands).await,
        r.vouch,
        &r.b.pen.iss,
        VouchStatus::Live,
        "removed after the anchor: the vouch counts at the anchor",
    );
    only(
        &read_at(&w, leaf, &gone).await,
        r.vouch,
        &r.b.pen.iss,
        VouchStatus::NotLive,
        "removed in the anchor's past: the vouch does not count",
    );
}

both!(
    a_device_removed_after_the_anchor_counts_at_it,
    removed_after_the_anchor
);

/// A device added back to the person's list (CC 3.3.6.4, "A device added
/// back"). The vouch it signed before the removal stays at its end. A vouch
/// it signs after counts where it names, under `voice`, the list head that
/// seats it again, and a vouch that names no such head speaks for nobody.
async fn added_back(dsn: &str) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];
    let r = removal_scene(dsn, &w, 0x44).await;
    // the person adds b back on the list's head: p proposes, h assents
    // (the removal landed by h's answer, which the add cites)
    let back = seat_device(&w.p.engine, &w.p, &r.b, &r.ev_row, &[r.vote_row], 3_100).await;
    let dir_h = r.h.engine.federation_directory();
    let yes = roster_vote(
        dir_h.as_ref(),
        &r.h.pen,
        VoteState::Assent,
        &w.p.pen.iss,
        &back.0,
        &w.p.pen.iss,
        None,
        3_101,
    )
    .await
    .expect("assent draft");
    let yes_st = r.h.engine.sign_draft(&yes).await.expect("h signs");
    let yes_back = put(&w.p.engine, &yes_st).await;
    let dir_p = w.p.engine.federation_directory();
    let keys = ciris_persist::ask::seats::person_keys(dir_p.as_ref(), &w.p.pen.iss)
        .await
        .expect("the person's keys");
    assert!(
        keys.contains(&r.b.pen.iss),
        "set-up: b is on the list again: {keys:?}"
    );
    // the voice a host is handed for b's key is its new place
    let voice =
        w.p.engine
            .mls_signer_voice(&r.b.pen.iss)
            .await
            .expect("voice")
            .expect("b is on a list");
    assert_eq!(
        RowId(voice.head),
        back,
        "the voice of a returned device is the head that seats it again"
    );
    assert_eq!(
        voice.cites,
        vec![yes_back.0],
        "the place landed by h's answer, which the voice carries"
    );
    let pen_b = Pen {
        kid: r.b.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let when = (3_200, 3_200 + 10 * DAY, 3_200);
    let named = make_vouch(
        &r.b,
        &pen_b,
        &[&w.p.engine],
        &[],
        l(0x45),
        &[&w.group],
        when,
        // as a host passes it; the vouch names the head alone
        voice.room_voice(),
    )
    .await;
    let unnamed = make_vouch(
        &r.b,
        &pen_b,
        &[&w.p.engine],
        &[],
        l(0x46),
        &[&w.group],
        when,
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(named.creds);
    w.pres.borrow_mut().extend(unnamed.creds);
    let at = commit_naming(
        &w,
        &[
            r.add_b, r.add_h, r.yes_row, r.ev_row, r.vote_row, back, yes_back,
        ],
        5_870,
    )
    .await;
    let e = ends_at(&w, &at).await;
    assert_eq!(
        end_of(&e, r.vouch),
        Some(VouchEndHow::KeyEnded),
        "the vouch from before the removal stays at its end: {e:?}"
    );
    assert_eq!(
        end_of(&e, named.id),
        None,
        "a vouch naming the head that seats the device again is not at an end: {e:?}"
    );
    assert_eq!(
        end_of(&e, unnamed.id),
        Some(VouchEndHow::KeyEnded),
        "a vouch naming no such head is at its end: {e:?}"
    );
    only(
        &read_at(&w, l(0x45), &at).await,
        named.id,
        &r.b.pen.iss,
        VouchStatus::Live,
        "the vouch naming the new place counts",
    );
    only(
        &read_at(&w, l(0x46), &at).await,
        unnamed.id,
        &r.b.pen.iss,
        VouchStatus::NotLive,
        "the vouch naming no new place does not count",
    );
    only(
        &read_at(&w, l(0x44), &at).await,
        r.vouch,
        &r.b.pen.iss,
        VouchStatus::NotLive,
        "the vouch from before the removal does not count",
    );
    // A Commit whose past holds the removal and its answer, but neither the
    // add back nor h's answer that landed it. The vouch names the add back;
    // the answer is held here and in neither past. Kernel 0.8.0 to 0.12.3 read
    // the return over everything held. Since 0.16.0 it is read over the two
    // pasts, so that every node reads alike, and the return has not landed
    // there: the vouch does not count at this Commit. (What a vouch or a Commit
    // is to name of such a return is before the Kernel and the Constitution.)
    let at2 = commit_naming(
        &w,
        &[r.add_b, r.add_h, r.yes_row, r.ev_row, r.vote_row],
        5_880,
    )
    .await;
    let e2 = ends_at(&w, &at2).await;
    assert_eq!(
        end_of(&e2, named.id),
        Some(VouchEndHow::KeyEnded),
        "the return's landing answer is in neither past: {e2:?}"
    );
    assert_eq!(
        end_of(&e2, unnamed.id),
        Some(VouchEndHow::KeyEnded),
        "a vouch naming no new place is still at its end: {e2:?}"
    );
    assert_eq!(
        end_of(&e2, r.vouch),
        Some(VouchEndHow::KeyEnded),
        "the vouch from before the removal is still at its end: {e2:?}"
    );
    only(
        &read_at(&w, l(0x45), &at2).await,
        named.id,
        &r.b.pen.iss,
        VouchStatus::NotLive,
        "nor does the vouch count at a Commit that names no answer of it",
    );
}

both!(
    a_device_added_back_counts_only_by_a_vouch_naming_its_new_place,
    added_back
);

/// A vouch's suite is the one its opened entry names: 77 for a 32-byte leaf key,
/// 61517 for the 1984-byte composite.
async fn suite_of_the_entry(dsn: &str) {
    let w = world(dsn).await;
    let small = vouch(
        &w,
        [0x51; 32],
        500,
        500 + 10 * DAY,
        2_000,
        RoomVoice::Public,
    )
    .await;
    let big_key = vec![0x52u8; 1984];
    let big = make_vouch_suite(
        &w.p,
        &w.p.pen,
        &[&w.p.engine],
        &[],
        &big_key,
        61_517,
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(big.creds.clone());
    let got = read(&w, [0x51; 32]).await;
    assert_eq!(
        got.iter().map(|v| (v.vouch, v.suite)).collect::<Vec<_>>(),
        vec![(small, 77)]
    );
    let pres = w.pres.borrow().clone();
    let got =
        w.p.engine
            .mls_leaf_vouches(&w.gid, &big_key, &w.at, &pres)
            .await
            .expect("mls_leaf_vouches");
    assert_eq!(
        got.iter().map(|v| (v.vouch, v.suite)).collect::<Vec<_>>(),
        vec![(big.id, 61_517)],
        "the suite is the entry's, not a constant"
    );
}

both!(a_vouchs_suite_is_its_entrys, suite_of_the_entry);

/// A Commit of `p` in the room that extends `prev` and names `names` in its
/// causal past (it cites them), asserted at `at_ms`.
async fn commit_after(w: &Vw, prev: &RowId, names: &[RowId], at_ms: u64) -> RowId {
    let cites: Vec<[u8; 32]> = names.iter().map(|n| n.0).collect();
    let c = commit(
        &w.p.pen,
        &CommitFacts {
            room: room_of(&w.group),
            message: &at_ms.to_be_bytes(),
            head: &w.head,
            prev: Some(&prev.0),
            further_heads: &[],
            further_prev: &[],
            spends: &cites,
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at_ms,
        },
    )
    .expect("commit draft");
    let st = w.p.engine.sign_draft(&c).await.expect("sign");
    put(&w.p.engine, &st).await
}

/// A withdrawal of `vouch` drafted for `pen` and signed by `by`'s key.
async fn withdraw_signed(w: &Vw, by: &Person, pen: &Pen, vouch: &RowId, at: u64) -> RowId {
    let held =
        w.p.engine
            .federation_directory()
            .edition2_voices(vouch)
            .await
            .expect("read");
    let d = leaf_vouch_withdraw(pen, &held[0], room_of(&w.group), at).expect("draft");
    let st = by.engine.sign_draft(&d).await.expect("sign");
    put(&w.p.engine, &st).await
}

/// CC: only the key that signed a leaf vouch withdraws it. A withdrawal of p's
/// vouch signed by p's other device ends nothing and is not listed; the device's
/// withdrawal of its own vouch ends it and is listed.
async fn only_the_vouchs_own_key_withdraws(dsn: &str) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen_dev = Pen {
        kid: dev.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let vp = vouch(&w, l(0x61), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let md = make_vouch(
        &dev,
        &pen_dev,
        &[&w.p.engine],
        &[],
        l(0x62),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(md.creds.clone());
    let other = withdraw_signed(&w, &dev, &pen_dev, &vp, 3_000).await;
    let own = withdraw_signed(&w, &dev, &pen_dev, &md.id, 3_100).await;
    let at = commit_naming(&w, &[add, other, own], 5_900).await;
    let ends = ends_at(&w, &at).await;
    assert_eq!(
        end_of(&ends, vp),
        None,
        "the other device's withdrawal does not end p's vouch"
    );
    assert_eq!(
        end_of(&ends, md.id),
        Some(VouchEndHow::Withdrawn),
        "a device's withdrawal of its own vouch ends it"
    );
    let st = MlsState {
        trees: [(w.at, vec![w.p.pen.iss.clone(), dev.pen.iss.clone()])]
            .into_iter()
            .collect(),
        vouches: [vp, md.id].into_iter().collect(),
    };
    let listed =
        w.p.engine
            .mls_uncited_withdrawals(&w.gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Stated(&st))
            .await
            .expect("read");
    assert_eq!(
        listed.iter().map(|x| x.id).collect::<Vec<_>>(),
        vec![own],
        "only the vouch's own key's withdrawal is listed: {listed:?}"
    );
}

both!(
    only_the_key_that_signed_a_leaf_vouch_withdraws_it,
    only_the_vouchs_own_key_withdraws
);

/// The ended keys a committer has yet to cite: listed with the ids to name; a
/// draft naming them reads the vouch as ended; a Commit without the device that
/// names them stands, and then nothing is left to cite. A removal that did not
/// land is not listed.
async fn ended_keys_are_listed(dsn: &str) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];
    let chat = MlsGroup::Chat { gen: 0 };
    let vp = vouch(&w, l(0x71), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let me = w.p.pen.iss.clone();

    // ---- a device that revoked itself
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen = Pen {
        kid: dev.pen.kid,
        iss: me.clone(),
    };
    let md = make_vouch(
        &dev,
        &pen,
        &[&w.p.engine],
        &[],
        l(0x72),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(md.creds.clone());
    let t0 = commit_naming(&w, &[add], 5_810).await;
    let state = |trees: Vec<(RowId, Vec<String>)>, vouches: Vec<RowId>| MlsState {
        trees: trees.into_iter().collect(),
        vouches: vouches.into_iter().collect(),
    };
    let st = state(
        vec![(t0, vec![me.clone(), dev.pen.iss.clone()])],
        vec![vp, md.id],
    );
    let e = &w.p.engine;
    let none = e
        .mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st))
        .await
        .expect("read");
    assert!(none.is_empty(), "nothing ended yet: {none:?}");
    let rev = end_key(&w.p.engine, &dev, 4_000).await;
    let got = e
        .mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st))
        .await
        .expect("read");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((&got[0].device, got[0].vouch), (&dev.pen.iss, md.id));
    assert_eq!(got[0].cite, vec![rev], "the revocation is what to name");
    let pres = w.pres.borrow().clone();
    let mut parents = vec![t0];
    parents.extend(got[0].cite.iter().copied());
    let ends = e
        .mls_vouch_ends_draft(&w.gid, &parents, 5_900, &pres)
        .await
        .expect("ends");
    assert_eq!(end_of(&ends, md.id), Some(VouchEndHow::KeyEnded));
    let c2 = commit_after(&w, &t0, &got[0].cite, 5_910).await;
    let mut st2 = st.clone();
    st2.trees.insert(c2, vec![me.clone()]);
    assert!(
        e.mls_branch_standing(&w.gid, &[], &c2, Trees::Stated(&st2))
            .await
            .expect("standing"),
        "a Commit without the ended device, naming the revocation, stands"
    );
    assert!(
        e.mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st2))
            .await
            .expect("read")
            .is_empty(),
        "once cited, nothing is left to cite"
    );

    // ---- a device removed by the person's other device
    let r = removal_scene(dsn, &w, 0x73).await;
    let pen_h = Pen {
        kid: r.h.pen.kid,
        iss: me.clone(),
    };
    // Dated after H's add (2_050, completed by b's assent at 2_051): a
    // device speaks for the person from its add on.
    let mh = make_vouch(
        &r.h,
        &pen_h,
        &[&w.p.engine],
        &[],
        l(0x74),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_100),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(mh.creds.clone());
    let t1 = commit_naming(&w, &[r.add_b, r.add_h, r.yes_row], 6_000).await;
    let st3 = state(
        vec![(
            t1,
            vec![me.clone(), r.b.pen.iss.clone(), r.h.pen.iss.clone()],
        )],
        vec![vp, r.vouch, mh.id],
    );
    let got = e
        .mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st3))
        .await
        .expect("read");
    let b_end: Vec<&ciris_persist::ask::mls::KeyEnding> =
        got.iter().filter(|x| x.device == r.b.pen.iss).collect();
    assert_eq!(b_end.len(), 1, "the removed device is listed: {got:?}");
    assert_eq!(b_end[0].vouch, r.vouch);
    assert!(
        !b_end[0].cite.is_empty()
            && b_end[0]
                .cite
                .iter()
                .all(|c| *c == r.ev_row || *c == r.vote_row),
        "the removal and its answer are what to name: {:?}",
        b_end[0].cite
    );
    let pres = w.pres.borrow().clone();
    let mut parents = vec![t1];
    parents.extend(b_end[0].cite.iter().copied());
    let ends = e
        .mls_vouch_ends_draft(&w.gid, &parents, 6_100, &pres)
        .await
        .expect("ends");
    assert_eq!(end_of(&ends, r.vouch), Some(VouchEndHow::KeyEnded));
    let cite = b_end[0].cite.clone();
    let c3 = commit_after(&w, &t1, &cite, 6_110).await;
    let mut st4 = st3.clone();
    st4.trees.insert(c3, vec![me.clone(), r.h.pen.iss.clone()]);
    assert!(
        e.mls_branch_standing(&w.gid, &[], &c3, Trees::Stated(&st4))
            .await
            .expect("standing"),
        "a Commit without the removed device, naming the removal, stands"
    );
    assert!(
        e.mls_uncited_key_endings(&w.gid, &[], chat, Trees::Stated(&st4))
            .await
            .expect("read")
            .iter()
            .all(|x| x.device != r.b.pen.iss),
        "once cited, the removal is no longer listed"
    );
}

both!(
    an_ended_key_is_listed_for_the_committer,
    ended_keys_are_listed
);

/// A room's reading holds only the leaf vouches a held opening places at that
/// room: a vouch for another room, whatever it names, changes no answer and is
/// not waited on; a vouch for this room that names a row not held waits.
async fn vouch_of_another_room(dsn: &str) {
    let w = world(dsn).await;
    let unheld = [0x68u8; 32];
    let read = || {
        w.p.engine
            .mls_commit_head(&w.gid, &[], MlsGroup::Chat { gen: 0 }, Trees::Unstated)
    };
    let before = read().await.expect("the head");
    let other = make_vouch(
        &w.a,
        &w.a.pen,
        &[&w.p.engine],
        &[],
        [0x31; 32],
        &[&w.s.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Roster(&unheld, &[]),
    )
    .await;
    assert_eq!(
        voice_reading(
            w.p.engine.federation_directory().as_ref(),
            &other.creds[0].statement
        )
        .await
        .expect("reading"),
        VoiceReading::Proven,
        "the vouch is proven before the read"
    );
    let after = read()
        .await
        .expect("a vouch of another room is not waited on");
    assert_eq!(after, before);
    make_vouch(
        &w.a,
        &w.a.pen,
        &[&w.p.engine],
        &[],
        [0x32; 32],
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Roster(&unheld, &[]),
    )
    .await;
    assert!(
        read().await.is_err(),
        "a vouch of this room that names a row not held waits"
    );
}

both!(a_vouch_of_another_room_is_not_read, vouch_of_another_room);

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
            further_heads: &[],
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

/// CC 2.7.10: a withdrawal ends a vouch's effect, never its reading. A device
/// withdraws its leaf vouch; the row is still read, and the Kernel decides by
/// the past which Commit it still counts for: a Commit made before the
/// withdrawal still stands, a later one that names the withdrawal and still
/// holds the device's leaf does not.
async fn withdrawn_vouch_scene(dsn: &str, sweep: bool) {
    let w = world(dsn).await;
    let l = |b: u8| [b; 32];
    let me = w.p.pen.iss.clone();
    let vp = vouch(&w, l(0x81), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen = Pen {
        kid: dev.pen.kid,
        iss: me.clone(),
    };
    let md = make_vouch(
        &dev,
        &pen,
        &[&w.p.engine],
        &[],
        l(0x82),
        &[&w.group],
        (500, 500 + 10 * DAY, 2_000),
        RoomVoice::Public,
    )
    .await;
    w.pres.borrow_mut().extend(md.creds.clone());
    let t0 = commit_naming(&w, &[add], 5_810).await;
    let wid = withdraw_signed(&w, &dev, &pen, &md.id, 6_000).await;
    let st = MlsState {
        trees: [(t0, vec![me.clone(), dev.pen.iss.clone()])]
            .into_iter()
            .collect(),
        vouches: [vp, md.id].into_iter().collect(),
    };
    let e = &w.p.engine;
    if sweep {
        // The sweep reads every held withdrawal again and makes the cuts it may.
        // A withdrawn MLS row is kept (CC 2.7.10): the row survives it.
        e.withdrawal_sweep().await.expect("sweep");
        assert!(
            !e.federation_directory()
                .edition2_voices(&md.id)
                .await
                .expect("read")
                .is_empty(),
            "the withdrawn vouch is still held after the sweep"
        );
    }
    assert!(
        e.mls_branch_standing(&w.gid, &[], &t0, Trees::Stated(&st))
            .await
            .expect("standing"),
        "a Commit made before the withdrawal still stands"
    );
    let c2 = commit_after(&w, &t0, &[wid], 6_100).await;
    let mut st2 = st.clone();
    st2.trees.insert(c2, vec![me.clone(), dev.pen.iss.clone()]);
    assert!(
        !e.mls_branch_standing(&w.gid, &[], &c2, Trees::Stated(&st2))
            .await
            .expect("standing"),
        "a Commit that names the withdrawal and still holds the leaf does not stand"
    );
    // the vouch is still read, ended by the withdrawal at the later Commit
    let pres = w.pres.borrow().clone();
    let at = e
        .mls_leaf_vouches(&w.gid, &l(0x82), &c2, &pres)
        .await
        .expect("read");
    assert_eq!(at.len(), 1, "the withdrawn vouch is still a row: {at:?}");
    assert_eq!(at[0].status, VouchStatus::NotLive);
}

async fn a_commit_before_the_withdrawal_still_stands_case(dsn: &str) {
    withdrawn_vouch_scene(dsn, false).await;
}

/// The goal of the sweep (CC 2.7.10, CC 6.1.5): a vouch is withdrawn, the
/// sweep runs, and a Commit made before the withdrawal still stands. Under the
/// Kernel table of 0.7.2 the four MLS families descend `row` on a withdrawal,
/// so the sweep drops the vouch and the Commit stops standing; this test is
/// what notices when the re-vendored `family_model.json` does not say
/// `nothing` for them.
async fn a_commit_before_the_withdrawal_stands_after_the_sweep_case(dsn: &str) {
    withdrawn_vouch_scene(dsn, true).await;
}

both!(
    ends_rows_a_commit_before_the_withdrawal_still_stands,
    a_commit_before_the_withdrawal_still_stands_case
);

mod a_commit_before_the_withdrawal_stands_after_the_sweep {
    use super::*;
    #[tokio::test(flavor = "multi_thread")]
    async fn sqlite() {
        a_commit_before_the_withdrawal_stands_after_the_sweep_case("sqlite::memory:").await;
    }
    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn postgres() {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        a_commit_before_the_withdrawal_stands_after_the_sweep_case(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    }
}
