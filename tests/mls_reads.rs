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
use ciris_persist::ask::mls::{LeafVouchAt, MlsError, VouchStatus};
use ciris_persist::ask::party::Party;
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, CommitFacts, CommitMls, KeyPackageFacts, LeafVouchFacts,
    MlsRoom, VouchPlacement,
};
use ciris_persist::ask::produce::{
    claim_withdraw, consent_row, found_room, further_voice, key_record, occurrence, owner_binding,
    revoke_key, BindingScope, ClaimScope, ConsentStatement, Founder, Founding, GrantPlacement,
    GroupKind, KeyRecord, KeyRevocation, Occurrence, OccurrenceKind, Pen, RoomKeyFacts, RoomVoice,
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

struct Vw {
    p: Person,
    a: Person,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    at: RowId,
}

async fn vouch(
    w: &Vw,
    leaf: [u8; 32],
    from: u64,
    until: u64,
    asserted: u64,
    voice: RoomVoice<'_>,
) -> (Vec<u8>, RowId) {
    let bd = leaf_vouch(
        &w.p.pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&leaf[..], &w.group)],
            valid_from_ms: from,
            valid_until_ms: until,
            placement: VouchPlacement::SelfCollective,
            voice,
            asserted_at_ms: asserted,
        },
    )
    .expect("leaf_vouch draft");
    let signed = w.p.engine.sign_draft(&bd.draft).await.expect("sign vouch");
    let presented = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
    let id = put(&w.p.engine, &presented).await;
    (signed, id)
}

async fn withdraw(w: &Vw, signed: &[u8], at: u64) {
    let wd = claim_withdraw(&w.p.pen, signed, None, at).expect("withdraw draft");
    let st = w.p.engine.sign_draft(&wd).await.expect("sign");
    put(&w.p.engine, &st).await;
}

async fn world(dsn: &str) -> Vw {
    let p = person(dsn, "user").await;
    let a = person(dsn, "user").await;
    let e = &p.engine;
    for x in [&p, &a] {
        e.put_edition2_statement(&x.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&p, &a]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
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
    e.put_edition2_statement(&fp, None).await.expect("fp");
    e.put_edition2_statement(&fa, None).await.expect("fa");
    let group = founded.group.clone();
    let gid = group_id32(&group).expect("group id");
    let room = MlsRoom {
        kind: GroupKind::Community,
        group: &group,
    };
    let kp = key_package(
        &a.pen,
        &KeyPackageFacts {
            room,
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
    let kp_id = put(e, &kp_st).await;
    let c1 = commit(
        &p.pen,
        &CommitFacts {
            room,
            message: b"commit-1",
            head: &head,
            prev: None,
            further_prev: &[],
            spends: &[kp_id.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_000,
        },
    )
    .expect("commit draft");
    let c1_st = p.engine.sign_draft(&c1).await.expect("sign");
    let at = put(e, &c1_st).await;
    Vw {
        p,
        a,
        group,
        gid,
        head,
        at,
    }
}

async fn read(w: &Vw, leaf: [u8; 32]) -> Vec<LeafVouchAt> {
    w.p.engine
        .mls_leaf_vouches(&w.gid, &leaf, &w.at)
        .await
        .expect("mls_leaf_vouches")
}

fn only(v: &[LeafVouchAt], id: RowId, signer: &str, status: VouchStatus, case: &str) {
    assert_eq!(
        v,
        &[LeafVouchAt {
            vouch: id,
            signer: signer.to_owned(),
            status
        }],
        "{case}"
    );
}

async fn vouch_cases(dsn: &str) {
    let w = world(dsn).await;
    let me = w.p.pen.iss.clone();
    let l = |b: u8| [b; 32];
    // a live vouch is found, with its signer; a vouch for another leaf key is
    // not returned.
    let (_, live) = vouch(&w, l(0x11), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x11)).await,
        live,
        &me,
        VouchStatus::Live,
        "live",
    );
    assert!(read(&w, l(0x99)).await.is_empty(), "another leaf key: none");
    // a withdrawn vouch is NotLive (named, not hidden).
    let (s, wd) = vouch(&w, l(0x12), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    withdraw(&w, &s, 3_000).await;
    only(
        &read(&w, l(0x12)).await,
        wd,
        &me,
        VouchStatus::NotLive,
        "withdrawn",
    );
    // a vouch whose term ended before `at` is Lapsed.
    let (_, lap) = vouch(&w, l(0x13), 500, 4_000, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x13)).await,
        lap,
        &me,
        VouchStatus::Lapsed,
        "lapsed",
    );
    // withdrawn, then lapsed: NotLive.
    let (s, wl) = vouch(&w, l(0x14), 500, 4_000, 2_000, RoomVoice::Public).await;
    withdraw(&w, &s, 3_000).await;
    only(
        &read(&w, l(0x14)).await,
        wl,
        &me,
        VouchStatus::NotLive,
        "withdrawn then lapsed",
    );
    // a vouch not yet valid at `at` is NotLive.
    let (_, early) = vouch(&w, l(0x15), 6_000, 6_000 + DAY, 2_000, RoomVoice::Public).await;
    only(
        &read(&w, l(0x15)).await,
        early,
        &me,
        VouchStatus::NotLive,
        "not yet valid",
    );
    // two concurrent vouches of one device are both returned, none picked.
    let (_, c1) = vouch(&w, l(0x16), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let (_, c2) = vouch(&w, l(0x16), 600, 600 + 10 * DAY, 2_100, RoomVoice::Public).await;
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
    // a vouch that names an earlier vouch of the device is its supersession:
    // the earlier is NotLive, the later Live.
    let (_, old) = vouch(&w, l(0x17), 500, 500 + 10 * DAY, 2_000, RoomVoice::Public).await;
    let (_, new) = vouch(
        &w,
        l(0x17),
        600,
        600 + 10 * DAY,
        2_200,
        RoomVoice::Private(&old.0),
    )
    .await;
    let got = read(&w, l(0x17)).await;
    let by = |id: RowId| got.iter().find(|v| v.vouch == id).map(|v| v.status);
    assert_eq!(by(old), Some(VouchStatus::NotLive), "superseded");
    assert_eq!(by(new), Some(VouchStatus::Live), "the superseding vouch");
    // a vouch whose DEVICE KEY is revoked is NotLive though vouches are read
    // as held: Live first (the control), NotLive once the device ends its key.
    let dev = person(dsn, "user").await;
    let add = add_device(&w.p.engine, &w.p, &dev, 700).await;
    let pen = Pen {
        kid: dev.pen.kid,
        iss: w.p.pen.iss.clone(),
    };
    let bd = leaf_vouch(
        &pen,
        &LeafVouchFacts {
            suite: 77,
            rooms: &[(&l(0x18)[..], &w.group)],
            valid_from_ms: 500,
            valid_until_ms: 500 + 10 * DAY,
            placement: VouchPlacement::SelfCollective,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_000,
        },
    )
    .expect("device vouch draft");
    let signed = dev
        .engine
        .sign_draft(&bd.draft)
        .await
        .expect("device signs");
    let presented = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
    let dv = put(&w.p.engine, &presented).await;
    // `at` here is a row whose past holds the device's seating (it names the
    // add as its roster head), as a Commit signed by a device would.
    let c2 = commit(
        &w.p.pen,
        &CommitFacts {
            room: MlsRoom {
                kind: GroupKind::Community,
                group: &w.group,
            },
            message: b"commit-2",
            head: &w.head,
            prev: None,
            further_prev: &[],
            spends: &[add.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_600,
        },
    )
    .expect("commit draft");
    let c2_st = w.p.engine.sign_draft(&c2).await.expect("sign");
    let at2 = put(&w.p.engine, &c2_st).await;
    let leaf = l(0x18);
    let read2 = || w.p.engine.mls_leaf_vouches(&w.gid, &leaf, &at2);
    only(
        &read2().await.expect("read"),
        dv,
        &dev.pen.iss,
        VouchStatus::Live,
        "device vouch, live",
    );
    let rev = end_key(&w.p.engine, &dev, 4_000).await;
    // (i) a row whose past holds the revocation: NotLive.
    let c3 = commit(
        &w.p.pen,
        &CommitFacts {
            room: MlsRoom {
                kind: GroupKind::Community,
                group: &w.group,
            },
            message: b"commit-3",
            head: &w.head,
            prev: None,
            further_prev: &[],
            spends: &[add.0, rev.0],
            follows: &[],
            mls: CommitMls { gen: 0, suite: 77 },
            call: None,
            tree: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 5_700,
        },
    )
    .expect("commit draft");
    let c3_st = w.p.engine.sign_draft(&c3).await.expect("sign");
    let at3 = put(&w.p.engine, &c3_st).await;
    only(
        &w.p.engine
            .mls_leaf_vouches(&w.gid, &leaf, &at3)
            .await
            .expect("read"),
        dv,
        &dev.pen.iss,
        VouchStatus::NotLive,
        "device revocation in at's past",
    );
    assert!(matches!(
        w.p.engine
            .mls_leaf_vouches(&w.gid, &l(0x11), &RowId([0x9d; 32]))
            .await,
        Err(MlsError::Waiting(_))
    ));
    let _ = &w.a;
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
