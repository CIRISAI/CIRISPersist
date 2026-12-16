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
use ciris_persist::ask::withdrawals::{withdrawals_naming, withdrawn_held, withdrawn_over};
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
    /// The key records the world holds (the store's and the persons').
    records: Vec<RowId>,
}

async fn world(dsn: &str) -> World {
    let na = person(dsn, "node").await;
    let v = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let u = person(dsn, "user").await;
    let store = na.engine.clone();
    let mut records = Vec::new();
    for st in [&na.record, &v.record, &u.record] {
        records.push(put(&store, st).await);
    }
    let v_head = RowId::of_statement(&v.record).unwrap();
    let r = put(&store, &device_record(&d, &v).await).await;
    records.push(r);
    let occ = occurrence_of(&store, &v, &d, 2_000, v_head, &[r]).await;
    World {
        store,
        v,
        d,
        u,
        occ,
        records,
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
        .unwrap_or_else(|e| panic!("panicked-detail the read failed: {e}"));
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

/// A withdrawal of V's grant by a person the grant does not name, with a past
/// that is not held, makes nothing wait: only the author, the keys that signed
/// the grant and the subjects it names can.
async fn a_strangers_withdrawal_with_unheld_past_makes_nothing_wait(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let (t, _, _) = withdrawal_by_d(&w, &dref(&w.d), Some(w.occ.0)).await;
    let held = dir.edition2_voices(&t.id).await.expect("read");
    let x = person(dsn, "user").await;
    put(&w.store, &x.record).await;
    let before = withdrawals_naming(dir.as_ref(), &t.id).await.expect("read");
    let wd = claim_withdraw(&x.pen, &held[0], Some(&[0x5a; 32]), 6_000).expect("draft");
    let st = x.engine.sign_draft(&wd).await.expect("sign");
    put(&w.store, &st).await;
    let after = withdrawals_naming(dir.as_ref(), &t.id).await.expect("read");
    assert_eq!(
        after.len(),
        before.len() + 1,
        "panicked-detail the stranger's withdrawal is read"
    );
    let wid = RowId::of_statement(&st).expect("row id");
    let read = after.iter().find(|r| r.id == wid).expect("the row is read");
    assert!(
        read.names.contains(&RowId([0x5a; 32])),
        "panicked-detail the row names the unheld one: {:?}",
        read.names
    );
    let got = withdrawn_held(dir.as_ref(), &t).await.expect("read");
    assert!(
        matches!(got, Ok(None)),
        "panicked-detail a stranger's unheld past makes nothing wait: {got:?}"
    );
}

/// V's grant signed on `first` and withdrawn on `second`, each signing as V
/// with V's device seated in its past. With `gap` the withdrawal's `refs.head`
/// is a row that is not held. The store's own answer for the grant is returned.
async fn withdrawn_on_another_device(
    w: &World,
    (first, second): (&Person, &Person),
    gap: Option<[u8; 32]>,
) -> ciris_persist::ask::withdrawals::Withdrawn {
    let as_v = |p: &Person| Pen {
        kid: p.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let delegate = w.u.pen.iss.clone();
    let grant = device_grant(
        &as_v(first),
        &DeviceGrant {
            delegate: &delegate,
            scope: &["message_io"],
            purpose: Some("seated voice witness"),
            valid_from_ms: None,
            valid_until_ms: 4_000_000_000_000,
            at: BindingScope::SelfScope,
            head: Some(&w.occ.0),
            asserted_at_ms: 4_000,
        },
    )
    .expect("grant draft");
    let st = first.engine.sign_draft(&grant).await.expect("sign grant");
    let id = put(&w.store, &st).await;
    let dir = w.store.federation_directory();
    let Loaded::Row(t) = load_row(dir.as_ref(), &id).await.expect("read") else {
        panic!("panicked-detail the grant is presented");
    };
    assert_eq!(t.signer, dref(first), "panicked-detail the first device's");
    let stands = withdrawn_held(dir.as_ref(), &t).await.expect("read");
    assert!(
        matches!(stands, Ok(None)),
        "panicked-detail the grant stands before: {stands:?}"
    );
    let head = gap.unwrap_or(w.occ.0);
    let wd = claim_withdraw(&as_v(second), &st, Some(&head), 5_000).expect("withdraw draft");
    let wst = second.engine.sign_draft(&wd).await.expect("sign");
    put(&w.store, &wst).await;
    withdrawn_held(dir.as_ref(), &t).await.expect("read")
}

/// A person's withdrawal on one device of a grant signed on another counts,
/// in both directions; with a past that is not held it waits, naming the row.
async fn a_person_withdraws_on_another_device(dsn: &str) {
    let unheld = [0x5a; 32];
    for reversed in [false, true] {
        for gap in [None, Some(unheld)] {
            let w = world(dsn).await;
            let pair = if reversed { (&w.d, &w.v) } else { (&w.v, &w.d) };
            let got = withdrawn_on_another_device(&w, pair, gap).await;
            let label = format!("device signed first: {reversed}, gap: {}", gap.is_some());
            if gap.is_some() {
                assert!(
                    matches!(got, Err(ref wait) if wait.0 == RowId(unheld)),
                    "panicked-detail {label}: it waits on the missing row: {got:?}"
                );
            } else {
                assert!(
                    matches!(got, Ok(Some(_))),
                    "panicked-detail {label}: it counts: {got:?}"
                );
            }
        }
    }
}

/// A key that is no key of V signs a withdrawal as V: the row loads as
/// unproven, is no withdrawal of the grant, and makes nothing wait.
async fn a_key_that_is_not_the_authors_is_no_author(dsn: &str) {
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let (t, _, _) = withdrawal_by_d(&w, &dref(&w.d), Some(w.occ.0)).await;
    let before = withdrawals_naming(dir.as_ref(), &t.id).await.expect("read");
    let held = dir.edition2_voices(&t.id).await.expect("read");
    let pen = Pen {
        kid: w.u.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let wd = claim_withdraw(&pen, &held[0], Some(&[0x5a; 32]), 6_000).expect("draft");
    let st = w.u.engine.sign_draft(&wd).await.expect("sign");
    let id = put(&w.store, &st).await;
    let loaded = load_row(dir.as_ref(), &id).await.expect("read");
    assert!(
        matches!(loaded, Loaded::Unproven { .. }),
        "panicked-detail the row is unproven: {loaded:?}"
    );
    let after = withdrawals_naming(dir.as_ref(), &t.id).await.expect("read");
    assert_eq!(after.len(), before.len(), "panicked-detail it is not named");
    let got = withdrawn_held(dir.as_ref(), &t).await.expect("read");
    assert!(
        matches!(got, Ok(None)),
        "panicked-detail the grant stands and nothing waits: {got:?}"
    );
}

/// A row with an ERASURE RECORD stands in by id at ANY depth of the
/// withdrawal's past: the target T names E (its `refs.head`), E is dropped with
/// a purge tombstone and a kept stub, and the withdrawal of T by the seated key
/// still counts. (E is two steps from the withdrawal: W names T, T names E.)
async fn withdrawal_with_an_erased_row_two_deep(dsn: &str) {
    use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let grant = |head: Option<&[u8; 32]>, at: u64| {
        device_grant(
            &w.v.pen,
            &DeviceGrant {
                delegate: &w.u.pen.iss,
                scope: &["message_io"],
                purpose: Some("erased deep witness"),
                valid_from_ms: None,
                valid_until_ms: 4_000_000_000_000,
                at: BindingScope::SelfScope,
                head,
                asserted_at_ms: at,
            },
        )
        .expect("grant draft")
    };
    let e_st = w.v.engine.sign_draft(&grant(None, 3_800)).await.expect("E");
    let e_id = put(&w.store, &e_st).await;
    let t_st =
        w.v.engine
            .sign_draft(&grant(Some(&e_id.0), 3_900))
            .await
            .expect("T");
    let tid = put(&w.store, &t_st).await;
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let wd = claim_withdraw(&pen, &t_st, Some(&w.occ.0), 5_000).expect("withdraw draft");
    let wst = w.d.engine.sign_draft(&wd).await.expect("sign withdrawal");
    let wid = put(&w.store, &wst).await;
    let load = |id: RowId| {
        let dir = dir.clone();
        async move {
            match load_row(dir.as_ref(), &id).await.expect("load") {
                Loaded::Row(r) => *r,
                other => panic!("panicked-detail presented: {other:?}"),
            }
        }
    };
    let (t, r) = (load(tid).await, load(wid).await);
    // E is erased: a tombstone, then the whole row dropped under a kept stub.
    let hex_e = e_id.hex();
    let now = chrono::Utc::now();
    let notice = "ab".repeat(32);
    let exec = PurgeExecution {
        notice_id: notice.clone(),
        selection_digest: "cd".repeat(32),
        claimant_key_id: w.v.pen.iss.clone(),
        legal_basis: "steward_purge".into(),
        record_count: 1,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: w.v.pen.iss.clone(),
        origin: "local".into(),
        executed_at: now,
        admitted_at: now,
        finalized_at: None,
    };
    let tomb = PurgeTombstone {
        notice_id: notice.clone(),
        ordinal: 0,
        plane: PurgePlane::Attestation,
        record_ref: hex_e.clone(),
        derived_from: None,
    };
    dir.purge_put_execution(&exec, &[tomb])
        .await
        .expect("tombstone");
    // No stub is kept: the row reads as never held, and only its erasure
    // record (the tombstone) says it is gone.
    let dropped = dir
        .purge_drop_tombstoned_row(&e_id.0, "attestation", &hex_e, &notice, None)
        .await
        .expect("drop");
    assert!(dropped > 0, "panicked-detail E is dropped");
    let got = withdrawn_over(dir.as_ref(), &t, std::slice::from_ref(&r))
        .await
        .unwrap_or_else(|e| panic!("panicked-detail the read failed: {e}"));
    assert!(
        matches!(got, Ok(Some(_))),
        "panicked-detail an erased row two deep stands in: {got:?}"
    );
}

/// A key seated under V that accepts a root signs the edge as V (its head the
/// seat's own row, so the seat is in the edge's past): the node reader of that
/// key holds the acknowledgement, though the edge's author is V and not the
/// key.
async fn bound_key_reads_its_own_acceptance(dsn: &str) {
    use ciris_persist::ask::accord_root::node_reader;
    use ciris_persist::ask::produce::accept_root;
    let w = world(dsn).await;
    let dir = w.store.federation_directory();
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 120_000;
    let pen = Pen {
        kid: w.d.pen.kid,
        iss: w.v.pen.iss.clone(),
    };
    let acc = accept_root(
        &pen,
        "root-family-key",
        Some(&w.occ.0),
        &[],
        at,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let st = w.d.engine.sign_draft(&acc).await.expect("D signs");
    put(&w.store, &st).await;
    let got = node_reader(dir.as_ref(), &dref(&w.d))
        .await
        .expect("reader")
        .map_or(0, |r| r.acks.len());
    assert_eq!(
        got, 1,
        "panicked-detail the bound key's own acceptance is in its reader"
    );
}

/// Through the real producer: a seated key's `Engine::accept_root`, and a
/// withdrawal of it signed with `signer_pen`, cite the roster row that seats
/// the key, so each reads `SpeaksFor(V)` over its own causal past.
async fn produced_rows_speak_for_the_identity(dsn: &str) {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::accept_root_withdraw;
    let w = world(dsn).await;
    let sdir = w.store.federation_directory();
    // D's own engine holds what the world holds: the records and the seat.
    for id in w.records.iter().chain(std::iter::once(&w.occ)) {
        for st in sdir.edition2_voices(id).await.expect("voices") {
            put(&w.d.engine, &st).await;
        }
    }
    let acc =
        w.d.engine
            .accept_root("root-family-key")
            .await
            .expect("accept_root");
    let row = RowId(
        hex::decode(&acc.row_id)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    );
    let ddir = w.d.engine.federation_directory();
    let kid = dref(&w.d);
    let got = statement_voice_at(ddir.as_ref(), &row, &kid, &w.v.pen.iss, false)
        .await
        .expect("answer");
    assert_eq!(
        got,
        Voice::SpeaksFor(w.v.pen.iss.clone()),
        "panicked-detail the produced acceptance"
    );
    // The withdrawal of it, as the producer's pen signs.
    let live = live_acceptances(ddir.as_ref(), &w.v.pen.iss)
        .await
        .expect("live");
    assert_eq!(live.len(), 1, "panicked-detail the acceptance is live");
    let (dk, di) = signer_pen(ddir.as_ref(), &w.d.signer, false)
        .await
        .expect("pen");
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() + 1_000;
    let wd = accept_root_withdraw(&Pen { kid: dk, iss: di }, &live[0].statement, at)
        .expect("withdraw draft");
    let wst = w.d.engine.sign_draft(&wd).await.expect("D signs");
    let wid = put(&w.d.engine, &wst).await;
    let got = statement_voice_at(ddir.as_ref(), &wid, &kid, &w.v.pen.iss, false)
        .await
        .expect("answer");
    assert_eq!(
        got,
        Voice::SpeaksFor(w.v.pen.iss.clone()),
        "panicked-detail the withdrawal of it"
    );
}

/// The `iss` a statement was signed under (its protected claims, -- 1).
fn iss_of_statement(bytes: &[u8]) -> String {
    use ciris_verify_core::cde::{decode, Value};
    let Value::Tag(18, inner) = decode(bytes).expect("cose") else {
        panic!("panicked-detail not a COSE_Sign1");
    };
    let parts = inner.as_array().expect("parts");
    let protected = decode(parts[0].as_bytes().expect("protected")).expect("protected map");
    protected
        .get_int(15)
        .and_then(|c| c.get_int(1))
        .and_then(Value::as_text)
        .expect("iss")
        .to_owned()
}

/// A further voice on a HELD row: the key signs as its identity only where the
/// seating is in the held row's past (the occurrence that seats it), and under
/// its own reference where it is not (V's key record, whose past has no seat).
async fn held_row_voice_by_seating(dsn: &str) {
    let w = world(dsn).await;
    let sdir = w.store.federation_directory();
    let mut all: Vec<RowId> = w.records.clone();
    all.push(w.occ);
    for id in &all {
        for st in sdir.edition2_voices(id).await.expect("voices") {
            put(&w.d.engine, &st).await;
        }
    }
    let ddir = w.d.engine.federation_directory();
    let kid = dref(&w.d);
    // The statements a voice adds to `row`, as the `iss` each was signed under.
    let added = |row: RowId, before: Vec<Vec<u8>>, after: Vec<Vec<u8>>| {
        let _ = row;
        after
            .iter()
            .filter(|st| !before.contains(st))
            .map(|st| iss_of_statement(st))
            .collect::<Vec<_>>()
    };
    // The seating is in the occurrence's own past: signs as V.
    let before = ddir.edition2_voices(&w.occ).await.expect("voices");
    let seated = w.d.engine.voice_held_row(&w.occ.hex(), None).await;
    let after = ddir.edition2_voices(&w.occ).await.expect("voices");
    let seated_isses = added(w.occ, before, after);
    assert!(
        seated.is_ok() && seated_isses == vec![w.v.pen.iss.clone()],
        "panicked-detail seated case: {seated:?} {seated_isses:?}"
    );
    // V's key record has no seat in its past: the key's own reference.
    let v_rec = RowId::of_statement(&w.v.record).unwrap();
    let before = ddir.edition2_voices(&v_rec).await.expect("voices");
    let unseated = w.d.engine.voice_held_row(&v_rec.hex(), None).await;
    let after = ddir.edition2_voices(&v_rec).await.expect("voices");
    let unseated_isses = added(v_rec, before, after);
    assert!(
        unseated.is_ok() && unseated_isses == vec![kid.clone()],
        "panicked-detail unseated case: {unseated:?} {unseated_isses:?}"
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
both!(
    withdrawal_on_another_device,
    a_person_withdraws_on_another_device
);
both!(
    withdrawal_by_a_key_not_the_authors,
    a_key_that_is_not_the_authors_is_no_author
);
both!(
    strangers_withdrawal_waits_for_nothing,
    a_strangers_withdrawal_with_unheld_past_makes_nothing_wait
);
both!(
    withdrawal_erased_deep,
    withdrawal_with_an_erased_row_two_deep
);
both!(bound_acceptance_read, bound_key_reads_its_own_acceptance);
both!(produced_speak_for, produced_rows_speak_for_the_identity);
both!(held_row_voice, held_row_voice_by_seating);
