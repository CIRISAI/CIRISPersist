//! v62.8 -- the key lane admits an occurrence only from its own identity.
//!
//! A held `identity:occurrence` row whose author is not the identity it names
//! is no row of that identity's roster. Whatever such a row cites, the seat
//! readings about the identity it names answer as they did before it was
//! held. Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, key_record, occurrence,
    propose_member, BindingScope, Change, Founder, Founding, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::seats::{
    devices_of, group_id32, occurrence_concluded, person_keys, person_of_key, room_member,
    rooms_of, roster_heads, wrap_set, wrap_set_to, Member,
};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, with_member, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::edition2::store::HeldObject;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::identity_ref_thumbprint;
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
    }
}

fn shown<T: std::fmt::Debug>(r: Result<T, ciris_persist::ask::seats::AskError>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e:?}"),
    }
}

fn member_word(r: Result<Member, ciris_persist::ask::seats::AskError>) -> String {
    match r {
        Ok(Member::Member { identity, .. }) => format!("member {identity}"),
        Ok(Member::NotMember) => "not a member".to_owned(),
        Ok(Member::Waiting { lacks }) => format!("waiting on {} rows", lacks.len()),
        Err(e) => format!("err {e:?}"),
    }
}

/// Every reading about V, by content: the same strings before and after a
/// stranger's row is held.
async fn readings(w: &World) -> Vec<(&'static str, String)> {
    let dir = w.store.federation_directory();
    let dir = dir.as_ref();
    let v = &w.v.pen.iss;
    let group = group_id32(&w.group).expect("a group id");
    let tp = |p: &Person| identity_ref_thumbprint(&p.pen.iss).expect("thumbprint");
    let mut out = Vec::new();
    out.push((
        "devices_of",
        shown(
            devices_of(dir, v, false, ciris_persist::ask::seats::Reader::Everyone)
                .await
                .map(|ds| {
                    ds.into_iter()
                        .map(|d| (d.key, d.live))
                        .collect::<std::collections::BTreeSet<_>>()
                }),
        ),
    ));
    out.push(("person_keys", shown(person_keys(dir, v).await)));
    out.push((
        "person_of_key d1",
        shown(
            person_of_key(
                dir,
                &w.d1.pen.iss,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await,
        ),
    ));
    out.push((
        "occurrence_concluded 1",
        shown(occurrence_concluded(dir, &w.occ1).await),
    ));
    out.push((
        "occurrence_concluded 2",
        shown(occurrence_concluded(dir, &w.occ2).await),
    ));
    out.push((
        "room_member V's room key",
        member_word(
            room_member(
                dir,
                &group,
                tp(&w.ra),
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await,
        ),
    ));
    out.push((
        "room_member W's room key",
        member_word(
            room_member(
                dir,
                &group,
                tp(&w.rb),
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await,
        ),
    ));
    out.push(("wrap_set", shown(wrap_set(dir, &group).await)));
    out.push(("wrap_set_to", shown(wrap_set_to(dir, &group).await)));
    out.push(("roster_heads", shown(roster_heads(dir, &group).await)));
    out.push((
        "rooms_of V",
        shown(
            rooms_of(dir, v)
                .await
                .map(|r| (r.rooms.len(), r.undecided.len())),
        ),
    ));
    out
}

fn differ(before: &[(&'static str, String)], after: &[(&'static str, String)]) -> Vec<String> {
    before
        .iter()
        .zip(after)
        .filter(|(b, a)| b.1 != a.1)
        .map(|(b, a)| format!("{}: was {} now {}", b.0, b.1, a.1))
        .collect()
}

fn same_as_before(
    label: &str,
    before: &[(&'static str, String)],
    after: &[(&'static str, String)],
) {
    let d = differ(before, after);
    assert!(d.is_empty(), "{label}: readings moved:\n{}", d.join("\n"));
}

/// The stranger's statement: an occurrence row signed by `by`, whose payload
/// `author` is `author`, whose header `iss` is `iss`, naming `identity` as the
/// identity, `occ_key` as the occurrence key, at `sub`, citing `cite`. The
/// producer refuses an author that is not the identity, so it drafts the
/// signer's own row and the named members are replaced.
async fn shaped(
    w: &World,
    by: &Person,
    (author, iss): (&str, &str),
    (identity, occ_key, sub): (&str, &str, &str),
    cite: RowId,
) -> Vec<u8> {
    let own = occurrence(
        &by.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &by.pen.iss,
            occurrence_key_id: &w.someone.pen.iss,
            device_class: "phone",
            asserted_at_ms: 3_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &RowId::of_statement(&by.record).unwrap().0,
            further_heads: &[],
            cites: &[cite.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let mut p = cde::decode(&own.payload).expect("payload");
    for (m, v) in [
        ("identity_key_id", identity),
        ("occurrence_key_id", occ_key),
        ("author", author),
    ] {
        p = with_member(p, m, Value::Text(v.to_owned())).expect("member");
    }
    let d =
        draft_row(&by.pen.kid, iss, sub, "scores", OCCURRENCE_FAMILY, &p).expect("forged draft");
    by.engine.sign_draft(&d).await.expect("signs")
}

/// Shape (i): author, iss and signer are the stranger's own.
async fn foreign_occurrence(
    w: &World,
    by: &Person,
    identity: &str,
    occ_key: &str,
    sub: &str,
    cite: RowId,
) -> Vec<u8> {
    shaped(
        w,
        by,
        (&by.pen.iss, &by.pen.iss),
        (identity, occ_key, sub),
        cite,
    )
    .await
}

/// The lane of V's keys holds V's own occurrences and not the stranger's row.
async fn outside_the_lane(w: &World, row: &RowId) {
    let dir = w.store.federation_directory();
    let lane = ciris_persist::ask::rows::key_lane(dir.as_ref(), std::slice::from_ref(&w.v.pen.iss))
        .await
        .expect("the lane");
    assert!(lane.contains(&w.occ1), "V's own occurrence is in its lane");
    assert!(
        !lane.contains(row),
        "a row authored by another key is not in the identity's lane"
    );
}

async fn hold_foreign(w: &World, st: &[u8]) {
    match w.store.put_edition2_statement(st, None).await {
        Ok(out) => println!("held: {out:?}"),
        Err(e) => println!("the door refused it: {e:?}"),
    }
}

fn unheld() -> RowId {
    RowId(fresh())
}

/// A held OBJECT (a bundle-shaped voice) the store holds under `id`.
async fn hold_object(w: &World, id: RowId) {
    let protected = cde::encode(&Value::Map(vec![(
        Value::Uint(16),
        Value::Text("ceg-genesis-bundle/2".to_owned()),
    )]));
    let payload = cde::encode(&Value::Map(vec![(
        Value::Text("refs".into()),
        Value::Map(vec![]),
    )]));
    let stmt = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(vec![0; 64]),
        ])),
    ));
    let dir = w.store.federation_directory();
    dir.put_edition2_object(&HeldObject {
        object_id: id,
        statement_id: fresh(),
        typ: "ceg-genesis-bundle/2".to_owned(),
        kid: fresh(),
        iss: "bundle-author".to_owned(),
        bytes: stmt,
    })
    .await
    .expect("held object");
}

// ---------------------------------------------------------------------------

async fn a_baseline(dsn: &str) {
    let w = world(dsn).await;
    let r = readings(&w).await;
    let get = |n: &str| r.iter().find(|x| x.0 == n).unwrap().1.clone();
    let devices = get("devices_of");
    assert!(devices.starts_with("ok "), "{devices}");
    assert!(devices.contains(&w.d1.pen.iss), "{devices}");
    assert!(devices.contains(&w.d2.pen.iss), "{devices}");
    let keys = get("person_keys");
    assert!(
        keys.contains(&w.d1.pen.iss) && keys.contains(&w.d2.pen.iss),
        "{keys}"
    );
    assert_eq!(get("occurrence_concluded 1"), "ok true");
    assert_eq!(get("occurrence_concluded 2"), "ok true");
    assert!(
        get("room_member V's room key").starts_with("member "),
        "{r:?}"
    );
    assert!(
        get("room_member W's room key").starts_with("member "),
        "{r:?}"
    );
}

/// A stranger's own row naming V, citing a row nobody holds.
async fn foreign_row_citing_an_unheld_id(dsn: &str) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    let st = foreign_occurrence(
        &w,
        &w.stranger,
        &w.v.pen.iss,
        &w.someone.pen.iss,
        &w.someone.pen.iss,
        unheld(),
    )
    .await;
    hold_foreign(&w, &st).await;
    outside_the_lane(&w, &RowId::of_statement(&st).unwrap()).await;
    same_as_before("an unheld cite", &before, &readings(&w).await);
}

/// The same, citing a held object.
async fn foreign_row_citing_a_held_object(dsn: &str) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    let obj = unheld();
    hold_object(&w, obj).await;
    let st = foreign_occurrence(
        &w,
        &w.stranger,
        &w.v.pen.iss,
        &w.someone.pen.iss,
        &w.someone.pen.iss,
        obj,
    )
    .await;
    hold_foreign(&w, &st).await;
    same_as_before("a held object cite", &before, &readings(&w).await);
}

/// The same, naming one of V's real device keys as the occurrence key.
async fn foreign_row_naming_a_real_device(dsn: &str) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    let st = foreign_occurrence(
        &w,
        &w.stranger,
        &w.v.pen.iss,
        &w.d1.pen.iss,
        &w.d1.pen.iss,
        unheld(),
    )
    .await;
    hold_foreign(&w, &st).await;
    outside_the_lane(&w, &RowId::of_statement(&st).unwrap()).await;
    same_as_before("a real device key", &before, &readings(&w).await);
}

/// The same, with V as the row's `sub`.
async fn foreign_row_with_v_as_sub(dsn: &str) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    let st = foreign_occurrence(
        &w,
        &w.stranger,
        &w.v.pen.iss,
        &w.someone.pen.iss,
        &w.v.pen.iss,
        unheld(),
    )
    .await;
    hold_foreign(&w, &st).await;
    outside_the_lane(&w, &RowId::of_statement(&st).unwrap()).await;
    same_as_before("V as sub", &before, &readings(&w).await);
}

/// A stranger's row of its OWN identity that names V's device key (and V's
/// own key) as the occurrence key, citing a row nobody holds: authored by the
/// identity it names, so it is in the lane, and it waits alone.
async fn a_strangers_own_row_naming_vs_keys_waits_alone(dsn: &str) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    for key in [w.d1.pen.iss.clone(), w.v.pen.iss.clone()] {
        let st =
            foreign_occurrence(&w, &w.stranger, &w.stranger.pen.iss, &key, &key, unheld()).await;
        hold_foreign(&w, &st).await;
        same_as_before(
            "a stranger's own row naming V's key",
            &before,
            &readings(&w).await,
        );
    }
    // And citing a held object.
    let obj = unheld();
    hold_object(&w, obj).await;
    let st = foreign_occurrence(
        &w,
        &w.stranger,
        &w.stranger.pen.iss,
        &w.d2.pen.iss,
        &w.d2.pen.iss,
        obj,
    )
    .await;
    hold_foreign(&w, &st).await;
    same_as_before(
        "a stranger's own row citing an object",
        &before,
        &readings(&w).await,
    );
}

/// The forged shapes of an occurrence naming `identity`, each citing an
/// unheld row; each leaves `identity`'s readings as they were.
async fn forged_shapes_leave_the_readings(dsn: &str, room_key: bool) {
    let w = world(dsn).await;
    let before = readings(&w).await;
    let target = if room_key {
        w.ra.pen.iss.clone()
    } else {
        w.v.pen.iss.clone()
    };
    let (s, v, other) = (&w.stranger, &target, &w.someone.pen.iss);
    let shapes: Vec<(&str, Vec<u8>)> = vec![
        // (ii) author claims the identity; iss and signer are S.
        (
            "ii",
            shaped(&w, s, (v, &s.pen.iss), (v, other, other), unheld()).await,
        ),
        // (iii) author and iss claim the identity; the signing key is S's.
        (
            "iii",
            shaped(&w, s, (v, v), (v, other, other), unheld()).await,
        ),
        // (iv) a device voice alone: iss = occurrence key = sub = a key S holds.
        (
            "iv",
            shaped(
                &w,
                &w.someone,
                (v, &w.someone.pen.iss),
                (v, other, other),
                unheld(),
            )
            .await,
        ),
        // (i) with the named key as the occurrence key and as sub.
        ("i-occ", foreign_occurrence(&w, s, v, v, v, unheld()).await),
    ];
    let mut moved = Vec::new();
    for (name, st) in shapes {
        print!("shape {name}: ");
        hold_foreign(&w, &st).await;
        let d = differ(&before, &readings(&w).await);
        if !d.is_empty() {
            moved.push(format!("shape {name}: {}", d.join("; ")));
        }
    }
    assert!(moved.is_empty(), "readings moved:\n{}", moved.join("\n"));
}

/// A stranger's key revocation and eviction naming V's device, each naming an
/// unheld row.
async fn a_strangers_end_naming_a_device(dsn: &str, revoke: bool) {
    use ciris_persist::ask::produce::{
        evict_device, revoke_key, Eviction, GrantPlacement, KeyRevocation,
    };
    let w = world(dsn).await;
    let before = readings(&w).await;
    let s = &w.stranger;
    let mut moved = Vec::new();
    if revoke {
        let rev = revoke_key(
            &s.pen,
            &KeyRevocation {
                revoked_key: &w.d1.pen.iss,
                revoked_after_ms: Some(5_000),
                placement: GrantPlacement::SelfScope,
                cites: &[],
                trusted_through: &[unheld().0],
                asserted_at_ms: 5_000,
            },
        )
        .expect("revocation");
        let st = s.engine.sign_draft(&rev).await.expect("signs");
        let rev_out = w.store.put_edition2_statement(&st, None).await;
        println!("revocation held: {rev_out:?}");
        let d = differ(&before, &readings(&w).await);
        if !d.is_empty() {
            moved.push(format!("key revocation: {}", d.join("; ")));
        }
    } else {
        let ev = evict_device(
            &s.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.v.pen.iss,
                occurrence_key_id: &w.d1.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 5_000,
                effective_at_ms: 5_000,
                head: &w.v_head.0,
                further_heads: &[],
                cites: &[unheld().0],
                trusted_through: &[],
                asserted_at_ms: 5_000,
            },
        )
        .expect("eviction");
        let st = s.engine.sign_draft(&ev).await.expect("signs");
        let ev_out = w.store.put_edition2_statement(&st, None).await;
        println!("eviction held: {ev_out:?}");
        let d = differ(&before, &readings(&w).await);
        if !d.is_empty() {
            moved.push(format!("eviction: {}", d.join("; ")));
        }
    }
    assert!(moved.is_empty(), "readings moved:\n{}", moved.join("\n"));
}

/// An INSIDER's end naming an unheld row still waits the whole reading: V's
/// own revocation of its device.
async fn an_insiders_end_still_waits(dsn: &str) {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let w = world(dsn).await;
    let missing = unheld();
    let rev = revoke_key(
        &w.v.pen,
        &KeyRevocation {
            revoked_key: &w.d2.pen.iss,
            revoked_after_ms: Some(5_000),
            placement: GrantPlacement::SelfScope,
            cites: &[],
            trusted_through: &[missing.0],
            asserted_at_ms: 5_000,
        },
    )
    .expect("revocation");
    let st = w.v.engine.sign_draft(&rev).await.expect("signs");
    let out = w.store.put_edition2_statement(&st, None).await;
    println!("insider revocation held: {out:?}");
    let dir = w.store.federation_directory();
    let r = person_keys(dir.as_ref(), &w.v.pen.iss).await;
    assert!(r.is_ok(), "the list answers: {r:?}");
    let read = ciris_persist::ask::seats::person_keys_read(dir.as_ref(), &w.v.pen.iss)
        .await
        .expect("the list reads");
    assert!(
        read.left_out.iter().any(|l| l.lacks.contains(&missing)),
        "the end is reported with the row it lacks: {:?}",
        read.left_out
    );
}

/// The identity voice arriving AFTER the device's own voice: the row forms.
async fn voices_in_either_order(dsn: &str) {
    let w = world(dsn).await;
    let d3 = person(dsn, "user").await;
    put(&w.store, &device_record(&d3, &w.v).await).await;
    let occ = occurrence(
        &w.v.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.v.pen.iss,
            occurrence_key_id: &d3.pen.iss,
            device_class: "phone",
            asserted_at_ms: 4_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.v_head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("draft");
    let by_v = w.v.engine.sign_draft(&occ).await.expect("signs");
    let by_d = d3
        .engine
        .sign_draft(&further_voice(&by_v, &d3.pen).expect("voice"))
        .await
        .expect("signs");
    let dir = w.store.federation_directory();
    let dir = dir.as_ref();
    put(&w.store, &by_d).await;
    let alone = shown(person_keys(dir, &w.v.pen.iss).await);
    assert!(
        !alone.contains(&d3.pen.iss),
        "the device's voice alone never counts: {alone}"
    );
    put(&w.store, &by_v).await;
    let both = shown(person_keys(dir, &w.v.pen.iss).await);
    assert!(
        both.contains(&d3.pen.iss),
        "the row forms when the identity's voice lands: {both}"
    );
}

async fn forged_person_shapes(dsn: &str) {
    forged_shapes_leave_the_readings(dsn, false).await;
}

async fn forged_room_key_shapes(dsn: &str) {
    forged_shapes_leave_the_readings(dsn, true).await;
}

/// V's own occurrence for a new device D3 citing D3's record, not yet held:
/// the occurrence is in V's own voice, so V's roster reading WAITS on the
/// record (as it did before the lane rule; a stranger's row never makes it
/// wait); the record landing counts D3.
async fn an_own_occurrence_waits_alone(dsn: &str) {
    let w = world(dsn).await;
    let d3 = person(dsn, "user").await;
    let rec3 = device_record(&d3, &w.v).await;
    let rec3_id = RowId::of_statement(&rec3).unwrap();
    let occ3 = occurrence_of(&w.store, &w.v, &d3, 4_000, w.v_head, &[rec3_id]).await;
    let dir = w.store.federation_directory();
    let dir = dir.as_ref();
    // The person's key set may only gain D3 once it counts; until the record
    // it cites is held the reading waits and names nothing early.
    let keys = shown(person_keys(dir, &w.v.pen.iss).await);
    assert!(!keys.contains(&d3.pen.iss), "D3 counted early: {keys}");
    assert!(
        keys.starts_with("ok"),
        "the list answers without the occurrence whose cite is not held: {keys}"
    );
    let read = ciris_persist::ask::seats::person_keys_read(dir, &w.v.pen.iss)
        .await
        .expect("the list reads");
    assert!(
        read.left_out
            .iter()
            .any(|l| l.row == occ3 && l.lacks.contains(&rec3_id)),
        "the occurrence is reported with the record it lacks: {:?}",
        read.left_out
    );
    put(&w.store, &rec3).await;
    let landed = shown(person_keys(dir, &w.v.pen.iss).await);
    assert!(
        landed.contains(&d3.pen.iss),
        "D3 counts once landed: {landed}"
    );
    assert_eq!(
        shown(occurrence_concluded(dir, &occ3).await),
        "ok true",
        "the new occurrence concludes once its cite lands"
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

both!(baseline, a_baseline);
both!(unheld_cite, foreign_row_citing_an_unheld_id);
both!(object_cite, foreign_row_citing_a_held_object);
both!(real_device, foreign_row_naming_a_real_device);
both!(v_as_sub, foreign_row_with_v_as_sub);
both!(own_waits_alone, an_own_occurrence_waits_alone);
both!(forged_person, forged_person_shapes);
both!(forged_room_key, forged_room_key_shapes);
async fn a_strangers_revocation(dsn: &str) {
    a_strangers_end_naming_a_device(dsn, true).await;
}

async fn a_strangers_eviction(dsn: &str) {
    a_strangers_end_naming_a_device(dsn, false).await;
}

both!(strangers_revocation, a_strangers_revocation);
both!(strangers_eviction, a_strangers_eviction);
both!(voice_order, voices_in_either_order);
both!(insider_end, an_insiders_end_still_waits);
both!(
    strangers_own_row,
    a_strangers_own_row_naming_vs_keys_waits_alone
);
