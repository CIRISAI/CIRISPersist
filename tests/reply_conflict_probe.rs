//! PROBE (measurement only, asserts nothing about which answer is right):
//! one invitation, two opposite replies (`membership:acceptance:v1` and
//! `membership:decline:v1`) by the invitee, from one device or from two.
//! Prints the door outcome of each row, the room-member read, and `owed_by`.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::owed::owed_by;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, decline_invitation, found_room, key_record, occurrence,
    propose_member, BindingScope, Change, Founder, Founding, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, room_member, row_concluded};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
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

async fn person(ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "probe").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("probe-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("probe".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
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

async fn put(label: &str, store: &Engine, st: &[u8]) {
    let r = store.put_edition2_statement(st, None).await;
    match r {
        Ok(v) => println!("PROBE   door {label}: ADMITTED {v:?}"),
        Err(e) => println!("PROBE   door {label}: REFUSED {e:?}"),
    }
}

/// `dev_b`: the decline-or-second reply is signed by a second device of the
/// invitee (a different kid under the invitee's identity).
async fn case(label: &str, plan: &[&str], dev_b: bool, acc_at: u64, dec_at: u64) {
    println!("PROBE === {label} plan={plan:?} two_devices={dev_b} acc_at={acc_at} dec_at={dec_at}");
    let ra = person("user").await;
    let rb = person("user").await;
    let pa = person("user").await;
    let pb = person("user").await;
    let d = person("user").await;
    let store = ra.engine.clone();
    let nonce: [u8; 32] = sha2::Sha256::digest(fresh()).into();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let (rec_a, head_a) = room_key(&ra, &group, &pa.pen.iss, 5, 900).await;
    let (rec_b, head_b) = room_key(&rb, &group, &pb.pen.iss, 6, 1100).await;
    let founders = [Founder {
        key: ra.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [ra.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("founding", &holders)];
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
    .expect("found_room");
    let fst = ra.engine.sign_draft(&f.draft).await.expect("sign");
    let founding = RowId::of_statement(&fst).unwrap();
    let prop = propose_member(
        &ra.pen,
        &rb.pen.iss,
        &Proposal {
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

    // The second device: its key record is issued by the invitee; a live
    // self occurrence of it holds a room-binding key (so `owed_by` sees it).
    let dev_rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&rb.pen.iss),
    })
    .expect("device record");
    let dev_rec_st = d.engine.sign_draft(&dev_rec).await.expect("sign");
    let dev_rec_row = RowId::of_statement(&dev_rec_st).unwrap();
    let rb_head = RowId::of_statement(&rb.record).unwrap();
    let xw = vec![0x42u8; 1216];
    let occ = occurrence(
        &rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &rb.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 1_050,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &rb_head.0,
            further_heads: &[],
            cites: &[dev_rec_row.0],
            room_binding_xwing_pubkey: Some(&xw),
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence");
    let occ_a = rb.engine.sign_draft(&occ).await.expect("sign");
    let occ_b = d
        .engine
        .sign_draft(&ciris_persist::ask::produce::further_voice(&occ_a, &d.pen).expect("voice"))
        .await
        .expect("sign");

    // The replies. Device A is rb's own key. Device B is `d`, signing under
    // the invitee's identity (`iss` = invitee) with its own kid.
    let dev_pen = Pen {
        kid: d.pen.kid,
        iss: rb.pen.iss.clone(),
    };
    let acc = accept_invitation(
        &rb.pen,
        GroupKind::Community,
        &group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_b.0),
        acc_at,
    )
    .expect("acceptance");
    let acc_st = rb.engine.sign_draft(&acc).await.expect("sign");
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    let (dec_pen, dec_signer) = if dev_b {
        (&dev_pen, &d)
    } else {
        (&rb.pen, &rb)
    };
    let dec = decline_invitation(
        dec_pen,
        GroupKind::Community,
        &group,
        &prop_row.0,
        &RoomVoice::Private(&head_b.0),
        dec_at,
    )
    .expect("decline");
    let dec_st = dec_signer.engine.sign_draft(&dec).await.expect("sign");
    let dec_row = RowId::of_statement(&dec_st).unwrap();
    let wid = counted_widening(
        &ra.pen,
        &Change {
            kind: GroupKind::Community,
            group: &group,
            member: &rb.pen.iss,
            head: &founding.0,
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

    for (l, st) in [
        ("rec_a", &ra.record),
        ("rec_b", &rb.record),
        ("pa", &pa.record),
        ("pb", &pb.record),
        ("room_key_a", &rec_a),
        ("room_key_b", &rec_b),
        ("founding", &fst),
        ("proposal", &prop_st),
        ("device_record", &dev_rec_st),
        ("occ_person_voice", &occ_a),
        ("occ_device_voice", &occ_b),
    ] {
        let r = store.put_edition2_statement(st, None).await;
        if r.is_err() {
            println!("PROBE   setup {l}: {r:?}");
        }
    }
    let dir = store.federation_directory();
    let gid = group_id32(&group).expect("group id");
    let thumb = ciris_verify_core::edition2::thumbprint(&rb.key);
    let report = |when: String| {
        let dir = dir.clone();
        let (ra_iss, acc_row, dec_row) = (ra.pen.iss.clone(), acc_row, dec_row);
        async move {
            let m = room_member(dir.as_ref(), &gid, thumb).await;
            println!("PROBE   [{when}] room_member(invitee) = {m:?}");
            println!(
                "PROBE   [{when}] row_concluded acceptance={:?} decline={:?}",
                row_concluded(dir.as_ref(), &acc_row).await,
                row_concluded(dir.as_ref(), &dec_row).await
            );
            match owed_by(dir.as_ref(), &ra_iss, std::slice::from_ref(&ra_iss)).await {
                Ok(o) => {
                    let seals = o
                        .owed
                        .iter()
                        .filter(|x| format!("{:?}", x.act).contains("InvitationSeal"))
                        .count();
                    println!(
                        "PROBE   [{when}] owed_by(inviter): InvitationSeal duties={seals} waiting={:?} all={:?}",
                        o.waiting.len(),
                        o.owed
                    );
                }
                Err(e) => println!("PROBE   [{when}] owed_by error {e:?}"),
            }
        }
    };
    report("proposal only".to_string()).await;
    for step in plan {
        match *step {
            "acc" => put("acceptance", &store, &acc_st).await,
            "dec" => put("decline", &store, &dec_st).await,
            "wid" => put("widening(cites acceptance)", &store, &wid_st).await,
            _ => unreachable!(),
        }
        report((*step).to_string()).await;
    }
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
        .expect("probe thread");
}

#[test]
fn reply_conflict_probe() {
    big(|| async {
        for dev_b in [false, true] {
            let who = if dev_b { "two-devices" } else { "one-device" };
            case(
                &format!("{who}: accept, decline, widen"),
                &["acc", "dec", "wid"],
                dev_b,
                1_300,
                1_350,
            )
            .await;
            case(
                &format!("{who}: decline, accept, widen"),
                &["dec", "acc", "wid"],
                dev_b,
                1_300,
                1_350,
            )
            .await;
            case(
                &format!("{who}: accept, decline (decline signed EARLIER), widen"),
                &["acc", "dec", "wid"],
                dev_b,
                1_350,
                1_300,
            )
            .await;
            case(
                &format!("{who}: decline (signed later), accept, widen"),
                &["dec", "acc", "wid"],
                dev_b,
                1_300,
                1_350,
            )
            .await;
            case(
                &format!("{who}: accept, widen, decline"),
                &["acc", "wid", "dec"],
                dev_b,
                1_300,
                1_350,
            )
            .await;
        }
        case("accept only, widen", &["acc", "wid"], false, 1_300, 1_350).await;
        case("decline only", &["dec"], false, 1_300, 1_350).await;
        case("accept only, no widening", &["acc"], false, 1_300, 1_350).await;
    });
}
