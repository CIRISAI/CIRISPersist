//! A further ROOM key of a voice signs a takedown notice in a private room:
//! the delete waits while a membership row about that key's voice cannot be
//! presented yet, and runs when it can; a room key of a voice that has left
//! the room deletes nothing. SQLite, and PostgreSQL where
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![allow(dead_code)]
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{may_offer_blob, own_receipt};
use ciris_persist::ask::chunks::Holders;
use ciris_persist::ask::produce::{accept_invitation, counted_widening, propose_member};
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, key_record, occurrence, owner_binding, BindingScope,
    Change, ContentFacts, FileAddress, FileBody, Founder, Founding, GroupKind, KeyRecord,
    Occurrence, OccurrenceKind, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::ReplicatedStatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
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

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-file").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-file-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-file".into()),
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

/// An in-room owner binding: the room key `by` owns `node` in `group`, the
/// node voicing it too.
async fn in_room_binding(by: &Person, node: &Person, group: &str) -> Vec<Vec<u8>> {
    let bd = owner_binding(
        &by.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(group),
        1_500,
    )
    .expect("in-room binding");
    let o = by.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    vec![o, n]
}

/// A node's general owner binding to its person, placed at `at`: the person
/// signs, the node's key voices it too.
async fn general_binding(owner: &Person, node: &Person, at: &BindingScope<'_>) -> Vec<Vec<u8>> {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        at,
        800,
    )
    .expect("general binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    vec![o, n]
}

/// A private pair room as Server makes it: founder room key RA (a voice of
/// person PA), invitee room key RB (person PB); the nodes NA, NB own their
/// room keys in-room; NX is a stranger's node.
struct Pair {
    store_a: Engine,
    store_b: Engine,
    group: String,
    founding: RowId,
    /// The roster version after the invitee joined.
    widening: RowId,
    head_a: RowId,
    head_b: RowId,
    /// The person behind the invitee's room key (a seat commitment's input).
    pb_iss: String,
    /// The person behind the founder's room key.
    pa_iss: String,
    ra: Person,
    rb: Person,
    na: Person,
    nb: Person,
    nx: Person,
    /// The person behind the invitee's node: its general binding's owner.
    pb: Person,
    background: Vec<Vec<u8>>,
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

async fn pair(dsn: &str, dsn_b: &str) -> Pair {
    pair_with(dsn, dsn_b, BindingScope::SelfScope).await
}

/// [`pair`], the nodes' general bindings to their persons placed at `general`.
async fn pair_with(dsn: &str, dsn_b: &str, general: BindingScope<'_>) -> Pair {
    let ra = person(dsn, "user").await;
    let rb = person(dsn_b, "user").await;
    let na = person(dsn, "node").await;
    let nb = person(dsn_b, "node").await;
    let nx = person(dsn, "node").await;
    let pa = person(dsn, "user").await;
    let pb = person(dsn_b, "user").await;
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
    let duties: [(&str, &[&str]); 2] = [("moderate", &holders), ("takedown", &holders)];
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
    // A invites RB, RB accepts, A's voice counts the widening.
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
    let widening = RowId::of_statement(&wid_st).unwrap();
    let mut background: Vec<Vec<u8>> = [&na, &nb, &nx, &pa, &pb]
        .iter()
        .map(|p| p.record.clone())
        .collect();
    background.extend([rec_a, rec_b, fst, prop_st, acc_st, wid_st]);
    background.extend(general_binding(&pa, &na, &general).await);
    background.extend(general_binding(&pb, &nb, &general).await);
    background.extend(in_room_binding(&ra, &na, &group).await);
    background.extend(in_room_binding(&rb, &nb, &group).await);
    let (store_a, store_b) = (na.engine.clone(), nb.engine.clone());
    let pb_iss = pb.pen.iss.clone();
    let pa_iss = pa.pen.iss.clone();
    Pair {
        store_a,
        store_b,
        group,
        founding,
        widening,
        head_a,
        head_b,
        pb_iss,
        pa_iss,
        ra,
        rb,
        na,
        nb,
        nx,
        pb,
        background,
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
        .expect("the test body");
}

/// Everyone's background rows into BOTH stores (a replicated federation).
async fn seed(w: &Pair) {
    for st in &w.background {
        for e in [&w.store_a, &w.store_b] {
            e.put_edition2_statement(st, None)
                .await
                .expect("background");
        }
    }
}

fn link(to: &str, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

/// `row`, held on `from`, as `from` sends it to the node `to_node`, kept on
/// `to` through the replication door.
async fn deliver(from: &Engine, from_node: &Person, to: &Engine, to_node: &Person, row: &RowId) {
    let st = from
        .statement_for_peer(&to_node.pen.iss, row)
        .await
        .expect("statement_for_peer")
        .expect("held");
    let out = to
        .apply_replicated_statement_from(&st, &row.0, &from_node.pen.iss)
        .await
        .expect("the member's node takes it");
    assert!(
        matches!(
            out,
            ReplicatedStatementOutcome::Admitted(_) | ReplicatedStatementOutcome::Unchanged(_)
        ),
        "kept on the member's node: {out:?}"
    );
}

struct Posted {
    file: RowId,
    sha: [u8; 32],
    size: u64,
    /// The holder's `here` for the file.
    here: RowId,
}

/// RA posts a 20,000-byte file in the pair's private room from its node NA:
/// the row, the bytes and RA's own `here` on A; the row and the `here`
/// delivered to B. Before the `here` is signed the sender's gate answers
/// `own_receipt_pending` for the member's node (the Kernel's word for "sign
/// your report first"), which is already past the audience question.
async fn post(w: &Pair) -> Posted {
    let big: Vec<u8> = fresh().into_iter().cycle().take(20_000).collect();
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let size = big.len() as u64;
    let blind = file_row(
        &w.ra.pen,
        FileAddress::Digest(&digest),
        size,
        None,
        &FileBody::Private {
            epoch: 0,
            minter: &w.ra.pen.iss,
            sealed: b"sealed descriptor",
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.founding.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Private(&w.head_a.0),
            asserted_at_ms: 3_000,
        },
    )
    .expect("private file row");
    let signed = w.ra.engine.sign_draft(&blind.draft).await.expect("sign");
    let presented = ciris_persist::federation::erasable::with_disclosures(
        &signed,
        &blind.disclosures.disclosures,
    )
    .expect("present");
    let file = RowId::of_statement(&signed).expect("row id");
    w.store_a
        .put_edition2_statement(&presented, None)
        .await
        .expect("the author's node keeps the file row");
    w.store_a
        .put_file_bytes(&file, &big)
        .await
        .expect("bytes kept");
    let dir_a = w.store_a.federation_directory();
    assert_eq!(
        may_offer_blob(
            dir_a.as_ref(),
            &w.na.pen.iss,
            &w.nb.pen.iss,
            &sha,
            &link(&w.nb.pen.iss, size),
            true
        )
        .await
        .expect("offer gate")
        .word(),
        "own_receipt_pending",
        "the member's node is in the audience; the holder has not signed its `here` yet"
    );
    assert_eq!(
        w.store_a
            .file_holders(&w.nb.pen.iss, &file)
            .await
            .expect("holders"),
        Holders::Nodes(Vec::new()),
        "no receipt in force yet: no holder"
    );
    let here = own_receipt(
        dir_a.as_ref(),
        &w.ra.pen,
        &file,
        CustodyState::Here,
        RoomVoice::Private(&w.head_a.0),
        4_000,
    )
    .await
    .expect("here draft");
    let here = w.ra.engine.sign_draft(&here).await.expect("room key signs");
    let here_row = RowId::of_statement(&here).expect("row id");
    w.store_a
        .put_edition2_statement(&here, None)
        .await
        .expect("the holder's `here` is kept");
    deliver(&w.store_a, &w.na, &w.store_b, &w.nb, &file).await;
    deliver(&w.store_a, &w.na, &w.store_b, &w.nb, &here_row).await;
    Posted {
        file,
        sha,
        size,
        here: here_row,
    }
}

/// A further room key of the voice RB, seated in the room by a row of the
/// voice's list: the key's record, and the add by the voice and by the key.
/// Returns the statements, the record's row and the add's row.
async fn add_room_key(
    w: &Pair,
    voice: &Person,
    behind: &str,
    dev: &Person,
    nonce: u8,
    head: &RowId,
    at: u64,
) -> (Vec<Vec<u8>>, RowId, RowId) {
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &w.group,
        &dev.pen.kid,
        behind,
        &[nonce; 32],
    )
    .expect("commitment");
    let xw = vec![0x43u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &w.group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: Some(&voice.pen.iss),
        }),
        issuer: None,
    })
    .expect("room key record");
    let rec = dev.engine.sign_draft(&rec).await.expect("sign");
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let occ = occurrence(
        &voice.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &voice.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: at + 100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&w.group),
        },
    )
    .expect("occurrence draft");
    let by_voice = voice
        .engine
        .sign_draft(&occ)
        .await
        .expect("the voice signs");
    let by_dev = dev
        .engine
        .sign_draft(&further_voice(&by_voice, &dev.pen).expect("voice"))
        .await
        .expect("the key signs");
    let occ_row = RowId::of_statement(&by_voice).expect("row id");
    (vec![rec, by_voice, by_dev], rec_row, occ_row)
}

/// Which way the membership rows about the voice go.
#[derive(Clone, Copy, Debug)]
enum Rows {
    /// A removal of the voice that takes effect after the notice, counted
    /// over a roster version the node does not hold yet; then that version
    /// arrives.
    ArrivesLater,
    /// The voice left the room (its resignation) before the notice, every
    /// row held.
    VoiceLeftFirst,
}

async fn body(dsn: &str, dsn_b: &str, which: Rows) {
    use ciris_persist::ask::produce::{counted_removal, takedown_notice, TakedownNotice};
    use ciris_persist::federation::steward_purge::{
        origin, selection_digest, PurgeExecution, PurgePlane, PurgeTombstone,
    };
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    let node = &w.store_a;
    // rk: a further room key of the founder's voice, seated at the room.
    let rk = person(dsn, "user").await;
    let (rk_rows, _rec, occ) = add_room_key(&w, &w.ra, &w.pa_iss, &rk, 9, &w.head_a, 1_600).await;
    for st in &rk_rows {
        node.put_edition2_statement(st, None)
            .await
            .expect("the room key's seating");
    }
    let holders: Vec<&str> = vec![w.ra.pen.iss.as_str()];
    let nd = takedown_notice(
        &rk.pen,
        &TakedownNotice {
            legal_basis: "court_order",
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.widening.0,
            content_row: &p.file.0,
            content_sha256: &p.sha,
            content_holders: &holders,
            claimant: &rk.pen.iss,
            jurisdiction: "US",
            good_faith_statement: "in good faith",
            claim_text: "breaks the room's standards",
            counter_notice_channel: None,
            expires_at_ms: None,
            voice: RoomVoice::Private(&occ.0),
            asserted_at_ms: 3_100,
        },
    )
    .expect("notice draft");
    let n_st = rk.engine.sign_draft(&nd).await.expect("the room key signs");
    let n = RowId::of_statement(&n_st).unwrap();
    node.put_edition2_statement(&n_st, None)
        .await
        .expect("the door keeps the notice");
    let at = ciris_persist::host::clock::now();
    let notice_id = hex::encode(n.0);
    let rec = format!("blob:{}", hex::encode(p.sha));
    node.federation_directory()
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice_id.clone(),
                selection_digest: selection_digest(&[rec.as_str()]),
                claimant_key_id: rk.pen.iss.clone(),
                legal_basis: "court_order".to_owned(),
                record_count: 1,
                notice_jcs: String::new(),
                cosignatures_json: "[]".to_owned(),
                executed_by: rk.pen.iss.clone(),
                origin: origin::REPLICATED.to_owned(),
                executed_at: at,
                admitted_at: at,
                finalized_at: None,
            },
            &[PurgeTombstone {
                notice_id,
                ordinal: 0,
                plane: PurgePlane::Blob,
                record_ref: hex::encode(p.sha),
                derived_from: None,
            }],
        )
        .await
        .expect("the execution is recorded");

    // A removal of RB counted over the widening, voiced by both members; a
    // removal of the founder's voice RA counted over it.
    let removal = |member: &str, over: &[u8; 32], at: u64| {
        counted_removal(
            &w.ra.pen,
            &Change {
                kind: GroupKind::Community,
                group: &w.group,
                member,
                head: over,
                further_heads: &[],
                effective_at_ms: at,
                asserted_at_ms: at,
                // RA's voice at its current head: the add of rk moved it
                // (Kernel 0.7.4: a change is built on the heads it names).
                voice: RoomVoice::Private(&occ.0),
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            },
            at,
            &[],
            None,
        )
        .expect("removal draft")
    };
    let (t1, t2) = match which {
        Rows::ArrivesLater => (4_000, 9_000_000),
        Rows::VoiceLeftFirst => (2_200, 2_500),
    };
    let rm1 =
        w.ra.engine
            .sign_draft(&removal(&w.rb.pen.iss, &w.widening.0, t1))
            .await
            .expect("signs");
    let rm1_b =
        w.rb.engine
            .sign_draft(&further_voice(&rm1, &w.rb.pen).unwrap())
            .await
            .expect("signs");
    let rm1_id = RowId::of_statement(&rm1).unwrap().0;
    let rm2 =
        w.ra.engine
            .sign_draft(&removal(&w.ra.pen.iss, &rm1_id, t2))
            .await
            .expect("signs");
    let held = |sha: &[u8; 32]| {
        let node = node.clone();
        let sha = *sha;
        async move {
            use ciris_persist::ask::blobs::has;
            if let Some(b) = node.sqlite_backend() {
                return has(b.as_ref(), &[sha]).await.unwrap()[0];
            }
            #[cfg(feature = "ceg")]
            if let ciris_persist::BackendDispatch::Ceg(b) = node.backend() {
                return has(b.as_ref(), &[sha]).await.unwrap()[0];
            }
            #[cfg(feature = "postgres")]
            if let Some(b) = node.postgres_backend() {
                return has(b.as_ref(), &[sha]).await.unwrap()[0];
            }
            panic!("no backend")
        }
    };
    // The voice leaves by its own resignation before the notice (Kernel
    // 0.7.4: a removal's target is no voice for it, so RB's removal by RA
    // alone is no majority of two, and RA's removal over it never lands).
    let leave = ciris_persist::ask::produce::resign(
        &w.ra.pen,
        GroupKind::Community,
        &w.group,
        &ciris_persist::ask::produce::ResignRefs::PrivateRoom {
            head: &w.widening.0,
            voice: &occ.0,
            cites: &[],
            trusted_through: &[],
        },
        None,
        t1,
    )
    .expect("resignation");
    let leave =
        w.ra.engine
            .sign_draft(&leave)
            .await
            .expect("the voice signs");
    let rows_in: Vec<&Vec<u8>> = match which {
        Rows::ArrivesLater => vec![&rm2],
        Rows::VoiceLeftFirst => vec![&leave],
    };
    for st in rows_in {
        node.put_edition2_statement(st, None)
            .await
            .expect("the membership row");
    }
    let r = node.purge_finalize(&hex::encode(n.0)).await;
    match which {
        Rows::ArrivesLater => {
            let e =
                r.expect_err("the delete waits while a membership row about the voice is missing");
            assert!(
                format!("{e:?}").contains("takedown_content_unbound"),
                "the refusal is the retryable one: {e:?}"
            );
            assert!(held(&p.sha).await, "a refused delete leaves the bytes");
            for st in [&rm1, &rm1_b] {
                node.put_edition2_statement(st, None)
                    .await
                    .expect("the missing roster version");
            }
            let f = node
                .purge_finalize(&hex::encode(n.0))
                .await
                .unwrap_or_else(|e| panic!("the missing row arrived, the delete runs: {e:?}"));
            assert_eq!(
                f.blobs_evicted, 1,
                "the delete follows the complete reading: {f:?}"
            );
            assert!(!held(&p.sha).await, "the bytes are gone");
        }
        Rows::VoiceLeftFirst => {
            if let Ok(f) = &r {
                assert_eq!(
                    f.blobs_evicted, 0,
                    "a room key of a voice that left the room deletes nothing: {f:?}"
                );
            }
            assert!(
                held(&p.sha).await,
                "a room key of a voice that left the room leaves the bytes"
            );
        }
    }
}

macro_rules! both {
    ($name:ident, $which:expr) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| body("sqlite::memory:", "sqlite::memory:", $which));
            }
            #[cfg(feature = "postgres")]
            #[test]
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    let Some((dsn_b, base_b, name_b)) = fresh_pg::fresh_pg().await else {
                        return;
                    };
                    body(&dsn, &dsn_b, $which).await;
                    fresh_pg::drop_pg(&base, &name).await;
                    fresh_pg::drop_pg(&base_b, &name_b).await;
                });
            }
        }
    };
}

both!(
    a_missing_row_about_the_voice_holds_the_delete,
    Rows::ArrivesLater
);
both!(a_voice_that_left_deletes_nothing, Rows::VoiceLeftFirst);
