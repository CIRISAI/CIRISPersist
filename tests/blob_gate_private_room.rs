//! v62.1.1 (CIRISPersist#1312; Edge, Server 0.6 and Client's two-node run) --
//! a PRIVATE room's file moves between its members' nodes through the blob
//! gates.
//!
//! On v62.1.0 `ask::blobs::may_offer_blob` and `may_receive_blob` answered
//! `not_audience` for every node in a private room. A private room's audience
//! is its room keys; the gates read a node's owner as its person, and a room
//! key maps to its voice, never to the person (CC 3.1.3.2). No node was in
//! the audience, the holder was never asked, and a file over 16,384 stored
//! bytes opened only on the device that posted it.
//!
//! The gates now read, for a private room's file, the room key that owns the
//! node IN that room (a concluded in-room owner binding by a key of the
//! room's wrap set): the same reading the row plane uses.
//!
//! Two nodes, two stores. The file row and the receipt cross through the
//! replication verbs (`statement_for_peer`, `apply_replicated_statement_from`).
//! Postgres runs on a database of its own when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{may_offer_blob, may_receive_blob, own_receipt};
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
    Pair {
        store_a,
        store_b,
        group,
        founding,
        widening,
        head_a,
        head_b,
        pb_iss,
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

async fn offer(w: &Pair, p: &Posted, peer: &Person) -> &'static str {
    let dir = w.store_a.federation_directory();
    may_offer_blob(
        dir.as_ref(),
        &w.na.pen.iss,
        &peer.pen.iss,
        &p.sha,
        &link(&peer.pen.iss, p.size),
        true,
    )
    .await
    .expect("offer gate")
    .word()
}

async fn receive(w: &Pair, p: &Posted) -> &'static str {
    let dir = w.store_b.federation_directory();
    may_receive_blob(
        dir.as_ref(),
        &w.nb.pen.iss,
        &w.na.pen.iss,
        &p.sha,
        &link(&w.na.pen.iss, p.size),
    )
    .await
    .expect("receive gate")
    .word()
}

/// The file's holder offers to the other member's node, and that node takes
/// it. A stranger's node is offered nothing.
async fn a_private_rooms_file_moves_between_its_members_nodes(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    assert_eq!(
        w.store_b
            .federation_directory()
            .edition2_voices(&p.file)
            .await
            .expect("voices")
            .len(),
        1,
        "the file row is held on the reader's node"
    );
    // v62.2.0 — the reader's node holds the row and not the bytes: the file
    // is owed there, and not on the node that posted it.
    let owed = w
        .store_b
        .owed_files(&w.nb.pen.iss, None, 10, None)
        .await
        .expect("owed");
    assert_eq!(owed.len(), 1, "one file owed on the reader's node");
    assert_eq!(
        (owed[0].row, owed[0].size, owed[0].chunked),
        (p.file, p.size, false)
    );
    assert!(
        w.store_a
            .owed_files(&w.na.pen.iss, None, 10, None)
            .await
            .expect("owed")
            .is_empty(),
        "the holder owes itself nothing"
    );
    // v62.2.0 — who holds it, as node keys: the receipt is the room key's,
    // the holder answered is the node that key owns in the room.
    assert_eq!(
        w.store_b
            .file_holders(&w.nb.pen.iss, &p.file)
            .await
            .expect("holders"),
        Holders::Nodes(vec![w.na.pen.iss.clone()]),
        "the reader's node is told the holder's NODE key"
    );
    assert_eq!(
        w.store_a
            .file_holders(&w.na.pen.iss, &p.file)
            .await
            .expect("holders"),
        Holders::Nodes(Vec::new()),
        "the asking node is left out"
    );
    assert_eq!(
        w.store_b.file_received_by(&p.file).await.expect("received"),
        Holders::Nodes(vec![w.na.pen.iss.clone()]),
        "received by the holder's node, read on the reader's node"
    );
    assert_eq!(
        w.store_a
            .file_holders(&w.na.pen.iss, &w.founding)
            .await
            .expect("holders"),
        Holders::NotAFile,
        "a row that is not a file row"
    );
    // v62.2.0 (Edge's wiring) — a row not held is a wait, told apart from a
    // row that is no file.
    let unheld = RowId([0x5a; 32]);
    assert_eq!(
        w.store_a
            .file_holders(&w.na.pen.iss, &unheld)
            .await
            .expect("holders"),
        Holders::NotHeld,
        "a row not held"
    );
    assert_eq!(
        w.store_a
            .file_received_by(&unheld)
            .await
            .expect("received_by"),
        Holders::NotHeld,
        "a row not held, to received_by"
    );
    assert_eq!(
        w.store_a
            .file_received_by(&w.founding)
            .await
            .expect("received_by"),
        Holders::NotAFile,
        "a row that is not a file row, to received_by"
    );
    assert_eq!(
        offer(&w, &p, &w.nb).await,
        "go",
        "the holder serves the member's node (v62.1.0: not_audience)"
    );
    assert_eq!(
        receive(&w, &p).await,
        "go",
        "the member's node takes it from the holder (v62.1.0: not_audience)"
    );
    assert_eq!(
        offer(&w, &p, &w.nx).await,
        "not_audience",
        "a stranger's node is not in a private room's file audience"
    );
    // v62.2.0 — the reader's node signs its own `none` (as a node does after
    // it cut bytes it held): the file is no longer owed there. The same
    // store asked for another node, whose `none` it is not, still lists it.
    let dir_b = w.store_b.federation_directory();
    let none = own_receipt(
        dir_b.as_ref(),
        &w.rb.pen,
        &p.file,
        CustodyState::None,
        RoomVoice::Private(&w.head_b.0),
        5_000,
    )
    .await
    .expect("none draft");
    let none = w.rb.engine.sign_draft(&none).await.expect("room key signs");
    w.store_b
        .put_edition2_statement(&none, None)
        .await
        .expect("the reader's own `none` is kept");
    assert!(
        w.store_b
            .owed_files(&w.nb.pen.iss, None, 10, None)
            .await
            .expect("owed")
            .is_empty(),
        "a file this node dropped on purpose is not owed"
    );
    assert_eq!(
        w.store_b
            .owed_files(&w.nx.pen.iss, None, 10, None)
            .await
            .expect("owed")
            .len(),
        1,
        "another node's `none` is not this one's"
    );
}

/// A person's LATER device (Server's second-device steps; CC 3.1.3.2,
/// 3.3.6.4). The reader's second device mints its OWN room key RB2 in the
/// voice of the first (RB), and three rows are signed:
///
/// 1. RB2's `key:record` as a FURTHER room key of the voice (`iss` and
///    `author` the voice), signed by RB2;
/// 2. an `identity:occurrence` with identity = the voice and occurrence =
///    RB2, placed in the room, signed by the voice's existing key RB and
///    voiced by RB2;
/// 3. the in-room owner binding of the new node NB2 by RB2.
///
/// After them the new node is in the room: the holder sends it the file row
/// and its receipt, the blob gates answer `go` on both sides, and the new
/// node's store lists the file as owed with the holder's node as its holder.
/// Before them NB2 is a stranger's node.
async fn a_later_devices_room_key_puts_its_node_in_the_room(dsn: &str, dsn_b: &str) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    let rb2 = person(dsn_b, "user").await;
    let nb2 = person(dsn_b, "node").await;
    let store_c = nb2.engine.clone();
    for st in &w.background {
        store_c
            .put_edition2_statement(st, None)
            .await
            .expect("background on the later device's node");
    }
    assert_eq!(
        offer(&w, &p, &nb2).await,
        "not_audience",
        "before its room key is added the later device's node is a stranger's"
    );

    // (1) the further room key's record.
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &w.group,
        &rb2.pen.kid,
        &w.pb_iss,
        &[7; 32],
    )
    .expect("commitment");
    let xw = vec![0x43u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &rb2.key,
        identity_types: &["user"],
        asserted_at_ms: 2_000,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &w.group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: Some(&w.rb.pen.iss),
        }),
        issuer: None,
    })
    .expect("further room key record");
    let rec = rb2
        .engine
        .sign_draft(&rec)
        .await
        .expect("the new key signs");
    let rec_row = RowId::of_statement(&rec).expect("row id");
    // (2) the add: the voice's existing key states it, the new key voices it.
    let occ = occurrence(
        &w.rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &rb2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.head_b.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&w.group),
        },
    )
    .expect("occurrence draft");
    let by_voice = w.rb.engine.sign_draft(&occ).await.expect("the voice signs");
    let by_new = rb2
        .engine
        .sign_draft(&further_voice(&by_voice, &rb2.pen).expect("voice"))
        .await
        .expect("the new key signs");
    // (3) the new node, owned in-room by the new key.
    let bd = owner_binding(
        &rb2.pen,
        &nb2.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&w.group),
        2_200,
    )
    .expect("in-room binding");
    let bo = rb2.engine.sign_draft(&bd).await.expect("sign");
    let bn = nb2
        .engine
        .sign_draft(&further_voice(&bo, &nb2.pen).expect("voice"))
        .await
        .expect("sign");
    let steps: [(&str, &Vec<u8>); 6] = [
        ("the later node's key record", &nb2.record),
        ("(1) the further room key's record", &rec),
        ("(2) the add, by the voice", &by_voice),
        ("(2) the add, by the new key", &by_new),
        ("(3) the in-room binding, by the new key", &bo),
        ("(3) the in-room binding, by the node", &bn),
    ];
    for (what, st) in steps {
        for (name, e) in [("A", &w.store_a), ("B", &w.store_b), ("C", &store_c)] {
            let out = e.put_edition2_statement(st, None).await;
            println!("{what} on {name}: {out:?}");
            let _ = out.unwrap_or_else(|e| panic!("{what} is kept on {name}: {e}"));
        }
    }

    // The sender's side: the row audience and the blob gate.
    let dir_a = w.store_a.federation_directory();
    let row_audience = may_receive(dir_a.as_ref(), &p.file, &nb2.pen.iss)
        .await
        .expect("row audience");
    let offered = offer(&w, &p, &nb2).await;
    println!("row audience for the later device's node: {row_audience:?}; offer: {offered}");
    assert_eq!(
        row_audience,
        MayReceive::Yes,
        "the file row is for the later device's node"
    );
    assert_eq!(offered, "go", "the holder serves the later device's node");
    // The row and the holder's receipt cross to the new node's own store.
    deliver(&w.store_a, &w.na, &store_c, &nb2, &p.file).await;
    deliver(&w.store_a, &w.na, &store_c, &nb2, &p.here).await;
    let dir_c = store_c.federation_directory();
    assert_eq!(
        may_receive_blob(
            dir_c.as_ref(),
            &nb2.pen.iss,
            &w.na.pen.iss,
            &p.sha,
            &link(&w.na.pen.iss, p.size),
        )
        .await
        .expect("receive gate")
        .word(),
        "go",
        "the later device's node takes the file from the holder"
    );
    let owed = store_c
        .owed_files(&nb2.pen.iss, None, 10, None)
        .await
        .expect("owed");
    assert!(
        owed.iter().any(|o| o.row == p.file),
        "the file is owed on the later device's node: {owed:?}"
    );
    assert_eq!(
        store_c
            .file_holders(&nb2.pen.iss, &p.file)
            .await
            .expect("holders"),
        Holders::Nodes(vec![w.na.pen.iss.clone()]),
        "and its holder is the posting node"
    );

    // The wrap set is keys: both keys of the voice with the later device.
    use ciris_persist::ask::produce::{key_grant, GrantAt, GrantAxis};
    use ciris_persist::ask::seats::{concluded_room, group_id32, wrap_set};
    let gid = group_id32(&w.group).expect("a group id");
    let wraps = wrap_set(dir_a.as_ref(), &gid).await.expect("wrap set");
    println!("wrap set: {wraps:?}");
    for k in [&w.ra.pen.iss, &w.rb.pen.iss, &rb2.pen.iss] {
        assert!(wraps.contains(k), "the wrap set holds {k}");
    }
    let room = concluded_room(dir_a.as_ref(), &gid)
        .await
        .expect("the concluded room");
    println!("keys_of: {:?}", room.keys_of());
    assert!(
        room.keys_of()
            .values()
            .any(|ks| ks.contains(&w.rb.pen.iss) && ks.contains(&rb2.pen.iss)),
        "one voice speaks through both keys"
    );

    // A key grant is DELIVERED by its placement, not by the key it names.
    // v62.3.0 (CIRISPersist#1323; CC rc23 3.3.2): each row is addressed to
    // the VOICE (`sub`), names the one key in `recipient_key`, and cites the
    // head of the voice's roster that seats that key (`refs.also.cites`, the
    // Constitution's ruling of 2026-12-07), so the key is the voice's in the
    // row's causal past. The later device gets a new row of the same mint.
    use ciris_persist::ask::key_grants::{
        concluded_grants_to, grant_reading, unreached, ConcludedBy, GrantReading,
    };
    use ciris_persist::ask::produce::GrantTo;
    // The wrap set as grants state it: per key, its voice and the heads of
    // the voice's roster to cite.
    use ciris_persist::ask::seats::wrap_set_to;
    let wt = wrap_set_to(dir_a.as_ref(), &gid)
        .await
        .expect("wrap set to");
    println!("wrap_set_to: {wt:?}");
    let entry = |k: &str| {
        wt.iter()
            .find(|e| e.key == k)
            .unwrap_or_else(|| panic!("{k} is in the wrap set"))
            .clone()
    };
    let (first, later, other) = (
        entry(&w.rb.pen.iss),
        entry(&rb2.pen.iss),
        entry(&w.ra.pen.iss),
    );
    assert_eq!(first.voice, w.rb.pen.iss, "the first key is the voice");
    assert_eq!(
        later.voice, w.rb.pen.iss,
        "the later key speaks as the voice"
    );
    assert!(!later.roster_heads.is_empty(), "the voice has roster heads");
    // The grant names the room's roster head as the minter holds it now (a
    // head before a member's seating does not seat it: NotSeat).
    use ciris_persist::ask::seats::roster_heads;
    let room_heads = roster_heads(dir_a.as_ref(), &gid)
        .await
        .expect("roster heads")
        .heads;
    let [room_head] = room_heads.as_slice() else {
        panic!("one roster head: {room_heads:?}");
    };
    let mint = |to: GrantTo<'_>, wrapped: &'static [u8]| {
        key_grant(
            &w.ra.pen,
            &to,
            &GrantAxis::Epoch {
                community: &w.group,
                minter: &w.ra.pen.iss,
                epoch: 1,
            },
            &GrantAt::PrivateRoom {
                kind: GroupKind::Community,
                id: &w.group,
                head: &room_head.0,
                voice: &w.head_a.0,
            },
            "xwing_hpke_aes256_gcm_hkdf_sha256",
            wrapped,
            3_100,
        )
        .expect("grant draft")
    };
    // CC 4.4.3.22: before any grant of the mint, every key is unreached.
    let unreached_keys = || async {
        unreached(dir_a.as_ref(), &w.group, &w.ra.pen.iss, 1)
            .await
            .expect("unreached")
            .into_iter()
            .map(|t| t.key)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = unreached_keys().await;
    for k in [&w.ra.pen.iss, &w.rb.pen.iss, &rb2.pen.iss] {
        assert!(
            before.contains(k),
            "{k} is unreached before the mint's grants"
        );
    }
    let mut grants = Vec::new();
    for (to, wrapped) in [
        (first.grant_to(), &b"wrapped to the first key"[..]),
        (later.grant_to(), &b"wrapped to the later key"[..]),
    ] {
        let g = mint(to, wrapped);
        let st = w.ra.engine.sign_draft(&g).await.expect("the minter signs");
        let id = RowId::of_statement(&st).expect("row id");
        let out = w.store_a.put_edition2_statement(&st, None).await;
        println!("grant to {} on A: {out:?}", to.key);
        let _ = out.expect("the minter's node keeps its grant");
        assert_eq!(
            grant_reading(dir_a.as_ref(), &id).await.expect("reading"),
            GrantReading::Concludes {
                voice: w.rb.pen.iss.clone(),
                key: to.key.to_owned(),
                by: ConcludedBy::Sealer,
            },
            "the grant to {} concludes",
            to.key
        );
        grants.push(id);
    }
    // The two voids (CC 2.7.3: held, concluding nothing).
    for (what, to, want) in [
        (
            "a voice not seated in the room",
            GrantTo {
                voice: &nb2.pen.iss,
                key: &nb2.pen.iss,
                roster: &[],
            },
            GrantReading::NotSeat,
        ),
        (
            "the later key, citing no roster head",
            GrantTo {
                voice: &w.rb.pen.iss,
                key: &rb2.pen.iss,
                roster: &[],
            },
            GrantReading::KeyNotOfVoice,
        ),
        (
            "the later key, citing a head from before its add",
            GrantTo {
                voice: &w.rb.pen.iss,
                key: &rb2.pen.iss,
                roster: std::slice::from_ref(&w.head_b),
            },
            GrantReading::KeyNotOfVoice,
        ),
        (
            "another member's key under this voice",
            GrantTo {
                voice: &w.rb.pen.iss,
                key: &w.ra.pen.iss,
                roster: &other.roster_heads,
            },
            GrantReading::KeyNotOfVoice,
        ),
    ] {
        let st =
            w.ra.engine
                .sign_draft(&mint(to, b"a void wrap"))
                .await
                .expect("the minter signs");
        let id = RowId::of_statement(&st).expect("row id");
        let out = w.store_a.put_edition2_statement(&st, None).await;
        println!("{what} on A: {out:?}");
        let _ = out.unwrap_or_else(|e| panic!("{what}: a void is held, not refused: {e}"));
        let r = grant_reading(dir_a.as_ref(), &id).await.expect("reading");
        assert_eq!(r, want, "{what}");
        assert!(r.void_token().is_some(), "{what} names its void");
    }
    assert_ne!(grants[0], grants[1], "one row per key");
    // Reach counts concluding rows only: the void naming the minter's own key
    // under this voice does not reach it.
    let after = unreached_keys().await;
    assert!(
        !after.contains(&w.rb.pen.iss) && !after.contains(&rb2.pen.iss),
        "both keys of the voice are reached: {after:?}"
    );
    assert!(
        after.contains(&w.ra.pen.iss),
        "a void reaches nothing: {after:?}"
    );
    // Install: the grants to the voice that conclude, with their keys.
    let to_voice = concluded_grants_to(dir_a.as_ref(), &w.rb.pen.iss)
        .await
        .expect("grants to the voice");
    assert_eq!(
        to_voice,
        vec![
            (grants[0], w.rb.pen.iss.clone()),
            (grants[1], rb2.pen.iss.clone())
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>(),
        "the two concluding grants to the voice, and not the voids"
    );
    for (g, what) in grants.iter().zip(["to the first key", "to the later key"]) {
        for (peer, want) in [
            (&nb2, MayReceive::Yes),
            (&w.nb, MayReceive::Yes),
            (&w.nx, MayReceive::No),
        ] {
            assert_eq!(
                may_receive(dir_a.as_ref(), g, &peer.pen.iss)
                    .await
                    .expect("grant audience"),
                want,
                "the grant {what}, asked for node {}",
                peer.pen.iss
            );
        }
        deliver(&w.store_a, &w.na, &store_c, &nb2, g).await;
    }
}

/// A node bound in the room by a key that is NOT of the room's wrap set is
/// not in the file's audience. And the member's node, bound a second time by
/// such a key, still is: the reading takes the binding by a key of the wrap
/// set, whichever sorts first.
async fn a_binding_by_a_key_outside_the_room_changes_nothing(dsn: &str, dsn_b: &str) {
    outside_key_binds(dsn, dsn_b, true).await;
}

/// The same, where nobody holds the outside key's own record: its binding
/// waits, and only it: the member's node is still served.
/// A binding by a key of the room itself that waits cannot be written: an
/// owner binding names no row (the door refuses `refs` on it) and a room key's
/// own record is held with its seat, so only an unheld key record leaves a
/// binding waiting.
async fn a_binding_by_a_key_nobody_holds_leaves_the_others_standing(dsn: &str, dsn_b: &str) {
    outside_key_binds(dsn, dsn_b, false).await;
}

async fn outside_key_binds(dsn: &str, dsn_b: &str, record_held: bool) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    // A key outside the room that sorts BEFORE the member's room key, so a
    // reading that took the first binding it found would take this one.
    let rx = loop {
        let c = person(dsn, "user").await;
        if c.pen.iss < w.rb.pen.iss {
            break c;
        }
    };
    if record_held {
        for e in [&w.store_a, &w.store_b] {
            e.put_edition2_statement(&rx.record, None)
                .await
                .expect("rx");
        }
    }
    for st in in_room_binding(&rx, &w.nx, &w.group).await {
        w.store_a
            .put_edition2_statement(&st, None)
            .await
            .expect("the stranger's binding");
    }
    if record_held {
        assert_eq!(
            offer(&w, &p, &w.nx).await,
            "not_audience",
            "a node bound in the room by a non-member is not in the audience"
        );
    }
    for st in in_room_binding(&rx, &w.nb, &w.group).await {
        for e in [&w.store_a, &w.store_b] {
            e.put_edition2_statement(&st, None)
                .await
                .expect("the second binding of the member's node");
        }
    }
    assert_eq!(offer(&w, &p, &w.nb).await, "go", "still served");
    assert_eq!(receive(&w, &p).await, "go", "still taken");
}

/// A person on two devices with two nodes: the person's second device owns
/// its node in-room, speaking as the person. A receipt counts for the node
/// whose in-room binding the receipt's own key signed; both nodes may
/// receive the room's content.
async fn a_persons_two_devices_hold_by_key(dsn: &str, dsn_b: &str) {
    two_devices_in(dsn, dsn_b, false, false).await;
}

async fn a_persons_two_devices_hold_by_key_as_the_voice(dsn: &str, dsn_b: &str) {
    two_devices_in(dsn, dsn_b, true, false).await;
}

async fn second_devices_receipt_alone(dsn: &str, dsn_b: &str) {
    two_devices_in(dsn, dsn_b, false, true).await;
}

async fn second_devices_receipt_alone_as_the_voice(dsn: &str, dsn_b: &str) {
    two_devices_in(dsn, dsn_b, true, true).await;
}

/// `second_alone`: only the second device writes a receipt; it names its own
/// node and not the first device's.
async fn two_devices_in(dsn: &str, dsn_b: &str, voice: bool, second_alone: bool) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    let d2 = person(dsn_b, "user").await;
    let nb2 = person(dsn_b, "node").await;
    // The second device signs as the person, with its own key.
    let pen2 = Pen {
        kid: d2.pen.kid,
        iss: w.rb.pen.iss.clone(),
    };
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &w.group,
        &d2.pen.kid,
        &w.pb_iss,
        &[7; 32],
    )
    .expect("commitment");
    let xw = vec![0x43u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &d2.key,
        identity_types: &["user"],
        asserted_at_ms: 2_000,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &w.group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: Some(&w.rb.pen.iss),
        }),
        issuer: None,
    })
    .expect("further room key record");
    let rec = d2.engine.sign_draft(&rec).await.expect("the new key signs");
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let occ = occurrence(
        &w.rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &d2.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &w.head_b.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&w.group),
        },
    )
    .expect("occurrence draft");
    let by_voice = w.rb.engine.sign_draft(&occ).await.expect("the voice signs");
    let by_new = d2
        .engine
        .sign_draft(&further_voice(&by_voice, &d2.pen).expect("voice"))
        .await
        .expect("the new key signs");
    let occ_row = RowId::of_statement(&by_voice).expect("row id");
    let bd = owner_binding(
        &if voice { pen2.clone() } else { d2.pen.clone() },
        &nb2.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&w.group),
        2_200,
    )
    .expect("in-room binding");
    let bo = d2.engine.sign_draft(&bd).await.expect("sign");
    let bn = nb2
        .engine
        .sign_draft(&further_voice(&bo, &nb2.pen).expect("voice"))
        .await
        .expect("sign");
    for (what, st) in [
        ("the second node's key record", &nb2.record),
        ("the second device's room key record", &rec),
        ("the add, by the voice", &by_voice),
        ("the add, by the new key", &by_new),
        ("the in-room binding, by the second device", &bo),
        ("the in-room binding, by the node", &bn),
    ] {
        for (name, e) in [("A", &w.store_a), ("B", &w.store_b)] {
            e.put_edition2_statement(st, None)
                .await
                .unwrap_or_else(|e| panic!("{what} is kept on {name}: {e}"));
        }
    }
    let dir_a = w.store_a.federation_directory();
    for (peer, want) in [
        (&w.nb, MayReceive::Yes),
        (&nb2, MayReceive::Yes),
        (&w.nx, MayReceive::No),
    ] {
        let got = may_receive(dir_a.as_ref(), &p.file, &peer.pen.iss)
            .await
            .expect("row audience");
        assert_eq!(got, want, "the file row, asked for node {}", peer.pen.iss);
    }
    assert_eq!(offer(&w, &p, &nb2).await, "go", "the second node is served");

    // Printed, not asserted: the same device binds another node naming the
    // person (`iss` = the person, `kid` = its own key), in the room and at
    // `self`. Expected: the person's; comes with the next kernel.
    for (what, at) in [
        ("in the room", BindingScope::Community(&w.group)),
        ("at self", BindingScope::SelfScope),
    ] {
        let node = person(dsn_b, "node").await;
        let bd = owner_binding(
            &pen2,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &at,
            2_400,
        )
        .expect("binding naming the person");
        let bo = d2.engine.sign_draft(&bd).await.expect("sign");
        let bn = node
            .engine
            .sign_draft(&further_voice(&bo, &node.pen).expect("voice"))
            .await
            .expect("sign");
        for st in [&node.record, &bo, &bn] {
            for e in [&w.store_a, &w.store_b] {
                e.put_edition2_statement(st, None).await.expect("kept");
            }
        }
        let row = RowId::of_statement(&bo).expect("row id");
        let reading = ciris_persist::ask::seats::owner_reading(
            w.store_a.federation_directory().as_ref(),
            &node.pen.iss,
            &[row],
        )
        .await;
        let owner = reading.map(|r| r.owner);
        let (heard, go) = look(
            &w,
            &p,
            &node,
            &format!("a node bound {what} naming the person"),
        )
        .await;
        println!("naming the person, {what}: owner {owner:?}, room audience {heard}, offer {go}");
    }

    let holders = |me: &Person| {
        let e = w.store_a.clone();
        let me = me.pen.iss.clone();
        let file = p.file;
        async move {
            let Holders::Nodes(mut v) = e.file_holders(&me, &file).await.expect("holders") else {
                panic!("a file with holders");
            };
            v.sort();
            v
        }
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    if second_alone {
        let second = own_receipt(
            dir_a.as_ref(),
            &pen2,
            &p.file,
            CustodyState::Here,
            RoomVoice::Private(&occ_row.0),
            4_200,
        )
        .await
        .expect("here draft");
        let second = d2.engine.sign_draft(&second).await.expect("sign");
        w.store_a
            .put_edition2_statement(&second, None)
            .await
            .expect("the second device's receipt");
        assert_eq!(
            holders(&w.nx).await,
            sorted(vec![w.na.pen.iss.clone(), nb2.pen.iss.clone()]),
            "the second device's receipt alone names its node, not the first's"
        );
        return;
    }
    // The first device's receipt names the first device's node only.
    let first = own_receipt(
        dir_a.as_ref(),
        &w.rb.pen,
        &p.file,
        CustodyState::Here,
        RoomVoice::Private(&w.head_b.0),
        4_100,
    )
    .await
    .expect("here draft");
    let first = w.rb.engine.sign_draft(&first).await.expect("sign");
    w.store_a
        .put_edition2_statement(&first, None)
        .await
        .expect("the first device's receipt");
    assert_eq!(
        holders(&w.nx).await,
        sorted(vec![w.na.pen.iss.clone(), w.nb.pen.iss.clone()]),
        "the first device's receipt names the first node, not the second"
    );
    // The second device's receipt names the second device's node.
    let second = own_receipt(
        dir_a.as_ref(),
        &pen2,
        &p.file,
        CustodyState::Here,
        RoomVoice::Private(&occ_row.0),
        4_200,
    )
    .await
    .expect("here draft");
    let second = d2.engine.sign_draft(&second).await.expect("sign");
    w.store_a
        .put_edition2_statement(&second, None)
        .await
        .expect("the second device's receipt");
    assert_eq!(
        holders(&w.nx).await,
        sorted(vec![
            w.na.pen.iss.clone(),
            w.nb.pen.iss.clone(),
            nb2.pen.iss.clone()
        ]),
        "each device's receipt names its own node"
    );

    // A binding with two statements as the voice (the second device's and
    // the first device's) names no holder; every other read still answers.
    let nb3 = person(dsn_b, "node").await;
    let bd3 = owner_binding(
        &pen2,
        &nb3.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&w.group),
        2_300,
    )
    .expect("in-room binding");
    let bo3 = d2.engine.sign_draft(&bd3).await.expect("sign");
    let bo3_first =
        w.rb.engine
            .sign_draft(&further_voice(&bo3, &w.rb.pen).expect("voice"))
            .await
            .expect("sign");
    let bn3 = nb3
        .engine
        .sign_draft(&further_voice(&bo3, &nb3.pen).expect("voice"))
        .await
        .expect("sign");
    for st in [&nb3.record, &bo3, &bo3_first, &bn3] {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("kept");
    }
    assert_eq!(
        holders(&w.nx).await,
        sorted(vec![
            w.na.pen.iss.clone(),
            w.nb.pen.iss.clone(),
            nb2.pen.iss.clone()
        ]),
        "a binding with two owner statements names no holder, and the other reads answer"
    );
}

/// A further room key of the voice RB, seated in the room by a row of the
/// voice's list: the key's record, and the add by the voice and by the key.
/// Returns the statements, the record's row and the add's row.
async fn add_room_key(
    w: &Pair,
    dev: &Person,
    nonce: u8,
    head: &RowId,
    at: u64,
) -> (Vec<Vec<u8>>, RowId, RowId) {
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &w.group,
        &dev.pen.kid,
        &w.pb_iss,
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
            voice: Some(&w.rb.pen.iss),
        }),
        issuer: None,
    })
    .expect("room key record");
    let rec = dev.engine.sign_draft(&rec).await.expect("sign");
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let occ = occurrence(
        &w.rb.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &w.rb.pen.iss,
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
    let by_voice = w.rb.engine.sign_draft(&occ).await.expect("the voice signs");
    let by_dev = dev
        .engine
        .sign_draft(&further_voice(&by_voice, &dev.pen).expect("voice"))
        .await
        .expect("the key signs");
    let occ_row = RowId::of_statement(&by_voice).expect("row id");
    (vec![rec, by_voice, by_dev], rec_row, occ_row)
}

/// `dev` (a key of the voice RB) owns `node` in the room: the owner's
/// statement as the voice with the device's own key, and the node's.
async fn bind_in_room(
    w: &Pair,
    dev: &Person,
    node: &Person,
    at: u64,
    voice: bool,
) -> (Vec<Vec<u8>>, RowId) {
    // Two forms, both valid: the key signs as itself, or the device's key
    // signs with the voice as author (the form real rooms write).
    let pen = if voice {
        Pen {
            kid: dev.pen.kid,
            iss: w.rb.pen.iss.clone(),
        }
    } else {
        dev.pen.clone()
    };
    let bd = owner_binding(
        &pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&w.group),
        at,
    )
    .expect("in-room binding");
    let bo = dev.engine.sign_draft(&bd).await.expect("sign");
    let bn = node
        .engine
        .sign_draft(&further_voice(&bo, &node.pen).expect("voice"))
        .await
        .expect("sign");
    let row = RowId::of_statement(&bo).expect("row id");
    (vec![node.record.clone(), bo, bn], row)
}

/// A room key leaves the voice's list: one key of the list signs the
/// removal at the room, a second key signs it too.
#[allow(clippy::too_many_arguments)]
async fn remove_room_key(
    w: &Pair,
    target: &Person,
    first: &Person,
    second: &Person,
    head: &RowId,
    cites: &[[u8; 32]],
    tt: &[[u8; 32]],
    at: u64,
) -> Vec<Vec<u8>> {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let ignored = [0u8; 32];
    let pen = |p: &Person| Pen {
        kid: p.pen.kid,
        iss: w.rb.pen.iss.clone(),
    };
    let d = evict_device(
        &pen(first),
        &Eviction {
            placement: GrantPlacement::PrivateRoom(GroupKind::Community, &w.group, &ignored),
            identity_key_id: &w.rb.pen.iss,
            occurrence_key_id: &target.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &head.0,
            further_heads: &[],
            cites,
            trusted_through: tt,
            asserted_at_ms: at,
        },
    )
    .expect("eviction draft");
    let st1 = first.engine.sign_draft(&d).await.expect("first signs");
    let st2 = second
        .engine
        .sign_draft(&further_voice(&st1, &pen(second)).expect("voice"))
        .await
        .expect("second signs");
    vec![st1, st2]
}

/// The rows `trusted_through_of` collects for `target` (the tips of the rows
/// the key signed), less `leave_out`: a node binding the key signed stands
/// after the key's removal only where the removal names it or has it in its
/// past.
async fn tips_of(w: &Pair, target: &Person, leave_out: &RowId) -> (Vec<[u8; 32]>, bool) {
    let all = w
        .store_a
        .trusted_through_of(&target.pen.iss)
        .await
        .expect("trusted through");
    println!("trusted_through_of({}): {} rows", target.pen.iss, all.len());
    let had = all.contains(leave_out);
    (
        all.iter()
            .filter(|r| *r != leave_out)
            .map(|r| r.0)
            .collect(),
        had,
    )
}

async fn keep_everywhere(w: &Pair, what: &str, sts: &[Vec<u8>]) {
    for st in sts {
        for (name, e) in [("A", &w.store_a), ("B", &w.store_b)] {
            let out = e.put_edition2_statement(st, None).await;
            println!("{what} on {name}: {out:?}");
            let _ = out.unwrap_or_else(|e| panic!("{what} on {name}: {e}"));
        }
    }
}

/// What the sender's row audience and offer gate say of `peer`'s node.
async fn look(w: &Pair, p: &Posted, peer: &Person, what: &str) -> (bool, &'static str) {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let dir = w.store_a.federation_directory();
    let row = may_receive(dir.as_ref(), &p.file, &peer.pen.iss)
        .await
        .expect("row audience");
    let go = offer(w, p, peer).await;
    println!("{what}: row audience {row:?}, offer {go}");
    (row == MayReceive::Yes, go)
}

/// The keys the voice RB speaks through in the room, and what the Kernel says
/// of each signer of the removal row `ev`.
async fn voice_keys(w: &Pair, what: &str, ev: &[Vec<u8>], signers: &[&Person]) -> Vec<String> {
    use ciris_persist::ask::party::statement_voice_at;
    use ciris_persist::ask::seats::{concluded_room, group_id32};
    let dir = w.store_a.federation_directory();
    let gid = group_id32(&w.group).expect("a group id");
    let room = concluded_room(dir.as_ref(), &gid).await.expect("room");
    let keys: Vec<String> = room
        .keys_of()
        .get(&w.rb.pen.iss)
        .map(|k| k.iter().cloned().collect())
        .unwrap_or_default();
    println!("{what}: the voice's keys: {keys:?}");
    let row = RowId::of_statement(&ev[0]).expect("row id");
    for s in signers {
        let kid = ciris_verify_core::edition2::identity_ref(&s.pen.kid);
        let v = statement_voice_at(dir.as_ref(), &row, &kid, &w.rb.pen.iss, false).await;
        println!("{what}: the removal row's voice of {kid}: {v:?}");
    }
    keys
}

/// A voice of three room keys (F the first, A, B), a node for each, and a
/// file in the room. Cases:
/// 1. A signed N's binding; A is removed by F and B, the removal naming
///    that binding as trusted; N still receives (11: not named: N receives
///    nothing).
/// 2. B (a lost phone) has its node M; B is removed by F and A, the removal
///    leaving M's binding out: M receives nothing.
/// 3. B is removed naming M's binding: M still receives; then A ends M's
///    owner binding: M receives nothing, N still does.
/// 4. As 1, then the voice leaves the room: neither node receives.
async fn a_removed_room_keys_node(dsn: &str, dsn_b: &str, case: u8, voice: bool) {
    use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation};
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let a = person(dsn_b, "user").await;
    let b = person(dsn_b, "user").await;
    let n_a = person(dsn_b, "node").await;
    let n_b = person(dsn_b, "node").await;
    let (st_a, rec_a, occ_a) = add_room_key(&w, &a, 7, &w.head_b, 2_000).await;
    let (st_b, rec_b, occ_b) = add_room_key(&w, &b, 8, &occ_a, 2_400).await;
    let (bind_a, bind_a_row) = bind_in_room(&w, &a, &n_a, 2_800, voice).await;
    let (bind_b, bind_b_row) = bind_in_room(&w, &b, &n_b, 2_900, voice).await;
    for (what, sts) in [
        ("A's seat", &st_a),
        ("B's seat", &st_b),
        ("N's binding", &bind_a),
        ("M's binding", &bind_b),
    ] {
        keep_everywhere(&w, what, sts).await;
    }
    // A third key joins by the roster's count: A assents to B's add.
    let dir_a = w.store_a.federation_directory();
    let assent = ciris_persist::ask::moderation::roster_vote(
        dir_a.as_ref(),
        &a.pen,
        ciris_persist::ask::moderation::VoteState::Assent,
        &w.rb.pen.iss,
        &occ_b.0,
        &w.rb.pen.iss,
        None,
        2_500,
    )
    .await
    .expect("vote draft");
    let assent = a.engine.sign_draft(&assent).await.expect("A signs");
    let assent_row = RowId::of_statement(&assent).expect("row id");
    keep_everywhere(&w, "A's assent to B's seat", &[assent]).await;
    let p = post(&w).await;
    let cites = [w.head_b.0, rec_a.0, occ_a.0, rec_b.0, occ_b.0, assent_row.0];
    voice_keys(&w, "before any removal", &st_b, &[&a, &b]).await;
    println!(
        "keys: A {} B {} F {} (N {}, M {})",
        ciris_verify_core::edition2::identity_ref(&a.pen.kid),
        ciris_verify_core::edition2::identity_ref(&b.pen.kid),
        w.rb.pen.iss,
        n_a.pen.iss,
        n_b.pen.iss
    );
    let (n_ok, n_go) = look(&w, &p, &n_a, "N before any removal").await;
    let (m_ok, m_go) = look(&w, &p, &n_b, "M before any removal").await;
    assert!(n_ok && m_ok, "both nodes receive before any removal");
    assert_eq!(
        (n_go, m_go),
        ("go", "go"),
        "both nodes are offered the file before any removal"
    );

    let at = 5_000;
    match case {
        1 | 11 | 4 => {
            // A's removal names N's binding as trusted (cases 1 and 4): that
            // is what N's receiving rests on. Case 11 leaves it out: N does
            // not receive. Case 4: then the voice itself leaves the room, and
            // neither node receives.
            let all: Vec<[u8; 32]> = w
                .store_a
                .trusted_through_of(&a.pen.iss)
                .await
                .expect("trusted through")
                .iter()
                .map(|r| r.0)
                .collect();
            let (without, had) = tips_of(&w, &a, &bind_a_row).await;
            println!("trusted_through_of(A) holds N's binding: {had}");
            let tt = if case != 11 {
                assert!(had, "the tips of A's rows name the binding A signed");
                all
            } else {
                without
            };
            let ev = remove_room_key(&w, &a, &w.rb, &b, &occ_b, &cites, &tt, at).await;
            keep_everywhere(&w, "A's removal", &ev).await;
            let keys = voice_keys(&w, "after A's removal", &ev, &[&w.rb, &b]).await;
            assert!(
                !keys.contains(&a.pen.iss) && keys.contains(&b.pen.iss),
                "A left the voice's keys and B stays: {keys:?}"
            );
            let dir = w.store_a.federation_directory();
            let reading =
                ciris_persist::ask::seats::owner_reading(dir.as_ref(), &n_a.pen.iss, &[bind_a_row])
                    .await
                    .map(|r| (r.owner, r.live));
            println!("owner_reading(N, [its binding]) after A's removal: {reading:?}");
            let (n, go) = look(&w, &p, &n_a, "N after A is removed").await;
            if case == 1 || case == 4 {
                assert!(n, "N still receives: the removal names its binding");
                assert_eq!(go, "go", "and is offered the file");
            } else {
                assert!(
                    !n && go != "go",
                    "N receives nothing: the removal does not name its binding"
                );
            }
            if case == 4 {
                let leave = ciris_persist::ask::produce::resign(
                    &w.rb.pen,
                    GroupKind::Community,
                    &w.group,
                    &ciris_persist::ask::produce::ResignRefs::PrivateRoom {
                        head: &w.widening.0,
                        voice: &occ_b.0,
                        trusted_through: &[],
                    },
                    None,
                    at + 500,
                )
                .expect("resignation");
                let st = w.rb.engine.sign_draft(&leave).await.expect("voice signs");
                keep_everywhere(&w, "the voice's resignation", &[st]).await;
                let (n, go) = look(&w, &p, &n_a, "N after the voice left").await;
                assert!(!n && go != "go", "N receives nothing: its voice left");
                let (m, go) = look(&w, &p, &n_b, "M after the voice left").await;
                assert!(!m && go != "go", "M receives nothing: its voice left");
            }
        }
        2 | 3 => {
            // Case 3: the removal of the lost phone names the binding B
            // signed. Case 2 leaves it out: printed.
            let (without, had) = tips_of(&w, &b, &bind_b_row).await;
            println!("trusted_through_of(B) holds M's binding without being asked: {had}");
            let tt: Vec<[u8; 32]> = if case == 3 {
                w.store_a
                    .trusted_through_of(&b.pen.iss)
                    .await
                    .expect("trusted through")
                    .iter()
                    .map(|r| r.0)
                    .collect()
            } else {
                without
            };
            let ev = remove_room_key(&w, &b, &w.rb, &a, &occ_b, &cites, &tt, at).await;
            keep_everywhere(&w, "B's removal", &ev).await;
            let keys = voice_keys(&w, "after B's removal", &ev, &[&w.rb, &a]).await;
            assert!(
                !keys.contains(&b.pen.iss) && keys.contains(&a.pen.iss),
                "B left the voice's keys and A stays: {keys:?}"
            );
            let dir = w.store_a.federation_directory();
            let reading =
                ciris_persist::ask::seats::owner_reading(dir.as_ref(), &n_b.pen.iss, &[bind_b_row])
                    .await
                    .map(|r| (r.owner, r.live));
            println!("owner_reading(M, [its binding]) after B's removal: {reading:?}");
            let (m, go) = look(&w, &p, &n_b, "M after B is removed, binding standing").await;
            if case == 2 {
                assert!(
                    !m && go != "go",
                    "M receives nothing: the removal does not name its binding"
                );
            }
            if case == 3 {
                assert!(m, "M receives: the removal names its binding");
                let pen_a = Pen {
                    kid: a.pen.kid,
                    iss: w.rb.pen.iss.clone(),
                };
                let rv = revoke_owner_binding(
                    &pen_a,
                    &KeyRevocation {
                        revoked_key: &n_b.pen.iss,
                        revoked_after_ms: None,
                        placement: GrantPlacement::Group(GroupKind::Community, &w.group),
                        trusted_through: &[],
                        asserted_at_ms: at + 1_000,
                    },
                    &bind_b_row.0,
                )
                .expect("revocation draft");
                let st = a.engine.sign_draft(&rv).await.expect("A signs");
                keep_everywhere(&w, "the end of M's binding", &[st]).await;
                let (m, go) = look(&w, &p, &n_b, "M after its binding ends").await;
                assert!(
                    !m && go != "go",
                    "M receives nothing and is offered nothing"
                );
                let (n, go) = look(&w, &p, &n_a, "N after M's binding ends").await;
                assert!(n && go == "go", "N still receives");
            }
        }
        _ => unreachable!("the cases are 1, 11, 4, 2 and 3"),
    }
}

async fn a_removed_key_leaves_the_voices_other_nodes_receiving(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 1, false).await;
}

async fn a_removal_that_does_not_name_the_binding(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 11, false).await;
}

async fn a_removed_phones_node_receives_until_its_binding_ends(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 2, false).await;
}

async fn a_removed_phones_node_stops_when_its_binding_ends(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 3, false).await;
}

async fn a_voice_that_left_the_room_leaves_its_nodes_unserved(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 4, false).await;
}

async fn removal_1_as_the_voice(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 1, true).await;
}

async fn removal_11_as_the_voice(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 11, true).await;
}

async fn removal_2_as_the_voice(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 2, true).await;
}

async fn removal_3_as_the_voice(dsn: &str, dsn_b: &str) {
    a_removed_room_keys_node(dsn, dsn_b, 3, true).await;
}

/// The nodes' general bindings placed for everyone (`federation`): a member's
/// node is still served and takes the file.
async fn a_general_binding_for_everyone(dsn: &str, dsn_b: &str) {
    let w = pair_with(dsn, dsn_b, BindingScope::Federation).await;
    seed(&w).await;
    let p = post(&w).await;
    assert_eq!(offer(&w, &p, &w.nb).await, "go", "served");
    assert_eq!(receive(&w, &p).await, "go", "taken");
}

/// The general binding of a member's node ends (the person revokes it). What
/// the room answers is printed; the room's own binding is another axis.
async fn the_general_binding_ends(dsn: &str, dsn_b: &str) {
    use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation};
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    look(&w, &p, &w.nb, "the member's node with its general binding").await;
    let general = RowId::of_statement(&w.background[w.background.len() - 6]).expect("row id");
    let rv = revoke_owner_binding(
        &w.pb.pen,
        &KeyRevocation {
            revoked_key: &w.nb.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::SelfScope,
            trusted_through: &[],
            asserted_at_ms: 5_000,
        },
        &general.0,
    )
    .expect("revocation draft");
    let st = w.pb.engine.sign_draft(&rv).await.expect("the person signs");
    keep_everywhere(&w, "the end of the general binding", &[st]).await;
    let (row, go) = look(
        &w,
        &p,
        &w.nb,
        "the member's node after its general binding ends",
    )
    .await;
    // The everyday ending has no force in a private room: the node keeps its
    // own binding there.
    assert!(row, "the room's audience still holds the node");
    assert_eq!(go, "go", "the node is still offered the file");
}

/// A member ends its node's in-room binding: the node gets neither the rows
/// nor the files of the room any more.
async fn an_ended_in_room_binding_receives_nothing(dsn: &str, dsn_b: &str) {
    use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation};
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    let (row, go) = look(&w, &p, &w.nb, "the member's node, binding standing").await;
    assert!(
        row && go == "go",
        "the node receives while its binding stands"
    );
    let binding = RowId::of_statement(&w.background[w.background.len() - 2]).expect("row id");
    let rv = revoke_owner_binding(
        &w.rb.pen,
        &KeyRevocation {
            revoked_key: &w.nb.pen.iss,
            revoked_after_ms: None,
            placement: GrantPlacement::Group(GroupKind::Community, &w.group),
            trusted_through: &[],
            asserted_at_ms: 5_000,
        },
        &binding.0,
    )
    .expect("revocation draft");
    let st = w.rb.engine.sign_draft(&rv).await.expect("the member signs");
    keep_everywhere(&w, "the end of the in-room binding", &[st]).await;
    let (row, go) = look(&w, &p, &w.nb, "the member's node, binding ended").await;
    assert!(!row, "the room's rows no longer reach the node");
    assert_ne!(go, "go", "the room's files no longer reach the node");
}

/// A binding of the node in a room this store does not hold changes nothing
/// about what the node gets in the rooms it does hold.
async fn an_unknown_room_changes_nothing(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let p = post(&w).await;
    let unknown = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[w.rb.pen.iss.as_str()],
        1000,
        &[9u8; 32],
    );
    keep_everywhere(
        &w,
        "a binding in an unknown room",
        &in_room_binding(&w.rb, &w.nb, &unknown).await,
    )
    .await;
    let (row, go) = look(&w, &p, &w.nb, "the node with a binding in an unknown room").await;
    assert!(row && go == "go", "the node is served as before");
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        both!(@mod $name, $body, []);
    };
    ($name:ident, $body:ident, ignore = $why:literal) => {
        both!(@mod $name, $body, [#[ignore = $why]]);
    };
    (@mod $name:ident, $body:ident, [$($ign:tt)*]) => {
        mod $name {
            use super::*;
            #[test]
            $($ign)*
            fn sqlite() {
                big(|| $body("sqlite::memory:", "sqlite::memory:"));
            }
            #[cfg(feature = "postgres")]
            #[test]
            $($ign)*
            fn postgres() {
                big(|| async {
                    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                        return;
                    };
                    let Some((dsn_b, base_b, name_b)) = fresh_pg::fresh_pg().await else {
                        return;
                    };
                    $body(&dsn, &dsn_b).await;
                    fresh_pg::drop_pg(&base, &name).await;
                    fresh_pg::drop_pg(&base_b, &name_b).await;
                });
            }
        }
    };
}

both!(moves, a_private_rooms_file_moves_between_its_members_nodes);
both!(
    later_device,
    a_later_devices_room_key_puts_its_node_in_the_room
);
both!(
    outside_key,
    a_binding_by_a_key_outside_the_room_changes_nothing
);

both!(
    unheld_key,
    a_binding_by_a_key_nobody_holds_leaves_the_others_standing
);
both!(two_devices, a_persons_two_devices_hold_by_key);

both!(
    removal_1,
    a_removed_key_leaves_the_voices_other_nodes_receiving
);
both!(
    removal_2,
    a_removed_phones_node_receives_until_its_binding_ends
);
both!(removal_3, a_removed_phones_node_stops_when_its_binding_ends);
both!(removal_1b, a_removal_that_does_not_name_the_binding);
both!(
    removal_4,
    a_voice_that_left_the_room_leaves_its_nodes_unserved
);
both!(general_for_everyone, a_general_binding_for_everyone);
both!(general_ended, the_general_binding_ends);
both!(ended_in_room, an_ended_in_room_binding_receives_nothing);
both!(unknown_room, an_unknown_room_changes_nothing);
both!(
    two_devices_voice,
    a_persons_two_devices_hold_by_key_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
both!(
    removal_1_voice,
    removal_1_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
both!(
    removal_1b_voice,
    removal_11_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
both!(
    removal_2_voice,
    removal_2_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
both!(
    removal_3_voice,
    removal_3_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
both!(second_receipt_alone, second_devices_receipt_alone);
both!(
    second_receipt_alone_voice,
    second_devices_receipt_alone_as_the_voice,
    ignore = "needs Kernel 0.7.4: a second key signing as the person is read as the person's"
);
