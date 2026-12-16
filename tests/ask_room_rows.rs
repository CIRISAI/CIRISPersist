//! v62.0.5 -- a ROOM's content row is served to the node of a member of the
//! room and to no other: `ask::audience::may_receive` over a real store, both
//! backends. Postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::may_receive;
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::ask::produce::{
    accept_invitation, content_withdraw, counted_removal, counted_widening, propose_member,
    Retraction,
};
use ciris_persist::ask::produce::{
    content_row, found_room, further_voice, key_record, owner_binding, BindingScope, Change,
    ContentFacts, Founder, Founding, GroupKind, KeyRecord, Pen, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "addr-occ").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("addr-occ-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("addr-occ".into()),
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

/// A private pair room as Server makes it: founder room key RA (a voice of
/// person PA), invitee room key RB (person PB); the nodes NA, NB own their
/// room keys in-room; NX is a stranger's node.
struct Pair {
    store_a: Engine,
    store_b: Engine,
    group: String,
    founding: RowId,
    head_a: RowId,
    head_b: RowId,
    ra: Person,
    rb: Person,
    na: Person,
    nb: Person,
    nx: Person,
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
    let mut background: Vec<Vec<u8>> = [&na, &nb, &nx, &pa, &pb]
        .iter()
        .map(|p| p.record.clone())
        .collect();
    background.extend([rec_a, rec_b, fst, prop_st, acc_st, wid_st]);
    background.extend(in_room_binding(&ra, &na, &group).await);
    background.extend(in_room_binding(&rb, &nb, &group).await);
    let (store_a, store_b) = (na.engine.clone(), nb.engine.clone());
    Pair {
        store_a,
        store_b,
        group,
        founding,
        head_a,
        head_b,
        ra,
        rb,
        na,
        nb,
        nx,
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

struct Chat {
    signed: Vec<u8>,
    presented: Vec<u8>,
    row: RowId,
    minted: usize,
}

/// A chat row authored by room key `by` (voiced by `head`) in the pair's room.
async fn chat(w: &Pair, by: &Person, head: &RowId, at: u64) -> Chat {
    let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("hi".into()))]);
    chat_of(w, by, head, at, "chat:message:v1", &body).await
}

/// A blind row of `dimension` authored by room key `by` in the pair's room.
async fn chat_of(
    w: &Pair,
    by: &Person,
    head: &RowId,
    at: u64,
    dimension: &str,
    body: &Value,
) -> Chat {
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.founding.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Private(&head.0),
        asserted_at_ms: at,
    };
    let blind = content_row(&by.pen, dimension, body, &facts).expect("blind row");
    let signed = by.engine.sign_draft(&blind.draft).await.expect("sign");
    let presented = ciris_persist::federation::erasable::with_disclosures(
        &signed,
        &blind.disclosures.disclosures,
    )
    .expect("present");
    let row = RowId::of_statement(&signed).unwrap();
    Chat {
        minted: blind.disclosures.disclosures.len(),
        signed,
        presented,
        row,
    }
}

/// One direction of the chat: `author` (on `from`, its node `from_node`)
/// sends to `to_node` at `to`. The row leaves `from` WITH its disclosures
/// for the member's node and bare for a stranger's; once the member's node
/// keeps it, its body opens there (the set is held), and it is served on.
async fn one_way(
    w: &Pair,
    author: &Person,
    head: &RowId,
    from: &Engine,
    from_node: &Person,
    to: &Engine,
    to_node: &Person,
) {
    let c = chat(w, author, head, 3_000).await;
    assert!(c.minted > 0, "the row is blind: it minted disclosures");
    from.put_edition2_statement(&c.presented, None)
        .await
        .expect("author's put");
    let dir = from.federation_directory();
    assert_eq!(
        may_receive(dir.as_ref(), &c.row, &to_node.pen.iss)
            .await
            .expect("may_receive"),
        ciris_persist::ask::audience::MayReceive::Yes,
        "a room row is Yes for the node of a member"
    );
    assert_eq!(
        may_receive(dir.as_ref(), &c.row, &w.nx.pen.iss)
            .await
            .expect("may_receive"),
        ciris_persist::ask::audience::MayReceive::No,
        "a room row is No for a stranger's node"
    );
    let to_member = from
        .statement_for_peer(&to_node.pen.iss, &c.row)
        .await
        .expect("statement_for_peer")
        .expect("held");
    let refused = from
        .statement_for_peer(&w.nx.pen.iss, &c.row)
        .await
        .expect_err("a stranger's node is not sent a room's row");
    assert!(
        matches!(
            refused,
            ciris_persist::ask::disclosures::DisclosureError::NotSent("not_audience")
        ),
        "the Kernel's reason: {refused:?}"
    );
    assert!(
        to_member.len() > c.signed.len(),
        "the member's node is sent the disclosures"
    );
    to.apply_replicated_statement_from(&to_member, &c.row.0, &from_node.pen.iss)
        .await
        .expect("the member's node keeps it");
    match to
        .fetch_disclosures(&from_node.pen.iss, &c.row)
        .await
        .expect("fetch")
    {
        Fetched::Disclosed(set) => assert_eq!(
            set.disclosures.len(),
            c.minted,
            "the body opens on the member's node"
        ),
        other => panic!("the member's node does not hold the set: {other:?}"),
    }
}

async fn private_pair_both_ways(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    one_way(&w, &w.ra, &w.head_a, &w.store_a, &w.na, &w.store_b, &w.nb).await;
    one_way(&w, &w.rb, &w.head_b, &w.store_b, &w.nb, &w.store_a, &w.na).await;
}

/// The node is a member's only through the in-room binding: without it the
/// answer is No; once the binding is held it is Yes.
async fn binding_makes_the_node(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    // Everything except NB's in-room binding (the last two rows).
    let n = w.background.len();
    for st in &w.background[..n - 2] {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("bg");
    }
    let c = chat(&w, &w.ra, &w.head_a, 3_000).await;
    w.store_a
        .put_edition2_statement(&c.presented, None)
        .await
        .expect("put");
    let dir = w.store_a.federation_directory();
    let ask = |who: &str| {
        let dir = dir.clone();
        let row = c.row;
        let who = who.to_owned();
        async move {
            may_receive(dir.as_ref(), &row, &who)
                .await
                .expect("may_receive")
        }
    };
    assert_ne!(
        ask(&w.nb.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::Yes,
        "without the binding NB is not known as a member's node"
    );
    for st in &w.background[n - 2..] {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("bg");
    }
    assert_eq!(
        ask(&w.nb.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::Yes,
        "with the binding held, NB is Yes"
    );
    // A node bound in the room by a key that is NOT in the roster is No.
    let rx = person(dsn, "user").await;
    w.store_a
        .put_edition2_statement(&rx.record, None)
        .await
        .expect("rx");
    for st in in_room_binding(&rx, &w.nx, &w.group).await {
        w.store_a
            .put_edition2_statement(&st, None)
            .await
            .expect("bind");
    }
    assert_eq!(
        ask(&w.nx.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::No,
        "a node bound by a non-member is No"
    );
}

/// A third member joins the pair's room: RC (person PC), its node NC bound
/// in-room. Returns the statements (not yet held anywhere) and the widening.
struct Joiner {
    rc: Person,
    nc: Person,
    widening: RowId,
    rows: Vec<Vec<u8>>,
}

async fn joiner(w: &Pair, dsn: &str) -> Joiner {
    let nc = person(dsn, "node").await;
    let pc = person(dsn, "user").await;
    let rc = person(dsn, "user").await;
    let (rec_c, head_c) = room_key(&rc, &w.group, &pc.pen.iss, 7, 1_500).await;
    let prop = propose_member(
        &w.ra.pen,
        &rc.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.founding.0,
            role: None,
            asserted_at_ms: 1_600,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Private(&w.head_a.0),
        },
    )
    .expect("proposal");
    let prop_st = w.ra.engine.sign_draft(&prop).await.expect("sign");
    let prop_row = RowId::of_statement(&prop_st).unwrap();
    let acc = accept_invitation(
        &rc.pen,
        GroupKind::Community,
        &w.group,
        &prop_row.0,
        None,
        &RoomVoice::Private(&head_c.0),
        1_700,
    )
    .expect("acceptance");
    let acc_st = rc.engine.sign_draft(&acc).await.expect("sign");
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    let wid = counted_widening(
        &w.ra.pen,
        &Change {
            kind: GroupKind::Community,
            group: &w.group,
            member: &rc.pen.iss,
            head: &w.founding.0,
            effective_at_ms: 1_800,
            asserted_at_ms: 1_800,
            voice: RoomVoice::Private(&w.head_a.0),
        },
        &acc_row.0,
        None,
        1_800,
    )
    .expect("widening");
    let wid_st = w.ra.engine.sign_draft(&wid).await.expect("sign");
    let widening = RowId::of_statement(&wid_st).unwrap();
    let mut rows = vec![
        nc.record.clone(),
        pc.record.clone(),
        rec_c,
        prop_st,
        acc_st,
        wid_st,
    ];
    rows.extend(in_room_binding(&rc, &nc, &w.group).await);
    Joiner {
        rc,
        nc,
        widening,
        rows,
    }
}

/// A member who joins AFTER a row was posted is served it (the concluded
/// roster now, CC 5.2): the roster now is the cut, not the row's day.
async fn later_member_is_served(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let c = chat(&w, &w.ra, &w.head_a, 1_450).await;
    w.store_a
        .put_edition2_statement(&c.presented, None)
        .await
        .expect("put");
    let j = joiner(&w, dsn).await;
    let dir = w.store_a.federation_directory();
    let before = may_receive(dir.as_ref(), &c.row, &j.nc.pen.iss)
        .await
        .expect("may_receive");
    assert_ne!(before, ciris_persist::ask::audience::MayReceive::Yes);
    for st in &j.rows {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("join");
    }
    assert_eq!(
        may_receive(dir.as_ref(), &c.row, &j.nc.pen.iss)
            .await
            .expect("may_receive"),
        ciris_persist::ask::audience::MayReceive::Yes,
        "a later joiner's node is served the earlier row"
    );
}

/// A removed member is owed nothing further: once the roster concludes
/// without RB (removed by the other two voices), its node is No (CC 5.2).
async fn evicted_member_is_not_served(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let j = joiner(&w, dsn).await;
    for st in &j.rows {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("join");
    }
    let c = chat(&w, &w.ra, &w.head_a, 3_000).await;
    w.store_a
        .put_edition2_statement(&c.presented, None)
        .await
        .expect("put");
    let dir = w.store_a.federation_directory();
    let ask = |who: &str| {
        let dir = dir.clone();
        let who = who.to_owned();
        let row = c.row;
        async move {
            may_receive(dir.as_ref(), &row, &who)
                .await
                .expect("may_receive")
        }
    };
    assert_eq!(
        ask(&w.nb.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::Yes
    );
    let change = Change {
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.rb.pen.iss,
        head: &j.widening.0,
        effective_at_ms: 2_000,
        asserted_at_ms: 2_000,
        voice: RoomVoice::Private(&w.head_a.0),
    };
    let rm = counted_removal(&w.ra.pen, &change, 2_000, &[], None).expect("removal");
    let rm_a = w.ra.engine.sign_draft(&rm).await.expect("sign");
    let rm_c =
        j.rc.engine
            .sign_draft(&further_voice(&rm_a, &j.rc.pen).expect("voice"))
            .await
            .expect("sign");
    for st in [&rm_a, &rm_c] {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("removal kept");
    }
    assert_eq!(
        ask(&w.nb.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::No,
        "an evicted member's node is owed nothing further"
    );
    assert_eq!(
        ask(&w.na.pen.iss).await,
        ciris_persist::ask::audience::MayReceive::Yes,
        "a remaining member is still served"
    );
}

/// A row held BARE because the receiver's own in-room binding was not yet
/// held: once the binding lands the receiver WANTS the set
/// (`disclosures_wanted_since`), the sender serves it (`fetch_disclosures`)
/// and the receiver keeps it (`put_disclosures`), so the body opens.
async fn late_binding_set_is_fetched(dsn: &str, dsn_b: &str) {
    let w = pair(dsn, dsn_b).await;
    let n = w.background.len();
    for st in &w.background {
        w.store_a
            .put_edition2_statement(st, None)
            .await
            .expect("bg a");
    }
    for st in &w.background[..n - 2] {
        w.store_b
            .put_edition2_statement(st, None)
            .await
            .expect("bg b");
    }
    let c = chat(&w, &w.ra, &w.head_a, 3_000).await;
    w.store_a
        .put_edition2_statement(&c.presented, None)
        .await
        .expect("a");
    w.store_b
        .put_edition2_statement(&c.signed, None)
        .await
        .expect("b holds it bare");
    let (wanted, _) = w
        .store_b
        .disclosures_wanted_since(&w.nb.pen.iss, None, 1_000)
        .await
        .expect("wanted");
    assert!(!wanted.contains(&c.row), "no binding: nothing is owed yet");
    for st in &w.background[n - 2..] {
        w.store_b
            .put_edition2_statement(st, None)
            .await
            .expect("binding");
    }
    let (wanted, _) = w
        .store_b
        .disclosures_wanted_since(&w.nb.pen.iss, None, 1_000)
        .await
        .expect("wanted");
    assert!(
        wanted.contains(&c.row),
        "the binding landed: the set is wanted"
    );
    let Fetched::Disclosed(set) = w
        .store_a
        .fetch_disclosures(&w.nb.pen.iss, &c.row)
        .await
        .expect("fetch")
    else {
        panic!("the sender does not serve the set");
    };
    let kept = w
        .store_b
        .put_disclosures(&w.na.pen.iss, &c.row, &set)
        .await
        .expect("keep");
    assert!(
        matches!(kept, ciris_persist::ask::disclosures::KeepOutcome::Kept { ref stored, .. } if stored.len() == c.minted),
        "the set is kept: {kept:?}"
    );
    let (wanted, _) = w
        .store_b
        .disclosures_wanted_since(&w.nb.pen.iss, None, 1_000)
        .await
        .expect("wanted");
    assert!(!wanted.contains(&c.row), "nothing left to want");
}

/// A row of a family whose withdrawal drops nothing, with a blind member,
/// withdrawn by its signer: the statement is served bare, a presented set is
/// not kept, and the row is not wanted.
async fn withdrawn_row_presents_no_set(dsn: &str, dsn_b: &str) {
    withdrawn_of(dsn, dsn_b, "partner_role:advisor:v1", "note").await;
}

/// The same for a chat row (its withdrawal descends to its bytes).
async fn withdrawn_chat_presents_no_set(dsn: &str, dsn_b: &str) {
    withdrawn_of(dsn, dsn_b, "chat:message:v1", "text").await;
}

async fn withdrawn_of(dsn: &str, dsn_b: &str, dimension: &str, field: &str) {
    let w = pair(dsn, dsn_b).await;
    seed(&w).await;
    let body = Value::Map(vec![(Value::Text(field.into()), Value::Text("hi".into()))]);
    let c = chat_of(&w, &w.ra, &w.head_a, 3_000, dimension, &body).await;
    assert!(c.minted > 0, "assert the row is blind");
    w.store_a
        .put_edition2_statement(&c.presented, None)
        .await
        .unwrap_or_else(|e| panic!("assert a put: {e:?}"));
    w.store_b
        .put_edition2_statement(&c.signed, None)
        .await
        .unwrap_or_else(|e| panic!("assert b put: {e:?}"));
    let Fetched::Disclosed(set) = w
        .store_a
        .fetch_disclosures(&w.nb.pen.iss, &c.row)
        .await
        .expect("fetch")
    else {
        panic!("assert the sender does not serve the set before the withdrawal");
    };
    assert!(!set.disclosures.is_empty(), "assert a set before");
    let (wanted, _) = w
        .store_b
        .disclosures_wanted_since(&w.nb.pen.iss, None, 1_000)
        .await
        .expect("wanted");
    assert!(
        wanted.contains(&c.row),
        "assert wanted before the withdrawal"
    );
    let wd = content_withdraw(
        &w.ra.pen,
        &Retraction {
            target_statement: &c.signed,
            head: &w.founding.0,
            voice: RoomVoice::Private(&w.head_a.0),
            asserted_at_ms: 4_000,
        },
    )
    .expect("withdraw draft");
    let wd = w.ra.engine.sign_draft(&wd).await.expect("sign");
    for e in [&w.store_a, &w.store_b] {
        e.put_edition2_statement(&wd, None)
            .await
            .unwrap_or_else(|e| panic!("assert withdrawal put: {e:?}"));
    }
    match w
        .store_a
        .fetch_disclosures(&w.nb.pen.iss, &c.row)
        .await
        .expect("fetch")
    {
        // a withdrawn row is refused to a member: the fetch serves no set
        Fetched::No => {}
        Fetched::Disclosed(s) => assert!(s.disclosures.is_empty(), "assert fetch serves no set"),
        other => panic!("assert fetch: {other:?}"),
    }
    // The copy route answers for a withdrawn row; where it offers the
    // statement, it goes bare.
    match w.store_a.statement_for_peer(&w.nb.pen.iss, &c.row).await {
        Ok(Some(sent)) => assert_eq!(
            sent.len(),
            c.signed.len(),
            "assert the statement is served bare"
        ),
        Ok(None) => {}
        Err(ciris_persist::ask::disclosures::DisclosureError::NotSent(_)) => {}
        Err(e) => panic!("assert statement_for_peer: {e:?}"),
    }
    let kept = w
        .store_b
        .put_disclosures(&w.na.pen.iss, &c.row, &set)
        .await
        .expect("keep");
    assert!(
        matches!(
            kept,
            ciris_persist::ask::disclosures::KeepOutcome::Withdrawn
                | ciris_persist::ask::disclosures::KeepOutcome::NotInAudience
        ),
        "assert no set is kept: {kept:?}"
    );
    let (wanted, _) = w
        .store_b
        .disclosures_wanted_since(&w.nb.pen.iss, None, 1_000)
        .await
        .expect("wanted");
    assert!(!wanted.contains(&c.row), "assert not wanted after");
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[test]
            fn sqlite() {
                big(|| $body("sqlite::memory:", "sqlite::memory:"));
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
                    $body(&dsn, &dsn_b).await;
                    fresh_pg::drop_pg(&base, &name).await;
                    fresh_pg::drop_pg(&base_b, &name_b).await;
                });
            }
        }
    };
}

both!(private_pair, private_pair_both_ways);
both!(binding_decides, binding_makes_the_node);
both!(later_joiner, later_member_is_served);
both!(evicted, evicted_member_is_not_served);
both!(late_binding, late_binding_set_is_fetched);
both!(withdrawn_no_set, withdrawn_row_presents_no_set);
both!(withdrawn_chat_no_set, withdrawn_chat_presents_no_set);
