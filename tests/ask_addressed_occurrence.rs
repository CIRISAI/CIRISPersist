//! v62.0.5 (Server#921; CC 2.1, CC 5.4.6, CC 6.1.9) -- an ADDRESSED
//! occurrence (`identity:occurrence` at `self` with `for_key_id`) is served to
//! the one peer it addresses and to nobody else: `ask::audience::may_receive`
//! over a real store, both backends. Postgres runs on a database of its own
//! when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/verdict_log.rs"]
mod verdict_log;

#[path = "common/grant_all.rs"]
mod grant_all;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, may_receive_many, MayReceive};
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, key_grant, propose_member, Change, Founder,
    Founding, GrantAt, GrantAxis, GroupKind, Proposal, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, owner_binding, BindingScope, KeyRecord, Occurrence,
    OccurrenceKind, OccurrenceTransport, Pen,
};
use ciris_persist::ask::seats::devices_of;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// `owner` binds `node` (the node voices it too).
async fn bind_node(store: &Engine, owner: &Person, node: &Person) -> RowId {
    bind_node_at(store, owner, node, 500).await
}

/// [`bind_node`] at `at_ms`: an owner that is a later device speaks only from
/// its own key record's instant, so it binds after that.
async fn bind_node_at(store: &Engine, owner: &Person, node: &Person, at_ms: u64) -> RowId {
    let bd = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at_ms,
    )
    .expect("binding");
    let o = owner.engine.sign_draft(&bd).await.expect("sign");
    let n = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("sign");
    let id = put(store, &o).await;
    put(store, &n).await;
    id
}

/// What the addressed occurrence names.
struct Named {
    head: RowId,
    cites: Vec<RowId>,
}

/// `p` adds `dev` as a device at `self`, addressed to `to` where given; the
/// row's id.
async fn occurrence_of(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    to: Option<&str>,
    named: &Named,
) -> RowId {
    let cites: Vec<[u8; 32]> = named.cites.iter().map(|c| c.0).collect();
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
            head: &named.head.0,
            further_heads: &[],
            cites: &cites,
            room_binding_xwing_pubkey: None,
            for_key_id: to,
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

struct World {
    store: Engine,
    a: Person,
    b: Person,
    c: Person,
    na: Person,
    nc: Person,
    d: Person,
    /// B's device `d`: its first (self, unaddressed) occurrence.
    first: RowId,
    /// The owner binding of `nc` (at `federation`).
    federation_binding: RowId,
    b_head: RowId,
    dev_record: RowId,
}

/// A owns node NA; C owns node NC; B has a device D (a self occurrence).
async fn world(dsn: &str) -> World {
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let c = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let nc = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let store = na.engine.clone();
    for p in [&a, &b, &c, &na, &nc] {
        put(&store, &p.record).await;
    }
    // The device's own record is issued by B.
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    let dev_record = put(
        &store,
        &d.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    bind_node(&store, &a, &na).await;
    let federation_binding = bind_node(&store, &c, &nc).await;
    let b_head = RowId::of_statement(&b.record).unwrap();
    let first = occurrence_of(
        &store,
        &b,
        &d,
        2_000,
        None,
        &Named {
            head: b_head,
            cites: vec![dev_record],
        },
    )
    .await;
    World {
        store,
        a,
        b,
        c,
        na,
        nc,
        d,
        first,
        federation_binding,
        b_head,
        dev_record,
    }
}

async fn ask(w: &World, row: &RowId, peer: &Person) -> MayReceive {
    let dir = w.store.federation_directory();
    may_receive(dir.as_ref(), row, &peer.pen.iss)
        .await
        .expect("read")
}

/// B's device `d` listed once and live.
async fn d_listed_once(w: &World) -> usize {
    let dir = w.store.federation_directory();
    devices_of(
        dir.as_ref(),
        &w.b.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices")
    .iter()
    .filter(|x| x.key == w.d.pen.iss)
    .count()
}

/// B adds an occurrence of the SAME device addressed to A's PERSON (the
/// path Server#921 takes): A's node (A owns it) may be served it, a third
/// node may not, A's own key may, a third person may not. The device is still
/// listed once.
async fn addressed_to_a_person(dsn: &str) {
    let w = world(dsn).await;
    assert_eq!(d_listed_once(&w).await, 1);
    // The refs the door wants: `head` a held row of B's roster (B's key
    // record, or its newest occurrence row); `cites` the device's record is
    // optional, and nothing names the addressed owner binding.
    let addressed = occurrence_of(
        &w.store,
        &w.b,
        &w.d,
        3_000,
        Some(&w.a.pen.iss),
        &Named {
            head: w.b_head,
            cites: vec![],
        },
    )
    .await;
    assert_eq!(
        ask(&w, &addressed, &w.na).await,
        MayReceive::Yes,
        "A's node"
    );
    assert_eq!(
        ask(&w, &addressed, &w.nc).await,
        MayReceive::No,
        "a third node"
    );
    assert_eq!(ask(&w, &addressed, &w.a).await, MayReceive::Yes, "A itself");
    assert_eq!(
        ask(&w, &addressed, &w.c).await,
        MayReceive::No,
        "a third person"
    );
    assert_eq!(d_listed_once(&w).await, 1, "the roster is not edited");
    // The same, naming the newest occurrence row as `head` and citing the
    // device record: also admitted, also addressed.
    let again = occurrence_of(
        &w.store,
        &w.b,
        &w.d,
        4_000,
        Some(&w.a.pen.iss),
        &Named {
            head: w.first,
            cites: vec![w.dev_record],
        },
    )
    .await;
    assert_eq!(ask(&w, &again, &w.na).await, MayReceive::Yes);
    assert_eq!(ask(&w, &again, &w.nc).await, MayReceive::No);
    assert_eq!(d_listed_once(&w).await, 1);
}

/// Addressed to a NODE key: Yes for that node, No for another.
async fn addressed_to_a_node(dsn: &str) {
    let w = world(dsn).await;
    let row = occurrence_of(
        &w.store,
        &w.b,
        &w.d,
        3_000,
        Some(&w.na.pen.iss),
        &Named {
            head: w.b_head,
            cites: vec![],
        },
    )
    .await;
    assert_eq!(ask(&w, &row, &w.na).await, MayReceive::Yes, "the addressee");
    assert_eq!(ask(&w, &row, &w.nc).await, MayReceive::No, "another node");
}

/// What the read does NOT change: the unaddressed self occurrence is not
/// served to a node outside B's self, and a commons row is still Yes.
async fn unaddressed_and_commons(dsn: &str) {
    let w = world(dsn).await;
    let r = ask(&w, &w.first, &w.nc).await;
    assert_eq!(
        r,
        MayReceive::No,
        "an unaddressed self row is not for a stranger: {r:?}"
    );
    let r = ask(&w, &w.first, &w.na).await;
    assert_eq!(r, MayReceive::No, "nor for a node of A: {r:?}");
    // C's node binding at `federation` is commons: Yes for everyone.
    assert_eq!(ask(&w, &w.federation_binding, &w.na).await, MayReceive::Yes);
    assert_eq!(ask(&w, &w.federation_binding, &w.nc).await, MayReceive::Yes);
    // `may_receive_many` agrees with the per-row answers.
    let addressed = occurrence_of(
        &w.store,
        &w.b,
        &w.d,
        3_000,
        Some(&w.a.pen.iss),
        &Named {
            head: w.b_head,
            cites: vec![],
        },
    )
    .await;
    let rows = [w.first, w.federation_binding, addressed];
    let dir = w.store.federation_directory();
    let many = may_receive_many(dir.as_ref(), &rows, &w.na.pen.iss)
        .await
        .expect("many");
    for (id, got) in many {
        assert_eq!(got, ask(&w, &id, &w.na).await);
    }
}

/// THE SENDER'S OWN NODE holds the addressed rows it makes (Server#921): B
/// owns node NB by a binding at `self` (taken through
/// `submit_owner_binding`, as a claim does). On NB, B's occurrence of its
/// device addressed to A's person is kept, and so is the node's own voice
/// over an addressed owner binding.
async fn the_senders_node_keeps_its_addressed_rows(dsn: &str) {
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let store = nb.engine.clone();
    for p in [&a, &b, &nb] {
        put(&store, &p.record).await;
    }
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    put(
        &store,
        &d.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    let bd = owner_binding(
        &b.pen,
        &nb.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        500,
    )
    .expect("binding");
    let o = b.engine.sign_draft(&bd).await.expect("sign");
    let out = store.submit_owner_binding(&o).await.expect("claimed");
    assert!(out.is_seated(), "the claim seats: {out:?}");
    let b_head = RowId::of_statement(&b.record).unwrap();
    // The addressed occurrence, put on B's own node.
    occurrence_of(
        &store,
        &b,
        &d,
        3_000,
        Some(&a.pen.iss),
        &Named {
            head: b_head,
            cites: vec![],
        },
    )
    .await;
    // The addressed owner binding and the node's voice over it.
    let abd = ciris_persist::ask::produce::owner_binding_for(
        &b.pen,
        &nb.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &a.pen.iss,
            contact_code: None,
        }),
        3_500,
    )
    .expect("addressed binding");
    let ao = b.engine.sign_draft(&abd).await.expect("sign");
    put(&store, &ao).await;
    let voice = nb
        .engine
        .sign_draft(&further_voice(&ao, &nb.pen).expect("voice"))
        .await
        .expect("node signs");
    put(&store, &voice).await;
}

/// v62.3.0 (CIRISServer#942, Server's question 6) — a node of a device B adds
/// AFTER B wrote an addressed owner binding receives that binding: the
/// audience is B's self as the receiving node reads it now, not the node
/// that wrote it. On the later device's node ND (owned by D, B's added
/// device), B's binding of its first node NB addressed to contact A, with
/// the code it was added from, is kept, and `contacts_of(B)` lists A there.
async fn a_later_devices_node_receives_the_addressed_binding(dsn: &str) {
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let nd = person(dsn, "node").await;
    // The receiving node is the LATER device's node.
    let store = nd.engine.clone();
    for p in [&a, &b, &nb, &nd] {
        put(&store, &p.record).await;
    }
    // B's first node, bound before the device exists.
    bind_node(&store, &b, &nb).await;
    // B's addressed binding of NB, written on NB before the device is added.
    let abd = ciris_persist::ask::produce::owner_binding_for(
        &b.pen,
        &nb.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &a.pen.iss,
            contact_code: Some("CIRIS-V4-LATERDEVICE"),
        }),
        1_500,
    )
    .expect("addressed binding");
    let ao = b.engine.sign_draft(&abd).await.expect("sign");
    let ao_voice = nb
        .engine
        .sign_draft(&further_voice(&ao, &nb.pen).expect("voice"))
        .await
        .expect("node signs");
    // Later: B adds device D, and D owns node ND.
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    let dev_record = put(
        &store,
        &d.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    let b_head = RowId::of_statement(&b.record).unwrap();
    occurrence_of(
        &store,
        &b,
        &d,
        2_000,
        None,
        &Named {
            head: b_head,
            cites: vec![dev_record],
        },
    )
    .await;
    // D owns ND from after its device occurrence (2_000): it speaks only from
    // its key record (1_000).
    let d_as_b = Person {
        engine: d.engine.clone(),
        pen: Pen {
            kid: d.pen.kid,
            iss: b.pen.iss.clone(),
        },
        record: d.record.clone(),
        key: d.key.clone(),
    };
    bind_node_at(&store, &d_as_b, &nd, 2_100).await;
    // Now the addressed binding reaches ND: kept, not refused as
    // `federation_addressed_not_recipient`.
    for (what, st) in [("B's voice", &ao), ("NB's voice", &ao_voice)] {
        let out = store.put_edition2_statement(st, None).await;
        println!("the addressed binding, {what}, on ND: {out:?}");
        let _ = out.unwrap_or_else(|e| panic!("ND is in B's self and keeps it ({what}): {e}"));
    }
    let dir = store.federation_directory();
    let cs = ciris_persist::ask::person::contacts_of(dir.as_ref(), &b.pen.iss)
        .await
        .expect("contacts");
    assert!(
        cs.iter().any(|c| c.contact == a.pen.iss
            && c.contact_code.as_deref() == Some("CIRIS-V4-LATERDEVICE")
            && c.node == nb.pen.iss),
        "the later device's node lists B's contact: {cs:?}"
    );
}

/// v62.3.0 (CIRISServer#942) — the SENDING side of the same question, in the
/// row shape Server's harness holds (there the binding reached the contact
/// and never the owner's later device: the presenting signer of an owner
/// binding is the bound node, and the audience read did not count a second
/// node of the same owner as that node's self): on P's first node NB, the rows P wrote at
/// `self` about that node (its owner binding at `self`, and the one addressed
/// to a contact) are served to the node ND of P's later device, which P owns
/// by a binding at `federation`. `may_receive` answers `Yes` for ND, and
/// `person_rows(P, ND)` lists them.
async fn the_first_node_serves_a_later_devices_node(dsn: &str) {
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let nd = person(dsn, "node").await;
    let store = nb.engine.clone();
    for p in [&a, &b, &nb, &nd] {
        put(&store, &p.record).await;
    }
    bind_node(&store, &b, &nb).await;
    let scopes = ["infra:serve".to_owned()];
    let self_draft =
        owner_binding(&b.pen, &nb.pen.iss, &scopes, &BindingScope::SelfScope, 600).expect("self");
    let addressed_draft = ciris_persist::ask::produce::owner_binding_for(
        &b.pen,
        &nb.pen.iss,
        &scopes,
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &a.pen.iss,
            contact_code: Some("CIRIS-V4-FIRSTNODE"),
        }),
        1_500,
    )
    .expect("addressed");
    let mut ids = Vec::new();
    for draft in [&self_draft, &addressed_draft] {
        let o = b.engine.sign_draft(draft).await.expect("sign");
        let v = nb
            .engine
            .sign_draft(&further_voice(&o, &nb.pen).expect("voice"))
            .await
            .expect("node signs");
        ids.push(put(&store, &o).await);
        put(&store, &v).await;
    }
    let (at_self, addressed) = (ids[0], ids[1]);
    // Later: the device, and its node, which P owns.
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    let dev_record = put(
        &store,
        &d.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    let b_head = RowId::of_statement(&b.record).unwrap();
    let occ = occurrence_of(
        &store,
        &b,
        &d,
        2_000,
        None,
        &Named {
            head: b_head,
            cites: vec![dev_record],
        },
    )
    .await;
    bind_node(&store, &b, &nd).await;
    // A third person's node is in nobody's self here.
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    for p in [&c, &nc] {
        put(&store, &p.record).await;
    }
    bind_node(&store, &c, &nc).await;
    let dir = store.federation_directory();
    for (what, row) in [("at self", &at_self), ("addressed", &addressed)] {
        let m = may_receive(dir.as_ref(), row, &nc.pen.iss)
            .await
            .expect("read");
        assert!(
            matches!(m, MayReceive::No),
            "a third person's node is not served the owner binding {what}: {m:?}"
        );
    }
    let mut answers = Vec::new();
    for (what, row) in [
        ("the device occurrence at self", &occ),
        ("the owner binding at self", &at_self),
        ("the owner binding addressed to a contact", &addressed),
    ] {
        let m = may_receive(dir.as_ref(), row, &nd.pen.iss)
            .await
            .expect("read");
        println!("may_receive({what}, the later device's node) = {m:?}");
        answers.push((what, m));
    }
    let page =
        ciris_persist::ask::person::person_rows(dir.as_ref(), &b.pen.iss, &nd.pen.iss, 200, None)
            .await
            .expect("person rows");
    let listed: Vec<RowId> = page.rows.iter().map(|r| r.row).collect();
    println!(
        "person_rows(P, ND): {} rows; self binding={}, addressed={}, occurrence={}",
        listed.len(),
        listed.contains(&at_self),
        listed.contains(&addressed),
        listed.contains(&occ)
    );
    for (what, m) in &answers {
        assert!(matches!(m, MayReceive::Yes), "{what}: {m:?}");
    }
    for (what, row) in [
        ("self binding", &at_self),
        ("addressed binding", &addressed),
        ("occurrence", &occ),
    ] {
        assert!(listed.contains(row), "person_rows(P, ND) lists the {what}");
    }
}

/// v62.3.2 (CIRISServer#920): A adds P by code and asks the canonical for P's
/// rows from A's node NA, a stranger to P. The canonical holds P's announce:
/// P's key record, P's node NB's key record, the owner binding P->NB at
/// `federation` (both voices) and NB's own route at `federation`. The page
/// carries the binding AND NB's key record and route (the asker reaches P
/// through NB); it carries no row of a node P does not own.
async fn a_stranger_reaches_the_person_through_its_node(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let a = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    let store = person(dsn, "node").await.engine;
    let mut records = Vec::new();
    for x in [&p, &nb, &a, &na, &c, &nc] {
        records.push(put(&store, &x.record).await);
    }
    let binding = bind_node(&store, &p, &nb).await;
    bind_node(&store, &a, &na).await;
    bind_node(&store, &c, &nc).await;
    let mut routes = Vec::new();
    // A node's own route names its own key record as the roster head: the
    // owner reading of the node reads the route, and waits on a head not held.
    for (n, record) in [(&nb, records[1]), (&nc, records[5])] {
        let draft = occurrence(
            &n.pen,
            &Occurrence {
                kind: OccurrenceKind::SelfRoute,
                identity_key_id: &n.pen.iss,
                occurrence_key_id: &n.pen.iss,
                device_class: "server",
                asserted_at_ms: 5_000,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &record.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::Federation,
            },
        )
        .expect("route draft");
        routes.push(
            put(
                &store,
                &n.engine.sign_draft(&draft).await.expect("node signs"),
            )
            .await,
        );
    }
    let (p_record, nb_record, nc_record) = (records[0], records[1], records[5]);
    let (nb_route, nc_route) = (routes[0], routes[1]);
    let dir = store.federation_directory();
    let page =
        ciris_persist::ask::person::person_rows(dir.as_ref(), &p.pen.iss, &na.pen.iss, 200, None)
            .await
            .expect("person rows");
    let listed: Vec<RowId> = page.rows.iter().map(|r| r.row).collect();
    println!(
        "person_rows(P, NA): {} rows; P record={}, binding={}, NB record={}, NB route={}",
        listed.len(),
        listed.contains(&p_record),
        listed.contains(&binding),
        listed.contains(&nb_record),
        listed.contains(&nb_route)
    );
    for (what, row) in [
        ("P's key record", &p_record),
        ("the owner binding P->NB", &binding),
        ("NB's key record", &nb_record),
        ("NB's route", &nb_route),
    ] {
        assert!(listed.contains(row), "person_rows(P, NA) lists {what}");
    }
    for (what, row) in [("NC's key record", &nc_record), ("NC's route", &nc_route)] {
        assert!(
            !listed.contains(row),
            "person_rows(P, NA) lists no row of a node P does not own: {what}"
        );
    }
}

/// `node`'s own route at `at`, addressed to `to` where given, naming its own
/// key record `record` as the roster head; the row's id.
async fn route_of_node(
    store: &Engine,
    node: &Person,
    record: RowId,
    at: BindingScope<'_>,
    to: Option<&str>,
) -> RowId {
    let aspects = ["node".to_owned()];
    let draft = occurrence(
        &node.pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &node.pen.iss,
            occurrence_key_id: &node.pen.iss,
            device_class: "server",
            asserted_at_ms: 5_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: Some(OccurrenceTransport {
                reticulum_x25519_pubkey: &[1; 32],
                reticulum_ed25519_pubkey: &[2; 32],
                app_name: "ciris",
                aspects: &aspects,
                transit_xwing_pubkey: None,
                onion_hop_xwing_pubkey: None,
            }),
            dial_hints: &[],
            head: &record.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: to,
            at,
        },
    )
    .expect("route draft");
    put(
        store,
        &node.engine.sign_draft(&draft).await.expect("node signs"),
    )
    .await
}

/// v62.5.0 (CC 5.4.6; Edge's direct links): may a node's address be shown to
/// a peer? P owns NB (announced: bound at `federation`, its route there) and
/// NS (bound at `self` only, its route at `self`); NA is A's node, NC is C's.
/// NB's address is shown to anyone; NS's to P's own node NB and to no
/// stranger. Once NS's route is also addressed to A, NA sees it and NC does
/// not. A node with no route row shows nothing. The store is NS's own.
async fn a_nodes_address_follows_its_route_rows(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let ns = person(dsn, "node").await;
    let a = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    // NS's own store: a node asks about its own address, and an addressed
    // row is kept only by its signer or its recipient (CC 6.1.9).
    let store = ns.engine.clone();
    let mut records = Vec::new();
    for x in [&p, &nb, &ns, &a, &na, &c, &nc] {
        records.push(put(&store, &x.record).await);
    }
    bind_node(&store, &p, &nb).await;
    bind_node(&store, &a, &na).await;
    bind_node(&store, &c, &nc).await;
    let at_self = owner_binding(
        &p.pen,
        &ns.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        600,
    )
    .expect("self binding");
    let o = p.engine.sign_draft(&at_self).await.expect("sign");
    let v = ns
        .engine
        .sign_draft(&further_voice(&o, &ns.pen).expect("voice"))
        .await
        .expect("node signs");
    put(&store, &o).await;
    put(&store, &v).await;
    route_of_node(&store, &nb, records[1], BindingScope::Federation, None).await;
    route_of_node(&store, &ns, records[2], BindingScope::SelfScope, None).await;
    let show = |me: &Person, peer: &Person| {
        let (store, me, peer) = (store.clone(), me.pen.iss.clone(), peer.pen.iss.clone());
        async move { store.may_show_route(&me, &peer).await.expect("read") }
    };
    let cases = [
        (
            "NB (announced) to a stranger's node NA",
            show(&nb, &na).await,
            true,
        ),
        (
            "NS (self only) to P's own node NB",
            show(&ns, &nb).await,
            true,
        ),
        (
            "NS (self only) to a stranger's node NA",
            show(&ns, &na).await,
            false,
        ),
        ("NC (no route row) to NA", show(&nc, &na).await, false),
    ];
    for (what, m, yes) in &cases {
        println!("may_show_route: {what} = {m:?}");
        assert_eq!(matches!(m, MayReceive::Yes), *yes, "{what}: {m:?}");
        if !yes {
            assert!(matches!(m, MayReceive::No), "{what}: {m:?}");
        }
    }
    // NS's route addressed to A: A's node now sees it, C's does not.
    route_of_node(
        &store,
        &ns,
        records[2],
        BindingScope::SelfScope,
        Some(&a.pen.iss),
    )
    .await;
    let to_a = show(&ns, &na).await;
    let to_c = show(&ns, &nc).await;
    println!("may_show_route: NS addressed to A, to NA = {to_a:?}, to NC = {to_c:?}");
    assert!(matches!(to_a, MayReceive::Yes), "{to_a:?}");
    assert!(matches!(to_c, MayReceive::No), "{to_c:?}");
}

/// `owner` addresses a binding of its node `node` to `contact` (at `self`,
/// the node voices it): what a person writes when it adds or accepts a
/// contact. The row's id.
async fn address_to(
    store: &Engine,
    owner: &Person,
    node: &Person,
    contact: &str,
    at: u64,
) -> RowId {
    let draft = ciris_persist::ask::produce::owner_binding_for(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact,
            contact_code: Some("CIRIS-V4-ADDRESS"),
        }),
        at,
    )
    .expect("addressed binding");
    let o = owner.engine.sign_draft(&draft).await.expect("owner signs");
    let v = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("node signs");
    let id = put(store, &o).await;
    put(store, &v).await;
    id
}

/// v62.5.2 (Eric: a direct link forms only after the contact is accepted;
/// someone holding your code must not get your IP until you say yes). On
/// P's node NB, which is ANNOUNCED (bound at `federation`, its route there):
///
/// - NB's route may be shown to anyone, but its ADDRESS is shown to no
///   stranger: A's node NA, which holds only what is public, reads `No`.
/// - A adds P (A's binding addressed to P lands here): NB's answer for NA is
///   STILL `No`. What the other side addressed is the other side's answer.
/// - P accepts (P's own binding addressed to A): NB's answer for NA is `Yes`;
///   for C's node NC it stays `No`.
/// - P's second node ND: `Yes` with no contact row.
async fn an_address_is_shown_only_to_whom_its_person_chose(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let nd = person(dsn, "node").await;
    let a = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    let store = nb.engine.clone();
    let mut records = Vec::new();
    for x in [&p, &nb, &nd, &a, &na, &c, &nc] {
        records.push(put(&store, &x.record).await);
    }
    bind_node(&store, &p, &nb).await;
    bind_node(&store, &p, &nd).await;
    bind_node(&store, &a, &na).await;
    bind_node(&store, &c, &nc).await;
    route_of_node(&store, &nb, records[1], BindingScope::Federation, None).await;
    let ask = |me: &Person, peer: &Person| {
        let (store, me, peer) = (store.clone(), me.pen.iss.clone(), peer.pen.iss.clone());
        async move {
            (
                store.may_show_route(&me, &peer).await.expect("route"),
                store.may_show_address(&me, &peer).await.expect("address"),
            )
        }
    };
    let (route, address) = ask(&nb, &na).await;
    println!("ADDRESS announced NB to a stranger NA: route {route:?}, address {address:?}");
    assert!(
        matches!(route, MayReceive::Yes),
        "an announced route is public"
    );
    assert!(
        matches!(address, MayReceive::No),
        "an announced node's address is shown to no stranger: {address:?}"
    );
    // A adds P: A's binding of NA, addressed to P, is held on P's node.
    address_to(&store, &a, &na, &p.pen.iss, 2_000).await;
    let (_, address) = ask(&nb, &na).await;
    println!("ADDRESS after A added P, before P accepts: {address:?}");
    assert!(
        matches!(address, MayReceive::No),
        "what the other side addressed opens nothing here: {address:?}"
    );
    // P accepts: P's own binding of NB, addressed to A.
    address_to(&store, &p, &nb, &a.pen.iss, 3_000).await;
    let (_, to_a) = ask(&nb, &na).await;
    let (_, to_c) = ask(&nb, &nc).await;
    let (_, second) = ask(&nd, &na).await;
    println!("ADDRESS after P accepts: NB to NA {to_a:?}, NB to NC {to_c:?}, ND to NA {second:?}");
    assert!(matches!(to_a, MayReceive::Yes), "after P accepts: {to_a:?}");
    assert!(
        matches!(to_c, MayReceive::No),
        "another person's node: {to_c:?}"
    );
    assert!(
        matches!(second, MayReceive::Yes),
        "P's other node is known to a contact P chose: {second:?}"
    );
    // P's own second node, with no contact row at all.
    let (_, own) = ask(&nb, &nd).await;
    assert!(matches!(own, MayReceive::Yes), "P's own node: {own:?}");
}

/// v62.6.0 — `node_answers_for`, the one reading of "does this node answer
/// for this key" (Edge's mail claims; CIRISServer#926). P owns NB at
/// `federation`; C owns NC; NX is bound to nobody; Q's person record is held
/// and no node of Q's is; U's key has no record held.
async fn a_node_answers_for_a_key_as_the_store_can_say(dsn: &str) {
    use ciris_persist::ask::person::NodeAnswersFor as A;
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    let nx = person(dsn, "node").await;
    let q = person(dsn, "user").await;
    let u = person(dsn, "user").await;
    let ny = person(dsn, "node").await;
    let store = person(dsn, "node").await.engine;
    for x in [&p, &nb, &c, &nc, &nx, &q, &ny] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    bind_node(&store, &c, &nc).await;
    let ask = |node: &Person, key: &Person| {
        let (store, node, key) = (store.clone(), node.pen.iss.clone(), key.pen.iss.clone());
        async move { store.node_answers_for(&node, &key).await.expect("read") }
    };
    let cases = [
        ("P's node for P", ask(&nb, &p).await),
        ("a node for itself", ask(&nb, &nb).await),
        ("C's node for P", ask(&nc, &p).await),
        (
            "an unbound node for P, whose nodes are known",
            ask(&nx, &p).await,
        ),
        (
            "an unbound node for Q, no node of Q's known",
            ask(&nx, &q).await,
        ),
        ("a node for a key with no record held", ask(&nb, &u).await),
        (
            "an unbound node for another unbound node's key",
            ask(&ny, &nx).await,
        ),
    ];
    for (what, a) in &cases {
        println!("NODE ANSWERS FOR {what}: {a:?}");
    }
    assert_eq!(cases[0].1, A::Yes);
    assert_eq!(cases[1].1, A::Yes);
    assert_eq!(
        cases[2].1,
        A::NoHeldAsAnothers {
            owner: c.pen.iss.clone()
        }
    );
    assert_eq!(cases[3].1, A::NoNotAmongKnown);
    assert_eq!(cases[4].1, A::CannotSay);
    assert_eq!(cases[5].1, A::CannotSay);
    // v62.6.1 (CIRISPersist#1326): a node key is answered for by that node
    // alone, even where nothing is known of its person.
    assert_eq!(cases[6].1, A::NoNotAmongKnown);
}

/// A node answers for a person's SECOND device, added the normal way (a
/// record the person issued, the person's add, the device's voice): the device
/// holds no record of its own type, so its person's type is read. Another
/// node's key is still refused.
async fn a_node_answers_for_the_owners_second_device(dsn: &str) {
    use ciris_persist::ask::person::NodeAnswersFor as A;
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let nx = person(dsn, "node").await;
    let store = person(dsn, "node").await.engine;
    for x in [&p, &nb, &nx] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    device_record(&store, &p, &d).await;
    let head = RowId::of_statement(&p.record).expect("row id");
    occurrence_of(
        &store,
        &p,
        &d,
        2_000,
        None,
        &Named {
            head,
            cites: vec![],
        },
    )
    .await;
    let ask = |node: &Person, key: &Person| {
        let (store, node, key) = (store.clone(), node.pen.iss.clone(), key.pen.iss.clone());
        async move { store.node_answers_for(&node, &key).await.expect("read") }
    };
    assert_eq!(
        ask(&nb, &d).await,
        A::Yes,
        "the owner's node answers for the owner's second device"
    );
    assert_eq!(
        ask(&nb, &nx).await,
        A::NoNotAmongKnown,
        "another node's key is still no"
    );
}

/// v62.6.1 (CIRISPersist#1327) — a person's accepted contact keeps its
/// standing for a direct link while a new key of the contact's person is
/// half-voiced. On agent CI a both-add pair lost its direct link for about a
/// minute: 3 ms after a room key's binding claim of the other person landed,
/// `may_show_address` read No (or not yet), until the claim concluded.
///
/// A owns NA, B owns NB (both at `federation`); B has accepted A (B's binding
/// of NB addressed to A). On NB's store: NB's address is shown to NA. Then a
/// new device key D of A's person lands with ONLY its own voice (the person's
/// voice not held yet, as a claim in flight would carry it): the answer must
/// stay Yes, since nothing about A's existing keys or B's choice changed.
async fn a_contacts_standing_survives_a_half_voiced_key_of_their_person(dsn: &str) {
    let a = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let b = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let d = person(dsn, "user").await;
    let store = nb.engine.clone();
    let mut records = Vec::new();
    for x in [&a, &na, &b, &nb, &d] {
        records.push(put(&store, &x.record).await);
    }
    bind_node(&store, &a, &na).await;
    bind_node(&store, &b, &nb).await;
    address_to(&store, &b, &nb, &a.pen.iss, 2_000).await;
    let show = || {
        let (store, me, peer) = (store.clone(), nb.pen.iss.clone(), na.pen.iss.clone());
        async move { store.may_show_address(&me, &peer).await.expect("read") }
    };
    let before = show().await;
    println!("STANDING before: may_show_address(NB, NA) = {before:?}");
    assert!(
        matches!(before, MayReceive::Yes),
        "B accepted A: {before:?}"
    );

    // D's occurrence under A, voiced by D alone (A's voice not held).
    let occ = occurrence(
        &a.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &a.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 3_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &records[0].0,
            further_heads: &[],
            cites: &[records[4].0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_a = a.engine.sign_draft(&occ).await.expect("person signs");
    let by_d = d
        .engine
        .sign_draft(&further_voice(&by_a, &d.pen).expect("voice"))
        .await
        .expect("device signs");
    put(&store, &by_d).await;
    let dir = store.federation_directory();
    let keys = ciris_persist::ask::seats::person_keys(dir.as_ref(), &a.pen.iss).await;
    let owner = ciris_persist::ask::accord_root::owner_of(
        dir.as_ref(),
        &na.pen.iss,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|r| r.owner);
    let during = show().await;
    println!(
        "STANDING half-voiced key of A's person: person_keys(A) = {:?}; owner_of(NA) = {:?}; \
         may_show_address(NB, NA) = {during:?}",
        keys.as_ref().map(BTreeSet::len),
        owner
    );
    assert!(
        matches!(during, MayReceive::Yes),
        "an accepted contact keeps its standing while a key of their person is half-voiced: {during:?}"
    );
    // The second voice lands: still Yes.
    put(&store, &by_a).await;
    let after = show().await;
    println!("STANDING both voices: may_show_address(NB, NA) = {after:?}");
    assert!(matches!(after, MayReceive::Yes), "{after:?}");
}

/// v62.6.1 (CIRISPersist#1327), the second probe: while the pair's room
/// forms, the contact's node gets an IN-ROOM owner binding by a room key
/// (the room key's statement first, the node's voice later). The node's
/// federation owner must still read as its person, so the standing holds.
async fn a_contacts_standing_survives_their_nodes_in_room_binding(dsn: &str) {
    use ciris_persist::ask::produce::{GroupKind, RoomKeyFacts};
    let a = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let b = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let ra = person(dsn, "user").await;
    let store = nb.engine.clone();
    for x in [&a, &na, &b, &nb] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &a, &na).await;
    bind_node(&store, &b, &nb).await;
    address_to(&store, &b, &nb, &a.pen.iss, 2_000).await;
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &[7; 32],
    );
    // A's room key: its record (with `room`) is held.
    let commitment = ciris_verify_core::edition2::room::seat_commitment(
        &group,
        &ra.pen.kid,
        &a.pen.iss,
        &[5; 32],
    )
    .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let rec = key_record(&KeyRecord {
        key: &ra.key,
        identity_types: &["user"],
        asserted_at_ms: 900,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: &group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    put(&store, &ra.engine.sign_draft(&rec).await.expect("sign")).await;
    let dir = store.federation_directory();
    let show = || {
        let (store, me, peer) = (store.clone(), nb.pen.iss.clone(), na.pen.iss.clone());
        async move { store.may_show_address(&me, &peer).await.expect("read") }
    };
    let owner = || {
        let (dir, node) = (dir.clone(), na.pen.iss.clone());
        async move {
            ciris_persist::ask::accord_root::owner_of(
                dir.as_ref(),
                &node,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await
            .map(|r| r.owner)
        }
    };
    println!(
        "ROOMBIND before: owner_of(NA) = {:?}; show = {:?}",
        owner().await,
        show().await
    );
    // The in-room binding of NA by A's room key: the room key's statement.
    let draft = owner_binding(
        &ra.pen,
        &na.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(&group),
        3_000,
    )
    .expect("in-room binding");
    let by_room = ra.engine.sign_draft(&draft).await.expect("room key signs");
    put(&store, &by_room).await;
    let half = show().await;
    println!(
        "ROOMBIND room key's voice only: owner_of(NA) = {:?}; show = {half:?}",
        owner().await
    );
    let by_node = na
        .engine
        .sign_draft(&further_voice(&by_room, &na.pen).expect("voice"))
        .await
        .expect("node signs");
    put(&store, &by_node).await;
    let whole = show().await;
    println!(
        "ROOMBIND both voices: owner_of(NA) = {:?}; show = {whole:?}",
        owner().await
    );
    assert!(
        matches!(half, MayReceive::Yes),
        "half-voiced in-room binding: {half:?}"
    );
    assert!(
        matches!(whole, MayReceive::Yes),
        "concluded in-room binding: {whole:?}"
    );
}

/// v62.7.0 (CIRISServer#985) — `owed_by`: a device that joins a person
/// after the person added a contact owes its occurrence addressed to that
/// contact (CC 5.4.6). P owns NB and adds contact C while P has no device:
/// nothing is owed. D1 joins (P alone is the roster, so P's voice and D1's
/// own land it): D1's occurrence addressed to C is owed, signed by P and
/// voiced by D1. Once it is held: nothing is owed.
async fn a_later_device_owes_its_occurrence_to_each_earlier_contact(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let d1 = person(dsn, "user").await;
    let store = nb.engine.clone();
    for x in [&p, &nb, &c] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    let p_head = RowId::of_statement(&p.record).unwrap();
    address_to(&store, &p, &nb, &c.pen.iss, 2_500).await;
    let owed = |label: &'static str| {
        let (store, who) = (store.clone(), p.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[], &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            r
        }
    };
    let before = owed("C added, no device").await;
    assert!(before.waiting.is_empty(), "{before:?}");
    assert!(
        before.owed.is_empty(),
        "no device owes anything yet: {before:?}"
    );

    // D1 joins after C was added: its record issued by P, its occurrence.
    let rec = key_record(&KeyRecord {
        key: &d1.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let r1 = put(
        &store,
        &d1.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    let occ1 = occurrence_of(
        &store,
        &p,
        &d1,
        3_000,
        None,
        &Named {
            head: p_head,
            cites: vec![r1],
        },
    )
    .await;
    let devices = ciris_persist::ask::seats::devices_of(
        store.federation_directory().as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    println!(
        "OWED devices of P: {:?}",
        devices.iter().map(|d| (&d.key, d.live)).collect::<Vec<_>>()
    );
    let after_join = owed("D1 joined").await;
    assert_eq!(after_join.owed.len(), 1, "{after_join:?}");
    match &after_join.owed[0].act {
        OwedAct::AddressedOccurrence {
            device, contact, ..
        } => {
            assert_eq!(device, &d1.pen.iss);
            assert_eq!(contact, &c.pen.iss);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(after_join.owed[0].signer, p.pen.iss, "P signs it");
    assert_eq!(
        after_join.owed[0].with,
        vec![d1.pen.iss.clone()],
        "and D1 voices it: its proof of possession (CC 3.3.6)"
    );

    // P signs D1's occurrence addressed to C, D1 voices it: nothing is owed.
    occurrence_of(
        &store,
        &p,
        &d1,
        3_100,
        Some(&c.pen.iss),
        &Named {
            head: occ1,
            cites: vec![r1],
        },
    )
    .await;
    let done = owed("D1 addressed to C").await;
    assert!(done.owed.is_empty(), "{done:?}");
}

/// `p` adds `dev` as a device at `self` carrying a room-binding X-Wing key
/// (CC 3.3.6.1); the occurrence's id.
async fn occurrence_with_room_key(
    store: &Engine,
    p: &Person,
    dev: &Person,
    at_ms: u64,
    named: &Named,
) -> RowId {
    let cites: Vec<[u8; 32]> = named.cites.iter().map(|c| c.0).collect();
    let xw = vec![0x42u8; 1216];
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
            head: &named.head.0,
            further_heads: &[],
            cites: &cites,
            room_binding_xwing_pubkey: Some(&xw),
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

/// CIRISServer#982 (CC 3.3.6.1): an invitation is sealed to each live device
/// of the invitee that holds a room-binding key. A proposal unanswered, an
/// invitee device that goes live after it: the seal is owed to that device,
/// signed by the inviter. Answered: nothing is owed.
async fn a_later_invitee_device_is_owed_the_seal(dsn: &str) {
    an_hour_into_the_story();
    use ciris_persist::ask::owed::OwedAct;
    let a = person(dsn, "user").await;
    let inv = person(dsn, "user").await;
    let dv = person(dsn, "user").await;
    let store = a.engine.clone();
    put(&store, &a.record).await;
    put(&store, &inv.record).await;
    let nonce: [u8; 32] = fresh();
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("room draft");
    let fst = a.engine.sign_draft(&f.draft).await.expect("sign");
    let founding = put(&store, &fst).await;
    let prop = propose_member(
        &a.pen,
        &inv.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &f.group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 1_200 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop_row = put(&store, &a.engine.sign_draft(&prop).await.expect("sign")).await;
    let owed = |label: &'static str| {
        let (store, who) = (store.clone(), a.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[], &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            r
        }
    };
    let before = owed("proposal, invitee has no room-key device").await;
    assert!(before.waiting.is_empty(), "{before:?}");
    assert!(before.owed.is_empty(), "no device to seal to: {before:?}");

    // The invitee's device goes live after the proposal, with a room key.
    let inv_head = RowId::of_statement(&inv.record).unwrap();
    let rec = key_record(&KeyRecord {
        key: &dv.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&inv.pen.iss),
    })
    .expect("device record draft");
    let r1 = put(
        &store,
        &dv.engine.sign_draft(&rec).await.expect("device signs"),
    )
    .await;
    occurrence_with_room_key(
        &store,
        &inv,
        &dv,
        3_000,
        &Named {
            head: inv_head,
            cites: vec![r1],
        },
    )
    .await;
    let after = owed("invitee device live").await;
    assert_eq!(after.owed.len(), 1, "{after:?}");
    match &after.owed[0].act {
        OwedAct::InvitationSeal {
            proposal,
            invitee,
            device,
        } => {
            assert_eq!(proposal, &prop_row);
            assert_eq!(invitee, &inv.pen.iss);
            assert_eq!(device, &dv.pen.iss);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(after.owed[0].signer, a.pen.iss, "the inviter seals it");
    assert!(after.owed[0].with.is_empty());

    // The invitee answers: nothing is owed.
    let acc = accept_invitation(
        &inv.pen,
        GroupKind::Community,
        &f.group,
        &prop_row.0,
        None,
        &RoomVoice::Public,
        3_500,
    )
    .expect("acceptance");
    put(&store, &inv.engine.sign_draft(&acc).await.expect("sign")).await;
    let done = owed("answered").await;
    assert!(done.owed.is_empty(), "{done:?}");
}

/// A public community room founded by `a`: its group id and founding row.
async fn public_room(store: &Engine, a: &Person) -> (String, RowId) {
    let nonce: [u8; 32] = fresh();
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "chat",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("room draft");
    let fst = a.engine.sign_draft(&f.draft).await.expect("sign");
    (f.group, put(store, &fst).await)
}

/// `a` invites `m`, `m` accepts, `a` counts the widening, all at `at`.
async fn join_room(
    store: &Engine,
    a: &Person,
    m: &Person,
    group: &str,
    founding: &RowId,
    at: u64,
) -> RowId {
    // Every change is counted over the founding roster version, as the room
    // tests do.
    let head = *founding;
    let prop = propose_member(
        &a.pen,
        &m.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            head: &head.0,
            role: None,
            asserted_at_ms: at,
            expires_at_ms: at + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop_row = put(store, &a.engine.sign_draft(&prop).await.expect("sign")).await;
    let acc = accept_invitation(
        &m.pen,
        GroupKind::Community,
        group,
        &prop_row.0,
        None,
        &RoomVoice::Public,
        at + 10,
    )
    .expect("acceptance");
    let acc_row = put(store, &m.engine.sign_draft(&acc).await.expect("sign")).await;
    let wid = counted_widening(
        &a.pen,
        &Change {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group,
            member: &m.pen.iss,
            head: &head.0,
            further_heads: &[],
            effective_at_ms: at + 20,
            asserted_at_ms: at + 20,
            voice: RoomVoice::Public,
        },
        &acc_row.0,
        None,
        at + 20,
    )
    .expect("widening");
    put(store, &a.engine.sign_draft(&wid).await.expect("sign")).await
}

/// `by` signs the epoch-1 grant of `minter`'s mint to the wrap-set entry for
/// `key` (read now), at roster head `head`: the version that seats its voice
/// (two joins counted over the founding are two tips).
async fn grant_epoch(
    store: &Engine,
    by: &Person,
    minter: &Person,
    group: &str,
    key: &str,
    head: &RowId,
    epoch: u64,
) {
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let dir = store.federation_directory();
    let gid = group_id32(group).expect("a group id");
    let to = wrap_set_to(dir.as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == key)
        .unwrap_or_else(|| panic!("{key} is in the wrap set"));
    let g = key_grant(
        &by.pen,
        &to.grant_to(),
        &GrantAxis::Epoch {
            community: group,
            minter: &minter.pen.iss,
            epoch,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: group,
            head: &head.0,
            further_heads: &[],
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("grant draft");
    put(store, &by.engine.sign_draft(&g).await.expect("sign")).await;
}

/// `by` (a holder of the mint, signing with the first key of its voice)
/// forwards the epoch to `key`, citing `entitling`: the grant it holds.
async fn forward_epoch(
    store: &Engine,
    by: &Person,
    minter: &Person,
    group: &str,
    key: &str,
    head: &RowId,
    entitling: &RowId,
) {
    use ciris_persist::ask::produce::forward_grant;
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let dir = store.federation_directory();
    let to = wrap_set_to(dir.as_ref(), &group_id32(group).expect("a group id"))
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == key)
        .unwrap_or_else(|| panic!("{key} is in the wrap set"));
    let g = forward_grant(
        &by.pen,
        &[],
        &to.grant_to(),
        entitling,
        &GrantAxis::Epoch {
            community: group,
            minter: &minter.pen.iss,
            epoch: 1,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: group,
            head: &head.0,
            further_heads: &[],
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("forward draft");
    put(store, &by.engine.sign_draft(&g).await.expect("sign")).await;
}

/// CC 4.4.3.22, 3.3.2 (CIRISServer 9310b9f0): the minter owes its mint to
/// every room key it has not reached; a key of a member that HOLDS the mint
/// owes it to that member's own later keys only, never to another member.
async fn a_later_member_or_device_is_owed_the_epoch_grant(dsn: &str) {
    use ciris_persist::ask::key_grants::HOLDER_MAY_FORWARD as FWD;
    use ciris_persist::ask::owed::OwedAct;
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let c = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b, &c] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    // A mints epoch 1 to A and B.
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    grant_epoch(&store, &a, &a, &group, &b.pen.iss, &wid_b, 1).await;
    let owed = |label: &'static str, who: &Person| {
        let (store, who) = (store.clone(), who.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[], &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            assert!(r.waiting.is_empty(), "{label}: {r:?}");
            r
        }
    };
    for who in [&a, &b] {
        let r = owed("mint reached everyone", who).await;
        assert!(r.owed.is_empty(), "{r:?}");
    }

    // C joins: the minter owes C the grant; B, a member, owes C nothing.
    let wid_c = join_room(&store, &a, &c, &group, &founding, 2_000).await;
    let r = owed("C joined (A)", &a).await;
    assert_eq!(r.owed.len(), 1, "{r:?}");
    match &r.owed[0].act {
        OwedAct::EpochGrant {
            community,
            minter,
            epoch,
            to,
        } => {
            assert_eq!(community, &group);
            assert_eq!((minter, *epoch), (&a.pen.iss, 1));
            assert_eq!((&to.voice, &to.key), (&c.pen.iss, &c.pen.iss));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.owed[0].signer, a.pen.iss, "the minter signs it");
    let r = owed("C joined (B)", &b).await;
    assert!(r.owed.is_empty(), "B never owes another member: {r:?}");

    // B's device D joins: B, which holds the mint, owes D; so does the minter.
    let b_head = RowId::of_statement(&b.record).unwrap();
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&b.pen.iss),
    })
    .expect("device record draft");
    let r1 = put(&store, &d.engine.sign_draft(&rec).await.expect("signs")).await;
    occurrence_of(
        &store,
        &b,
        &d,
        3_000,
        None,
        &Named {
            head: b_head,
            cites: vec![r1],
        },
    )
    .await;
    let rb = owed("D joined (B)", &b).await;
    let mut entitling: Option<RowId> = None;
    if FWD {
        entitling = Some(rb.owed[0].cites[0]);
        assert_eq!(rb.owed.len(), 1, "only D, not C: {rb:?}");
        match &rb.owed[0].act {
            OwedAct::EpochGrant { to, .. } => {
                assert_eq!((&to.voice, &to.key), (&b.pen.iss, &d.pen.iss));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(rb.owed[0].signer, b.pen.iss, "the voice signs it");
        assert!(
            !rb.owed[0].cites.is_empty(),
            "the held grant rows are cited, so a host sees a key it holds"
        );
    } else {
        assert!(rb.owed.is_empty(), "the holder arm is off: {rb:?}");
    }
    let ra = owed("D joined (A)", &a).await;
    assert_eq!(ra.owed.len(), 2, "C and D: {ra:?}");

    // B forwards to D, A reaches C: nothing is owed.
    if FWD {
        forward_epoch(
            &store,
            &b,
            &a,
            &group,
            &d.pen.iss,
            &wid_b,
            &entitling.expect("the duty cites it"),
        )
        .await;
    } else {
        grant_epoch(&store, &a, &a, &group, &d.pen.iss, &wid_b, 1).await;
    }
    grant_epoch(&store, &a, &a, &group, &c.pen.iss, &wid_c, 1).await;
    for who in [&a, &b] {
        let r = owed("all reached", who).await;
        assert!(r.owed.is_empty(), "{r:?}");
    }
}

/// The holder arm is ONE switch (`HOLDER_MAY_FORWARD`; the test seam is
/// `owed_by_with`). OFF: a member that holds the mint owes its own later
/// device nothing, and the minter owes it. ON: the member's voice owes the
/// forward, citing the entitling grant; a forward BUILT from the listed duty
/// (`produce::forward_grant`, citing exactly that row) concludes under the
/// sealer reading, and the duty then clears.
async fn the_holder_duty_follows_the_one_switch(dsn: &str) {
    use ciris_persist::ask::key_grants::{reading_with, GrantReading};
    use ciris_persist::ask::owed::{owed_by_with, OwedAct};
    use ciris_persist::ask::produce::forward_grant;
    use ciris_persist::ask::rows::{load_row, Loaded};
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    grant_epoch(&store, &a, &a, &group, &b.pen.iss, &wid_b, 1).await;
    let b_head = RowId::of_statement(&b.record).unwrap();
    let r1 = device_record(&store, &b, &d).await;
    occurrence_of(
        &store,
        &b,
        &d,
        3_000,
        None,
        &Named {
            head: b_head,
            cites: vec![r1],
        },
    )
    .await;
    let dir = store.federation_directory();
    let off = owed_by_with(dir.as_ref(), &b.pen.iss, &[], &[], false)
        .await
        .expect("read");
    assert!(off.owed.is_empty(), "switch off: B owes nothing: {off:?}");
    let on = owed_by_with(dir.as_ref(), &b.pen.iss, &[], &[], true)
        .await
        .expect("read");
    println!("OWED holder switch on: {on:?}");
    assert_eq!(on.owed.len(), 1, "switch on: B owes D: {on:?}");
    let duty = &on.owed[0];
    let OwedAct::EpochGrant { to, .. } = &duty.act else {
        panic!("{duty:?}");
    };
    assert_eq!(duty.signer, b.pen.iss, "the voice signs");
    assert_eq!(duty.cites.len(), 1, "exactly the entitling grant: {duty:?}");
    let entitling = duty.cites[0];
    // A forward that cites nothing reaches nothing, under either setting: the
    // minter still owes D and so does the holder.
    grant_epoch(&store, &b, &a, &group, &d.pen.iss, &wid_b, 1).await;
    for forward in [false, true] {
        let r = owed_by_with(dir.as_ref(), &a.pen.iss, &[], &[], forward)
            .await
            .expect("read");
        assert!(
            r.owed
                .iter()
                .any(|o| matches!(&o.act, OwedAct::EpochGrant { to, .. } if to.key == d.pen.iss)),
            "a forward citing nothing reaches nothing (forward={forward}): {r:?}"
        );
    }
    let still = owed_by_with(dir.as_ref(), &b.pen.iss, &[], &[], true)
        .await
        .expect("read");
    assert_eq!(still.owed.len(), 1, "the holder still owes D: {still:?}");
    let wrap = wrap_set_to(dir.as_ref(), &group_id32(&group).expect("gid"))
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == to.key)
        .expect("D in the wrap set");
    let g = forward_grant(
        &b.pen,
        // B signs with the first key of its voice: no signer roster to cite.
        &[],
        &wrap.grant_to(),
        &entitling,
        &GrantAxis::Epoch {
            community: &group,
            minter: &a.pen.iss,
            epoch: 1,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: &group,
            head: &wid_b.0,
            further_heads: &[],
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("forward draft");
    let id = put(&store, &b.engine.sign_draft(&g).await.expect("sign")).await;
    let Loaded::Row(row) = load_row(dir.as_ref(), &id).await.expect("load") else {
        panic!("the forward is held");
    };
    let read_on = reading_with(dir.as_ref(), &row, true).await.expect("read");
    assert!(
        matches!(read_on, GrantReading::Concludes { .. }),
        "switch on: the built forward concludes: {read_on:?}"
    );
    let read_off = reading_with(dir.as_ref(), &row, false).await.expect("read");
    assert!(
        !matches!(read_off, GrantReading::Concludes { .. }),
        "switch off: it does not: {read_off:?}"
    );
    let after = owed_by_with(dir.as_ref(), &b.pen.iss, &[], &[], true)
        .await
        .expect("read");
    assert!(after.owed.is_empty(), "the duty cleared: {after:?}");
}

/// The COST of `owed_by` for a minter with N epoch grants in one room, counted
/// in directory calls (`FaultInjectingDirectory::calls`) for ONE read. It must
/// grow no worse than linearly in N: 32 grants cost at most five times what 8
/// do (quadratic growth would be sixteen times). The numbers are printed
/// (`OWED cost`). Measured on CI: 8 grants -> 147 calls, 32 grants -> 483 (485
/// on postgres): about 14 directory calls per grant over a fixed ~35. Each
/// grant reading folds its room (`concluded_room_with`), which is where the
/// per-grant cost sits; it is not memoised here (that is inside
/// `grant_reading_of`).
#[cfg(feature = "test-anchor")]
async fn owed_by_costs_linearly_in_the_grants(dsn: &str) {
    use ciris_persist::federation::directory_double::FaultInjectingDirectory;
    let mut cost = Vec::new();
    for n in [8u64, 32] {
        let a = person(dsn, "user").await;
        put(&a.engine, &a.record).await;
        let store = a.engine.clone();
        let (group, founding) = public_room(&store, &a).await;
        for epoch in 1..=n {
            grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, epoch).await;
        }
        let dbl = FaultInjectingDirectory::new(store.federation_directory());
        let before = dbl.calls();
        let r = ciris_persist::ask::owed::owed_by(&dbl, &a.pen.iss, &[], &[])
            .await
            .expect("read");
        let calls = dbl.calls() - before;
        println!("OWED cost: {n} grants -> {calls} directory calls ({r:?})");
        assert!(r.owed.is_empty(), "every mint reached A: {r:?}");
        cost.push(calls);
    }
    assert!(
        cost[1] <= cost[0] * 5,
        "8 grants cost {}, 32 cost {}: worse than linear",
        cost[0],
        cost[1]
    );
}

/// A device record issued by `p`, held; its row id.
async fn device_record(store: &Engine, p: &Person, dev: &Person) -> RowId {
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
    put(store, &dev.engine.sign_draft(&rec).await.expect("signs")).await
}

/// A private pair room as Server makes it: founder room key `ra`, invitee
/// room key `rb` (a voice of person `pb`), `rb2` a further key of that voice
/// not yet added.
struct PrivateWorld {
    ra: Person,
    rb: Person,
    rb2: Person,
    pb: Person,
    store: Engine,
    group: String,
    head_a: RowId,
    head_b: RowId,
    wid: RowId,
}

/// A room key's record statement (CC 3.3.6.1), `voice` set for a further key.
async fn room_key_stmt(
    p: &Person,
    group: &str,
    person: &str,
    n: u8,
    at: u64,
    voice: Option<&str>,
) -> Vec<u8> {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, person, &[n; 32])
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
            voice,
        }),
        issuer: None,
    })
    .expect("room key record");
    p.engine.sign_draft(&rec).await.expect("sign")
}

/// `rb` is a seated voice of the private room `ra` founded; `pb` is its person.
async fn private_world(dsn: &str) -> PrivateWorld {
    let ra = person(dsn, "user").await;
    let rb = person(dsn, "user").await;
    let rb2 = person(dsn, "user").await;
    let pb = person(dsn, "user").await;
    let store = ra.engine.clone();
    let nonce: [u8; 32] = fresh();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[ra.pen.iss.as_str()],
        1000,
        &nonce,
    );
    let rec_a = room_key_stmt(&ra, &group, &ra.pen.iss, 5, 900, None).await;
    let head_a = RowId::of_statement(&rec_a).unwrap();
    let rec_b = room_key_stmt(&rb, &group, &pb.pen.iss, 6, 1_100, None).await;
    let head_b = RowId::of_statement(&rec_b).unwrap();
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
    .expect("private room");
    assert_eq!(f.group, group);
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
            expires_at_ms: 1_200 + 7 * 86_400_000,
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
    let wid = RowId::of_statement(&wid_st).unwrap();
    for st in [&pb.record, &rec_a, &rec_b, &fst, &prop_st, &acc_st, &wid_st] {
        put(&store, st).await;
    }
    PrivateWorld {
        ra,
        rb,
        rb2,
        pb,
        store,
        group,
        head_a,
        head_b,
        wid,
    }
}

/// The voice `rb`'s further room key `rb2`: its record and the add.
async fn add_room_key(w: &PrivateWorld) -> Vec<Vec<u8>> {
    add_room_key_to(w, &w.rb, &w.head_b, &w.pb.pen.iss, &w.rb2).await
}

/// `new` becomes a further room key of `voice` (whose voice roster head is
/// `head`), for the person `person`: its record, the add by the voice, the
/// new key's own voice.
async fn add_room_key_to(
    w: &PrivateWorld,
    voice: &Person,
    head: &RowId,
    person: &str,
    new: &Person,
) -> Vec<Vec<u8>> {
    let rec2 = room_key_stmt(new, &w.group, person, 7, 2_000, Some(&voice.pen.iss)).await;
    let rec2_row = RowId::of_statement(&rec2).unwrap();
    let occ = occurrence(
        &voice.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &voice.pen.iss,
            occurrence_key_id: &new.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_100,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec2_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::Community(&w.group),
        },
    )
    .expect("occurrence draft");
    let by_voice = voice.engine.sign_draft(&occ).await.expect("sign");
    let by_new = new
        .engine
        .sign_draft(&further_voice(&by_voice, &new.pen).expect("voice"))
        .await
        .expect("sign");
    vec![rec2, by_voice, by_new]
}

/// The FOUNDER of a private room is a voice too (one of the two of a pair
/// chat): its own room key's record names the room, so a second device of
/// its person owes it a further room key, seen without a membership row.
async fn a_founder_voice_owes_a_room_seat(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let w = private_world(dsn).await;
    let pa = person(dsn, "user").await;
    put(&w.store, &pa.record).await;
    let pa_head = RowId::of_statement(&pa.record).unwrap();
    let (d1, d2) = (person(dsn, "user").await, person(dsn, "user").await);
    let seats = |label: &'static str| {
        let (store, who, voice) = (w.store.clone(), pa.pen.iss.clone(), w.ra.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[voice], &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            assert!(r.waiting.is_empty(), "{label}: {r:?}");
            r.owed
                .into_iter()
                .filter(|o| matches!(o.act, OwedAct::RoomSeat { .. }))
                .collect::<Vec<_>>()
        }
    };
    for (d, at) in [(&d1, 3_000), (&d2, 3_100)] {
        let r = device_record(&w.store, &pa, d).await;
        occurrence_of(
            &w.store,
            &pa,
            d,
            at,
            None,
            &Named {
                head: pa_head,
                cites: vec![r],
            },
        )
        .await;
        if at == 3_000 {
            assert!(seats("founder, one device").await.is_empty());
        }
    }
    let r = seats("founder, two devices").await;
    assert_eq!(r.len(), 1, "{r:?}");
    match &r[0].act {
        OwedAct::RoomSeat {
            room,
            voice,
            keys,
            devices,
        } => {
            assert_eq!(room, &w.group);
            assert_eq!(voice, &w.ra.pen.iss);
            assert_eq!((*keys, *devices), (1, 2));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r[0].signer, w.ra.pen.iss, "the founder voice signs");
    // Seated by the voice's own roster: cleared.
    for st in add_room_key_to(&w, &w.ra, &w.head_a, &pa.pen.iss, &w.rb2).await {
        put(&w.store, &st).await;
    }
    assert!(seats("founder, two keys").await.is_empty());
}

/// An unheld row of the voice's key roster is a WAIT: `owed_by` succeeds,
/// the other duties are still listed, and the row is in `waiting`.
async fn a_waiting_voice_roster_does_not_fail_the_read(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let w = private_world(dsn).await;
    let nb = person(dsn, "node").await;
    put(&w.store, &nb.record).await;
    bind_node(&w.store, &w.pb, &nb).await;
    // Addressed to this store's own node key, so the door keeps it.
    address_to(&w.store, &w.pb, &nb, &w.ra.pen.iss, 2_500).await;
    let pb_head = RowId::of_statement(&w.pb.record).unwrap();
    let d1 = person(dsn, "user").await;
    let r1 = device_record(&w.store, &w.pb, &d1).await;
    occurrence_of(
        &w.store,
        &w.pb,
        &d1,
        3_000,
        None,
        &Named {
            head: pb_head,
            cites: vec![r1],
        },
    )
    .await;
    // The voice's further key is added, its key record not held.
    let rows = add_room_key(&w).await;
    for st in &rows[1..] {
        put(&w.store, st).await;
    }
    let r = w
        .store
        .owed_by(&w.pb.pen.iss, std::slice::from_ref(&w.rb.pen.iss), &[])
        .await
        .expect("a wait is not an error");
    println!("OWED waiting roster: {r:?}");
    assert!(
        r.owed
            .iter()
            .any(|o| matches!(o.act, OwedAct::AddressedOccurrence { .. })),
        "the other duties are still listed: {r:?}"
    );
    assert!(
        r.waiting.contains(&RowId::of_statement(&rows[0]).unwrap()),
        "the unheld row is in waiting: {r:?}"
    );
}

/// `by` signs the epoch-1 grant of `minter`'s mint in the private room to
/// `key`, at the roster head `head`.
async fn private_grant(w: &PrivateWorld, by: &Person, key: &str, voice_head: &RowId) {
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let gid = group_id32(&w.group).expect("a group id");
    let to = wrap_set_to(w.store.federation_directory().as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|t| t.key == key)
        .unwrap_or_else(|| panic!("{key} is in the wrap set"));
    let g = key_grant(
        &by.pen,
        &to.grant_to(),
        &GrantAxis::Epoch {
            community: &w.group,
            minter: &w.ra.pen.iss,
            epoch: 1,
        },
        &GrantAt::PrivateRoom {
            kind: GroupKind::Community,
            id: &w.group,
            head: &w.wid.0,
            further_heads: &[],
            voice: &voice_head.0,
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("grant draft");
    put(&w.store, &by.engine.sign_draft(&g).await.expect("sign")).await;
}

/// `by` forwards the private room's epoch to `key`, citing `entitling`.
async fn private_forward(
    w: &PrivateWorld,
    by: &Person,
    key: &str,
    voice_head: &RowId,
    entitling: &RowId,
) {
    use ciris_persist::ask::produce::forward_grant;
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let gid = group_id32(&w.group).expect("a group id");
    let to = wrap_set_to(w.store.federation_directory().as_ref(), &gid)
        .await
        .expect("wrap set")
        .into_iter()
        .find(|t| t.key == key)
        .unwrap_or_else(|| panic!("{key} is in the wrap set"));
    let g = forward_grant(
        &by.pen,
        &[],
        &to.grant_to(),
        entitling,
        &GrantAxis::Epoch {
            community: &w.group,
            minter: &w.ra.pen.iss,
            epoch: 1,
        },
        &GrantAt::PrivateRoom {
            kind: GroupKind::Community,
            id: &w.group,
            head: &w.wid.0,
            further_heads: &[],
            voice: &voice_head.0,
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("forward draft");
    put(&w.store, &by.engine.sign_draft(&g).await.expect("sign")).await;
}

/// CIRISServer#985's pair chat, in a PRIVATE room: the minter owes the voice's
/// further room key; the voice that holds the mint forwards it to its own
/// further key, signed by the voice, citing the held grant to its live key.
async fn a_private_voices_further_key_is_owed_the_epoch_grant(dsn: &str) {
    use ciris_persist::ask::key_grants::HOLDER_MAY_FORWARD as FWD;
    use ciris_persist::ask::owed::OwedAct;
    let w = private_world(dsn).await;
    private_grant(&w, &w.ra, &w.ra.pen.iss, &w.head_a).await;
    private_grant(&w, &w.ra, &w.rb.pen.iss, &w.head_a).await;
    let owed = |label: &'static str, who: &Person, voices: Vec<String>| {
        let (store, who) = (w.store.clone(), who.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &voices, &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            assert!(r.waiting.is_empty(), "{label}: {r:?}");
            r
        }
    };
    let epoch = |r: &ciris_persist::ask::owed::OwedReading| {
        r.owed
            .iter()
            .filter(|o| matches!(o.act, OwedAct::EpochGrant { .. }))
            .count()
    };
    let r = owed("reached", &w.ra, vec![w.ra.pen.iss.clone()]).await;
    assert_eq!(epoch(&r), 0, "{r:?}");
    let r = owed("reached (voice)", &w.pb, vec![w.rb.pen.iss.clone()]).await;
    assert_eq!(epoch(&r), 0, "{r:?}");

    for st in add_room_key(&w).await {
        put(&w.store, &st).await;
    }
    let r = owed("further key (minter)", &w.ra, vec![w.ra.pen.iss.clone()]).await;
    assert_eq!(epoch(&r), 1, "{r:?}");
    assert_eq!(r.owed[0].signer, w.ra.pen.iss, "the minter signs");
    let mut entitling: Option<RowId> = None;
    if FWD {
        let r = owed("further key (voice)", &w.pb, vec![w.rb.pen.iss.clone()]).await;
        assert_eq!(epoch(&r), 1, "{r:?}");
        match &r.owed[0].act {
            OwedAct::EpochGrant { to, .. } => {
                assert_eq!((&to.voice, &to.key), (&w.rb.pen.iss, &w.rb2.pen.iss));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(r.owed[0].signer, w.rb.pen.iss, "the voice signs");
        assert_eq!(r.owed[0].cites.len(), 1, "the grant to the live key: {r:?}");
        entitling = Some(r.owed[0].cites[0]);
    }
    let r = owed("no voices passed", &w.pb, Vec::new()).await;
    assert_eq!(epoch(&r), 0, "a voice not passed owes nothing: {r:?}");

    match entitling {
        Some(e) => private_forward(&w, &w.rb, &w.rb2.pen.iss, &w.head_b, &e).await,
        None => private_grant(&w, &w.ra, &w.rb2.pen.iss, &w.head_b).await,
    }
    let r = owed("forwarded", &w.pb, vec![w.rb.pen.iss.clone()]).await;
    assert_eq!(epoch(&r), 0, "{r:?}");
    let r = owed("forwarded (minter)", &w.ra, vec![w.ra.pen.iss.clone()]).await;
    assert_eq!(epoch(&r), 0, "{r:?}");
}

/// CC 3.1.3.2: a person whose voice in a private room has fewer live room
/// keys than the person has live devices owes the voice a further room key:
/// a count, never a device. Nothing owed with `voices` empty.
async fn a_voice_with_fewer_room_keys_than_devices_owes_a_seat(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let w = private_world(dsn).await;
    let (store, pb, rb, group) = (w.store.clone(), &w.pb, &w.rb, w.group.clone());
    let (d1, d2) = (person(dsn, "user").await, person(dsn, "user").await);
    let pb_head = RowId::of_statement(&pb.record).unwrap();
    let owed = |label: &'static str, voices: Vec<String>| {
        let (store, who) = (store.clone(), pb.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &voices, &[]).await.expect("read");
            println!("OWED {label}: {:?}", r);
            assert!(r.waiting.is_empty(), "{label}: {r:?}");
            r
        }
    };
    let seats = |r: &ciris_persist::ask::owed::OwedReading| {
        r.owed
            .iter()
            .filter(|o| matches!(o.act, OwedAct::RoomSeat { .. }))
            .count()
    };
    // One device, one room key: nothing is owed.
    let r1 = device_record(&store, pb, &d1).await;
    occurrence_of(
        &store,
        pb,
        &d1,
        3_000,
        None,
        &Named {
            head: pb_head,
            cites: vec![r1],
        },
    )
    .await;
    let r = owed("one device, one key", vec![rb.pen.iss.clone()]).await;
    assert_eq!(seats(&r), 0, "{r:?}");
    // A second device: one room key against two devices.
    let r2 = device_record(&store, pb, &d2).await;
    occurrence_of(
        &store,
        pb,
        &d2,
        3_100,
        None,
        &Named {
            head: pb_head,
            cites: vec![r2],
        },
    )
    .await;
    let r = owed("two devices, one key", vec![rb.pen.iss.clone()]).await;
    assert_eq!(seats(&r), 1, "{r:?}");
    match &r.owed[0].act {
        OwedAct::RoomSeat {
            room,
            voice,
            keys,
            devices,
        } => {
            assert_eq!(room, &group);
            assert_eq!(voice, &rb.pen.iss);
            assert_eq!((*keys, *devices), (1, 2));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.owed[0].signer, rb.pen.iss, "the voice signs");
    assert!(r.owed[0].with.is_empty());
    let r = owed("no voices passed", Vec::new()).await;
    assert_eq!(seats(&r), 0, "with no voices none is listed: {r:?}");

    // The voice's further room key is added: nothing is owed.
    for st in add_room_key(&w).await {
        put(&store, &st).await;
    }
    let r = owed("two devices, two keys", vec![rb.pen.iss.clone()]).await;
    assert_eq!(seats(&r), 0, "{r:?}");
}

/// CC 4.4.3.16: a new member is granted the current epoch and no earlier
/// one; a member's new device every epoch the member's other keys hold. A
/// grant row that waits is not owed again.
async fn a_new_member_is_owed_only_the_current_epoch(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let c = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b, &c] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    for epoch in [1, 2] {
        grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, epoch).await;
        grant_epoch(&store, &a, &a, &group, &b.pen.iss, &wid_b, epoch).await;
    }
    let wid_c = join_room(&store, &a, &c, &group, &founding, 2_000).await;
    let _ = wid_c;
    let epochs = |r: &ciris_persist::ask::owed::OwedReading, to: &str| {
        let mut e: Vec<u64> = r
            .owed
            .iter()
            .filter_map(|o| match &o.act {
                OwedAct::EpochGrant { epoch, to: t, .. } if t.key == to => Some(*epoch),
                _ => None,
            })
            .collect();
        e.sort_unstable();
        e
    };
    let r = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    println!("OWED new member: {r:?}");
    assert!(r.waiting.is_empty(), "{r:?}");
    assert_eq!(epochs(&r, &c.pen.iss), vec![2], "C: the current epoch only");

    // B's new device: every epoch B holds.
    let b_head = RowId::of_statement(&b.record).unwrap();
    let r1 = device_record(&store, &b, &d).await;
    occurrence_of(
        &store,
        &b,
        &d,
        3_000,
        None,
        &Named {
            head: b_head,
            cites: vec![r1],
        },
    )
    .await;
    let r = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    println!("OWED new device: {r:?}");
    assert_eq!(epochs(&r, &c.pen.iss), vec![2], "C still the current only");
    assert_eq!(epochs(&r, &d.pen.iss), vec![1, 2], "D: every epoch B holds");
}

/// v63.4.0 (CC 4.4.3.16, CC 4.4.3.22): a removal closes the minter's newest
/// epoch. B holds epoch 1 and leaves; C joins. C is owed nothing: epoch 1 is
/// no longer the current one, and `unreached` naming C is not leave to grant.
/// The minter's next epoch has the resignation in its past: C is owed that
/// one and never epoch 1.
async fn a_removal_closes_the_newest_epoch(dsn: &str) {
    use ciris_persist::ask::key_grants::{grantable, mint_is_open, unreached};
    use ciris_persist::ask::owed::OwedAct;
    use ciris_persist::ask::produce::{resign, GrantTo, ResignRefs};
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let (a, b) = (person(dsn, "user").await, person(dsn, "user").await);
    let c = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b, &c] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    let dir = store.federation_directory();
    let dir = dir.as_ref();
    let me = &a.pen.iss;
    assert!(mint_is_open(dir, &group, me, 1).await.expect("read"));
    let g = grantable(dir, &group, me, 1).await.expect("read");
    assert_eq!(g.unreached.len(), 1, "B may be granted the open epoch");
    let held = [(me.clone(), 1), (me.clone(), 2)];
    let all = grant_all::as_one_by_one(dir, &group, &held, me, me, "epoch 1 open").await;
    assert_eq!(all.mints[0].to[0].to.key, b.pen.iss);
    assert_eq!(all.mints[0].entitling, None, "one's own mint needs none");
    assert!(!all.mint_next);
    grant_epoch(&store, &a, &a, &group, &b.pen.iss, &wid_b, 1).await;

    let voice = store
        .mls_signer_voice(&b.pen.iss)
        .await
        .expect("read")
        .expect("a voice head");
    let leave = resign(
        &b.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &wid_b.0,
            voice: &voice.head,
            voice_cites: &voice.cites,
            trusted_through: &[],
        },
        None,
        1_800,
    )
    .expect("resignation");
    let left = put(&store, &b.engine.sign_draft(&leave).await.expect("signs")).await;
    let wid_c = join_room(&store, &a, &c, &group, &founding, 2_000).await;
    assert!(!mint_is_open(dir, &group, me, 1).await.expect("read"));
    let lacks = unreached(dir, &group, me, 1).await.expect("read");
    assert!(lacks.iter().any(|w| w.key == c.pen.iss), "C lacks it");
    let g = grantable(dir, &group, me, 1).await.expect("read");
    assert!(g.unreached.is_empty(), "and may not have it: {g:?}");
    let all = grant_all::as_one_by_one(dir, &group, &held, me, me, "B left, C joined").await;
    assert!(!all.mint_next, "epoch 2 is new and covers B's leaving");
    let one = grant_all::as_one_by_one(dir, &group, &held[..1], me, me, "epoch 1 alone").await;
    assert!(
        one.mints.is_empty() && one.mint_next,
        "make epoch 2: {one:?}"
    );
    // Epoch 1 is closed: nobody new gets it. Epoch 2 is made and no grant of it
    // is written yet: it goes to everybody in the room, and B is not.
    let [new] = all.mints.as_slice() else {
        panic!("epoch 2 alone: {all:?}");
    };
    assert_eq!(new.epoch, 2);
    let to: Vec<&str> = new.to.iter().map(|r| r.to.key.as_str()).collect();
    assert_eq!(to.len(), 2, "{to:?}");
    assert!(to.contains(&me.as_str()) && to.contains(&c.pen.iss.as_str()));
    for r in &new.to {
        assert!(r.cite.contains(&left), "its first grants cite the removal");
        assert!(r.head.is_some());
    }
    let owed = || async {
        let r = store.owed_by(me, &[], &[]).await.expect("read");
        assert!(r.waiting.is_empty(), "{r:?}");
        r.owed
            .iter()
            .filter_map(|o| match &o.act {
                OwedAct::EpochGrant { epoch, to, .. } => Some((*epoch, to.key.clone())),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(owed().await, vec![], "nothing of the closed epoch");

    // The next epoch, minted to A with the resignation in its past.
    let mine = wrap_set_to(dir, &group_id32(&group).unwrap())
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == *me)
        .expect("A");
    let mut roster = mine.roster_heads.clone();
    roster.push(left);
    roster.sort_unstable();
    let to = GrantTo {
        voice: &mine.voice,
        key: &mine.key,
        roster: &roster,
    };
    let mint = key_grant(
        &a.pen,
        &to,
        &GrantAxis::Epoch {
            community: &group,
            minter: me,
            epoch: 2,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: &group,
            head: &wid_c.0,
            further_heads: &[],
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("grant draft");
    put(&store, &a.engine.sign_draft(&mint).await.expect("signs")).await;
    assert!(mint_is_open(dir, &group, me, 2).await.expect("read"));
    assert_eq!(owed().await, vec![(2, c.pen.iss.clone())]);
    let all = grant_all::as_one_by_one(dir, &group, &held, me, me, "epoch 2 minted").await;
    assert_eq!((all.mints.len(), all.mints[0].epoch), (1, 2));
    assert_eq!(all.mints[0].to[0].to.key, c.pen.iss);
    let t = &all.mints[0].to[0].to;
    let grant_c = |head: RowId, cite: &[RowId], tag: &[u8]| {
        let mut roster = t.roster_heads.clone();
        roster.extend(cite);
        roster.sort_unstable();
        roster.dedup();
        key_grant(
            &a.pen,
            &GrantTo {
                voice: &t.voice,
                key: &t.key,
                roster: &roster,
            },
            &GrantAxis::Epoch {
                community: &group,
                minter: me,
                epoch: 2,
            },
            &GrantAt::Room {
                kind: GroupKind::Community,
                id: &group,
                head: &head.0,
                further_heads: &[],
            },
            "xwing_hpke_aes256_gcm_hkdf_sha256",
            tag,
            4_100,
        )
        .expect("grant draft")
    };
    // B's joining and C's are two heads, and B's leaving is a removal in the
    // past of neither. The grant to C names the head C is seated at, whichever
    // row id is the smaller, and cites the rest.
    let mut rest = vec![wid_b, left];
    rest.sort_unstable();
    let r = &all.mints[0].to[0];
    assert_eq!((r.head, &r.cite), (Some(wid_c), &rest));
    // Naming one head, with the removal, but not the head C joined under: C has
    // no seat in the grant's past, so it concludes nothing and C is still owed
    // the epoch.
    let d = grant_c(wid_b, &[left], b"one head");
    let half = put(&store, &a.engine.sign_draft(&d).await.expect("signs")).await;
    assert_eq!(
        ciris_persist::ask::key_grants::grant_reading(dir, &half)
            .await
            .expect("read"),
        ciris_persist::ask::key_grants::GrantReading::NotSeat
    );
    let again = grant_all::as_one_by_one(dir, &group, &held, me, me, "one head named").await;
    assert_eq!(again.mints, all.mints, "C is owed epoch 2 as before");
    // Citing C's head seats C no more: who is a member is read at the head the
    // grant names.
    let d = grant_c(wid_b, &[left, wid_c], b"the other head cited");
    let cited = put(&store, &a.engine.sign_draft(&d).await.expect("signs")).await;
    assert_eq!(
        ciris_persist::ask::key_grants::grant_reading(dir, &cited)
            .await
            .expect("read"),
        ciris_persist::ask::key_grants::GrantReading::NotSeat
    );
    // Granted as the answer says: it concludes, and nothing is left to give.
    let d = grant_c(r.head.expect("a head"), &r.cite, b"as answered");
    put(&store, &a.engine.sign_draft(&d).await.expect("signs")).await;
    let all = grant_all::as_one_by_one(dir, &group, &held, me, me, "C has epoch 2").await;
    assert!(all.mints.is_empty(), "{all:?}");
    assert!(
        mint_is_open(dir, &group, me, 2).await.expect("read"),
        "it covers the removal"
    );
}

/// v63.6.0 (CIRISServer#1121): B and C are let in at the same time, so B is
/// seated under one head and C under the other. B's mint is owed to C, and no
/// head seats both: a grant naming either head concludes nothing. v63.7.0
/// (CIRISServer#1124): the answer names both heads, and a grant naming them
/// concludes. A's mint reaches both, each at its own head.
async fn two_let_in_at_once(dsn: &str) {
    use ciris_persist::ask::key_grants::{grant_reading, GrantReading};
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let (a, b) = (person(dsn, "user").await, person(dsn, "user").await);
    let c = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b, &c] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    let wid_c = join_room(&store, &a, &c, &group, &founding, 1_300).await;
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    grant_epoch(&store, &b, &b, &group, &b.pen.iss, &wid_b, 1).await;
    let dir = store.federation_directory();
    let dir = dir.as_ref();
    let (pa, pb, pc) = (&a.pen.iss, &b.pen.iss, &c.pen.iss);

    let of_a = grant_all::as_one_by_one(dir, &group, &[(pa.clone(), 1)], pa, pa, "A").await;
    let at = |k: &String| {
        let r = of_a.mints[0].to.iter().find(|r| r.to.key == *k);
        let r = r.expect("owed");
        (r.head, r.cite.clone())
    };
    assert_eq!(at(pb), (Some(wid_b), vec![wid_c]));
    assert_eq!(at(pc), (Some(wid_c), vec![wid_b]));

    let of_b = grant_all::as_one_by_one(dir, &group, &[(pb.clone(), 1)], pb, pb, "B").await;
    let to_c = of_b.mints[0].to.iter().find(|r| r.to.key == *pc);
    let to_c = to_c.expect("C is owed it");
    let (least, other) = (wid_b.min(wid_c), wid_b.max(wid_c));
    assert_eq!(
        (to_c.head, &to_c.further_heads, to_c.cite.len()),
        (Some(least), &vec![other], 0)
    );
    let wrap = wrap_set_to(dir, &group_id32(&group).unwrap()).await;
    let wrap = wrap.expect("wrap set");
    let t = wrap.iter().find(|w| w.key == *pc).expect("C");
    for (head, cited, further) in [
        (wid_b, vec![wid_c], vec![]),
        (wid_c, vec![wid_b], vec![]),
        (least, vec![], vec![other.0]),
    ] {
        let mut roster = t.roster_heads.clone();
        roster.extend(cited);
        roster.sort_unstable();
        let d = key_grant(
            &b.pen,
            &ciris_persist::ask::produce::GrantTo {
                voice: &t.voice,
                key: &t.key,
                roster: &roster,
            },
            &GrantAxis::Epoch {
                community: &group,
                minter: pb,
                epoch: 1,
            },
            &GrantAt::Room {
                kind: GroupKind::Community,
                id: &group,
                head: &head.0,
                further_heads: &further,
            },
            "xwing_hpke_aes256_gcm_hkdf_sha256",
            b"wrapped",
            4_000,
        )
        .expect("grant draft");
        let g = put(&store, &b.engine.sign_draft(&d).await.expect("signs")).await;
        let r = grant_reading(dir, &g).await.expect("read");
        let concludes = matches!(r, GrantReading::Concludes { .. });
        assert_eq!(concludes, !further.is_empty(), "{r:?}");
    }

    // A writes epoch 2, and every grant names a head its recipient is no member
    // at: nobody holds it, and what A seals under it nobody reads. The answer
    // says to make the next one, and epoch 3 goes to everybody.
    let asked = [(pa.clone(), 2)];
    let new = grant_all::as_one_by_one(dir, &group, &asked, pa, pa, "epoch 2 made").await;
    assert!(!new.mint_next && new.mints[0].to.len() == 3, "{new:?}");
    grant_epoch(&store, &a, &a, &group, pb, &wid_c, 2).await;
    grant_epoch(&store, &a, &a, &group, pc, &wid_b, 2).await;
    let all = grant_all::as_one_by_one(dir, &group, &asked, pa, pa, "epoch 2 lost").await;
    assert!(all.mint_next && all.mints.is_empty(), "{all:?}");
    let asked = [(pa.clone(), 2), (pa.clone(), 3)];
    let all = grant_all::as_one_by_one(dir, &group, &asked, pa, pa, "epoch 3 made").await;
    assert!(!all.mint_next, "{all:?}");
    assert_eq!((all.mints.len(), all.mints[0].epoch), (1, 3));
}

/// A grant row whose reading waits (its roster head is not held) is not a
/// key reached and not a key owed: the minter would wrap it twice.
async fn a_waiting_grant_is_not_owed_again(dsn: &str) {
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    let before = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert_eq!(before.owed.len(), 1, "B is unreached: {before:?}");
    // B's grant cites a roster head that is not held.
    let missing = RowId([0x77; 32]);
    grant_epoch(&store, &a, &a, &group, &b.pen.iss, &missing, 1).await;
    let _ = wid_b;
    let after = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    println!("OWED waiting grant: {after:?}");
    assert!(
        after.owed.is_empty(),
        "a key whose grant waits is not owed: {after:?}"
    );
    assert!(!after.waiting.is_empty(), "the wait is reported: {after:?}");
    let me = &a.pen.iss;
    let dir = store.federation_directory();
    let dir = dir.as_ref();
    let asked = [(me.clone(), 1)];
    let all = grant_all::as_one_by_one(dir, &group, &asked, me, me, "a grant waits").await;
    assert!(!all.mints[0].waiting.is_empty(), "{all:?}");
    assert!(!all.mint_next, "a waiting grant closes no mint: {all:?}");
}

/// CC 4.4.3.22 through the one sealer reading: a MEMBER's epoch grant naming
/// the minter's mint reaches nothing and hides nothing. Member B signs a grant
/// of A's epoch 1 to C's key, (i) citing a head that never arrives, (ii) at the
/// head of ANOTHER room (held), (iii) at C's real roster head
/// with a junk wrap. In every case A's `owed_by` STILL lists the grant to C's
/// key; A's own grant then clears it.
async fn a_members_grant_of_the_mint_reaches_nothing_and_hides_nothing(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    use ciris_persist::ask::seats::{group_id32, wrap_set_to};
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    let c = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &b, &c] {
        put(&store, &x.record).await;
    }
    let (group, founding) = public_room(&store, &a).await;
    let (_, other_founding) = public_room(&store, &a).await;
    let wid_b = join_room(&store, &a, &b, &group, &founding, 1_200).await;
    let wid_c = join_room(&store, &a, &c, &group, &founding, 2_000).await;
    grant_epoch(&store, &a, &a, &group, &a.pen.iss, &founding, 1).await;
    grant_epoch(&store, &a, &a, &group, &b.pen.iss, &wid_b, 1).await;
    let lists_c = |r: &ciris_persist::ask::owed::OwedReading| {
        r.owed
            .iter()
            .any(|o| matches!(&o.act, OwedAct::EpochGrant { to, .. } if to.key == c.pen.iss))
    };
    let r = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert!(lists_c(&r), "C is unreached to begin with: {r:?}");
    let dir = store.federation_directory();
    let to = wrap_set_to(dir.as_ref(), &group_id32(&group).expect("gid"))
        .await
        .expect("wrap set")
        .into_iter()
        .find(|w| w.key == c.pen.iss)
        .expect("C in the wrap set");
    let missing = RowId([0x66; 32]);
    let cases: [(&str, RowId, &[u8]); 3] = [
        ("head never arrives", missing, b"wrapped"),
        ("head of another room", other_founding, b"wrapped"),
        ("junk wrap", wid_c, b"\x00junk"),
    ];
    for (name, head, wrap) in cases {
        let g = key_grant(
            &b.pen,
            &to.grant_to(),
            &GrantAxis::Epoch {
                community: &group,
                minter: &a.pen.iss,
                epoch: 1,
            },
            &GrantAt::Room {
                kind: GroupKind::Community,
                id: &group,
                head: &head.0,
                further_heads: &[],
            },
            "xwing_hpke_aes256_gcm_hkdf_sha256",
            wrap,
            4_000,
        )
        .expect("grant draft");
        put(&store, &b.engine.sign_draft(&g).await.expect("sign")).await;
        let r = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
        println!("OWED member grant {name}: {r:?}");
        assert!(lists_c(&r), "{name}: a member's row hides C's key: {r:?}");
    }
    grant_epoch(&store, &a, &a, &group, &c.pen.iss, &wid_c, 1).await;
    let r = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert!(!lists_c(&r), "A's own grant clears it: {r:?}");
}

/// One room the Kernel cannot judge must not cost the person their other
/// duties: a grant naming a community whose founding has RIVALS (two founding
/// rows of one group id) is `failed`, and the occurrence duty is still listed.
async fn a_room_with_rivals_does_not_fail_the_read(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    use ciris_persist::ask::produce::GrantTo;
    let a = person(dsn, "user").await;
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let store = a.engine.clone();
    for x in [&a, &p, &nb] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    // Addressed to this store's own node key, so the door keeps it.
    address_to(&store, &p, &nb, &a.pen.iss, 2_500).await;
    let nonce: [u8; 32] = fresh();
    let founders = [Founder {
        key: p.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [p.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holders)];
    let mut group = String::new();
    let mut first = None;
    for name in ["chat", "chat, the rival"] {
        let f = found_room(
            &p.pen,
            &Founding {
                kind: GroupKind::Community,
                name,
                founders: &founders,
                duty_holders: &duties,
                consensus_protocol: "majority",
                founded_at_ms: 1_000,
                nonce: &nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("room draft");
        group = f.group.clone();
        let id = put(&store, &p.engine.sign_draft(&f.draft).await.expect("sign")).await;
        first.get_or_insert(id);
    }
    let head = first.expect("a founding");
    let g = key_grant(
        &p.pen,
        &GrantTo {
            voice: &p.pen.iss,
            key: &p.pen.iss,
            roster: &[],
        },
        &GrantAxis::Epoch {
            community: &group,
            minter: &p.pen.iss,
            epoch: 1,
        },
        &GrantAt::Room {
            kind: GroupKind::Community,
            id: &group,
            head: &head.0,
            further_heads: &[],
        },
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        4_000,
    )
    .expect("grant draft");
    put(&store, &p.engine.sign_draft(&g).await.expect("sign")).await;
    let p_head = RowId::of_statement(&p.record).unwrap();
    let d1 = person(dsn, "user").await;
    let r1 = device_record(&store, &p, &d1).await;
    occurrence_of(
        &store,
        &p,
        &d1,
        3_000,
        None,
        &Named {
            head: p_head,
            cites: vec![r1],
        },
    )
    .await;
    let r = store
        .owed_by(&p.pen.iss, &[], &[])
        .await
        .expect("a room that cannot be judged is not an error");
    println!("OWED rivals: {r:?}");
    assert!(
        r.owed
            .iter()
            .any(|o| matches!(o.act, OwedAct::AddressedOccurrence { .. })),
        "the other duties are still listed: {r:?}"
    );
    assert!(
        r.failed.iter().any(|(subject, _)| subject == &group),
        "the bad room is named in failed: {r:?}"
    );
}

/// The owed bindings of `r`: `(node, contact)` of each.
fn binding_duties(r: &ciris_persist::ask::owed::OwedReading) -> Vec<(String, String)> {
    use ciris_persist::ask::owed::OwedAct;
    r.owed
        .iter()
        .filter_map(|o| match &o.act {
            OwedAct::AddressedBinding { node, contact, .. } => {
                Some((node.clone(), contact.clone()))
            }
            _ => None,
        })
        .collect()
}

/// `revoker` ends `binding` of `node` (the owner's revocation of one binding).
async fn end_binding(store: &Engine, revoker: &Person, node: &Person, binding: &RowId, at: u64) {
    let d = ciris_persist::ask::produce::revoke_owner_binding(
        &revoker.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &node.pen.iss,
            revoked_after_ms: None,
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: at,
        },
        &binding.0,
    )
    .expect("the revocation drafts");
    put(store, &revoker.engine.sign_draft(&d).await.expect("signs")).await;
}

/// CC 5.4.6 (CIRISServer#1020) -- `owed_by` over the contacts the caller
/// accepted (an acceptance is no signed row). P owns two nodes, NB and NX.
/// Accepted and no binding anywhere: owed for both nodes. One node has it:
/// owed for the other. Not on the list: nothing, whatever the nodes hold.
/// Ended by the owner after the acceptance: nothing; accepted again after the
/// end: owed.
async fn a_node_owes_its_binding_to_each_accepted_contact(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let nx = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let store = nb.engine.clone();
    for x in [&p, &nb, &nx, &c] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    bind_node_at(&store, &p, &nx, 600).await;
    let owed = |label: &'static str, accepted: Vec<(String, u64)>| {
        let (store, who) = (store.clone(), p.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[], &accepted).await.expect("read");
            println!("OWED {label}: {r:?}");
            r
        }
    };
    let both = |r: &ciris_persist::ask::owed::OwedReading| {
        let mut d = binding_duties(r);
        d.sort();
        d
    };
    let accepted = |at: u64| vec![(c.pen.iss.clone(), at)];

    let r = owed("accepted, no binding", accepted(1_000)).await;
    let mut want = vec![
        (nb.pen.iss.clone(), c.pen.iss.clone()),
        (nx.pen.iss.clone(), c.pen.iss.clone()),
    ];
    want.sort();
    assert_eq!(both(&r), want, "owed for every node: {r:?}");
    let duty = r
        .owed
        .iter()
        .find(|o| {
            matches!(
                o.act,
                ciris_persist::ask::owed::OwedAct::AddressedBinding { .. }
            )
        })
        .expect("a duty");
    assert_eq!(duty.signer, p.pen.iss, "P signs it");
    assert_eq!(duty.with.len(), 1, "the node voices it");

    let on_nb = address_to(&store, &p, &nb, &c.pen.iss, 2_500).await;
    let r = owed("NB bound", accepted(1_000)).await;
    assert_eq!(
        binding_duties(&r),
        vec![(nx.pen.iss.clone(), c.pen.iss.clone())],
        "{r:?}"
    );
    let duty = r
        .owed
        .iter()
        .find(|o| {
            matches!(
                o.act,
                ciris_persist::ask::owed::OwedAct::AddressedBinding { .. }
            )
        })
        .expect("duty");
    assert!(duty.cites.contains(&on_nb), "it cites NB's binding");

    let r = owed("not on the list", Vec::new()).await;
    assert!(binding_duties(&r).is_empty(), "{r:?}");

    let on_nx = address_to(&store, &p, &nx, &c.pen.iss, 3_000).await;
    let r = owed("both bound", accepted(1_000)).await;
    assert!(binding_duties(&r).is_empty(), "settled: {r:?}");
    assert!(r.waiting.is_empty(), "{r:?}");

    // Ended by the owner after the acceptance: not owed.
    end_binding(&store, &p, &nx, &on_nx, 4_000).await;
    let r = owed("NX ended after accepting", accepted(1_000)).await;
    assert!(binding_duties(&r).is_empty(), "an end is not undone: {r:?}");
    // NB's binding ended too: still nothing.
    end_binding(&store, &p, &nb, &on_nb, 4_500).await;
    let r = owed("both ended", accepted(1_000)).await;
    assert!(binding_duties(&r).is_empty(), "{r:?}");
    // Accepted again after the ends: owed for both.
    let r = owed("accepted again", accepted(5_000)).await;
    assert_eq!(both(&r), want, "{r:?}");
}

/// The binding of NX addressed to C, signed by a SECOND DEVICE of P (`kid`
/// the device, `iss` the person) and voiced by NX, is held in the owner's
/// name. The Kernel (0.7.4) counts it at once: nothing is owed and nothing
/// waits, however often the list is read.
async fn a_second_devices_binding_is_waited_on_not_owed_again(dsn: &str) {
    let p = person(dsn, "user").await;
    let nb = person(dsn, "node").await;
    let nx = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let d = person(dsn, "user").await;
    let store = nb.engine.clone();
    for x in [&p, &nb, &nx, &c] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &nb).await;
    bind_node_at(&store, &p, &nx, 600).await;
    address_to(&store, &p, &nb, &c.pen.iss, 2_500).await;
    let p_head = RowId::of_statement(&p.record).unwrap();
    let r1 = device_record(&store, &p, &d).await;
    occurrence_of(
        &store,
        &p,
        &d,
        3_000,
        None,
        &Named {
            head: p_head,
            cites: vec![r1],
        },
    )
    .await;
    let accepted = vec![(c.pen.iss.clone(), 1_000u64)];
    let r = store
        .owed_by(&p.pen.iss, &[], &accepted)
        .await
        .expect("read");
    assert_eq!(
        binding_duties(&r),
        vec![(nx.pen.iss.clone(), c.pen.iss.clone())],
        "{r:?}"
    );
    let by_device = Pen {
        kid: d.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let draft = ciris_persist::ask::produce::owner_binding_for(
        &by_device,
        &nx.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &c.pen.iss,
            contact_code: None,
        }),
        3_500,
    )
    .expect("addressed binding");
    let o = d.engine.sign_draft(&draft).await.expect("the device signs");
    let v = nx
        .engine
        .sign_draft(&further_voice(&o, &nx.pen).expect("voice"))
        .await
        .expect("node signs");
    let held = put(&store, &o).await;
    put(&store, &v).await;
    for round in 0..2 {
        let r = store
            .owed_by(&p.pen.iss, &[], &accepted)
            .await
            .expect("read");
        assert!(
            binding_duties(&r).is_empty(),
            "round {round}: the held binding is not owed again: {r:?}"
        );
        assert!(
            !r.waiting.contains(&held),
            "round {round}: a binding the second device signed counts, nothing waits: {r:?}"
        );
    }
    // The owner ends that binding after the contact was accepted: nothing is
    // owed and nothing waits; accepted again after the end: owed again.
    end_binding(&store, &p, &nx, &held, 4_000).await;
    let r = store
        .owed_by(&p.pen.iss, &[], &accepted)
        .await
        .expect("read");
    assert!(binding_duties(&r).is_empty(), "an end is not undone: {r:?}");
    assert!(
        !r.waiting.contains(&held),
        "an ended binding is not waited on: {r:?}"
    );
    let again = vec![(c.pen.iss.clone(), 5_000u64)];
    let r = store.owed_by(&p.pen.iss, &[], &again).await.expect("read");
    assert_eq!(
        binding_duties(&r),
        vec![(nx.pen.iss.clone(), c.pen.iss.clone())],
        "accepted again after the end: {r:?}"
    );
}

// ---------------------------------------------------------------------------
// v63.1.0 (CIRISEdge#1149, CIRISPersist#1327) -- a direct link forms when two
// people accepted each other, whichever device accepted; a row not held is a
// wait, never a no. `may_show_address(me, peer)` over `chosen_by_owner_read`.
// ---------------------------------------------------------------------------

/// P (nodes N1, N2), C (node NC) and a stranger S (node NS): records held,
/// nothing bound.
struct Link {
    store: Engine,
    p: Person,
    n1: Person,
    n2: Person,
    c: Person,
    nc: Person,
    s: Person,
    ns: Person,
}

async fn link(dsn: &str) -> Link {
    verdict_log::init();
    let p = person(dsn, "user").await;
    let n1 = person(dsn, "node").await;
    let n2 = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let nc = person(dsn, "node").await;
    let s = person(dsn, "user").await;
    let ns = person(dsn, "node").await;
    let store = n1.engine.clone();
    for x in [&p, &n1, &n2, &c, &nc, &s, &ns] {
        put(&store, &x.record).await;
    }
    Link {
        store,
        p,
        n1,
        n2,
        c,
        nc,
        s,
        ns,
    }
}

/// [`link`], the store being N2's own: a node keeps an addressed row of its
/// person, so it must be the person's.
async fn link_at_n2(dsn: &str) -> Link {
    let mut l = link(dsn).await;
    l.store = l.n2.engine.clone();
    for x in [&l.p, &l.n1, &l.n2, &l.c, &l.nc, &l.s, &l.ns] {
        put(&l.store, &x.record).await;
    }
    l
}

/// `may_show_address(me, peer)` on `l`'s store, printed.
async fn shown(l: &Link, label: &str, me: &Person, peer: &Person) -> MayReceive {
    let r = l
        .store
        .may_show_address(&me.pen.iss, &peer.pen.iss)
        .await
        .expect("read");
    println!("DIRECT {label}: {r:?}");
    r
}

/// The rows a `Waiting` names.
fn waits(r: &MayReceive) -> Vec<RowId> {
    match r {
        MayReceive::Waiting { lacks } => lacks.clone(),
        other => panic!("not a wait: {other:?}"),
    }
}

/// `owner`'s binding of `node`, addressed to `contact` (`None`: federation,
/// unaddressed), with the owner's row put and the node's voice NOT: the id,
/// and the voice to put later.
async fn half_binding(
    store: &Engine,
    owner: &Person,
    node: &Person,
    contact: Option<&str>,
    at: u64,
) -> (RowId, Vec<u8>) {
    let draft = match contact {
        Some(contact) => ciris_persist::ask::produce::owner_binding_for(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::SelfScope,
            Some(&ciris_persist::ask::produce::Addressed {
                contact,
                contact_code: None,
            }),
            at,
        ),
        None => owner_binding(
            &owner.pen,
            &node.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            at,
        ),
    }
    .expect("binding");
    let o = owner.engine.sign_draft(&draft).await.expect("owner signs");
    let v = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("node signs");
    let id = put(store, &o).await;
    (id, v)
}

/// Two people who accepted each other get a direct link; a stranger who holds
/// the code gets none, and a stranger's half-voiced binding of MY node turns
/// no answer into a wait. (CC 5.4.6: only a peer the owner addressed.)
async fn a_stranger_holding_the_code_is_no(dsn: &str) {
    let l = link(dsn).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node(&l.store, &l.s, &l.ns).await;
    address_to(&l.store, &l.p, &l.n1, &l.c.pen.iss, 2_000).await;
    let to_c = shown(&l, "N1 to NC, accepted", &l.n1, &l.nc).await;
    let to_s = shown(&l, "N1 to NS, a stranger", &l.n1, &l.ns).await;
    assert!(matches!(to_c, MayReceive::Yes), "{to_c:?}");
    assert!(matches!(to_s, MayReceive::No), "{to_s:?}");
    // The stranger writes an owner binding of N1 in its own name, voiced by
    // nobody else: an incomplete row about MY node that no one of mine wrote.
    let draft = owner_binding(
        &l.s.pen,
        &l.n1.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        4_000,
    )
    .expect("binding");
    put(
        &l.store,
        &l.s.engine.sign_draft(&draft).await.expect("signs"),
    )
    .await;
    let to_c = shown(&l, "N1 to NC after the stranger's row", &l.n1, &l.nc).await;
    let to_s = shown(&l, "N1 to NS after the stranger's row", &l.n1, &l.ns).await;
    assert!(
        matches!(to_c, MayReceive::Yes),
        "a stranger's incomplete row does not undo a Yes: {to_c:?}"
    );
    assert!(
        matches!(to_s, MayReceive::No),
        "a stranger's incomplete row is no permanent wait: {to_s:?}"
    );
}

/// v63.4.0 (CC 3.2) -- a binding of MINE held in the owner's voice alone is no
/// binding in force: N2's only binding is addressed to C, and N2 shows C
/// nothing and waits on nothing. The node's voice lands: `Yes`.
async fn a_half_binding_of_mine_is_a_no_then_yes(dsn: &str) {
    let l = link(dsn).await;
    bind_node(&l.store, &l.c, &l.nc).await;
    // The store is N1's: it keeps P's addressed row once N1 is P's node.
    bind_node(&l.store, &l.p, &l.n1).await;
    let (_, voice) = half_binding(&l.store, &l.p, &l.n2, Some(&l.c.pen.iss), 2_000).await;
    let before = shown(&l, "N2 to NC, its binding half-voiced", &l.n2, &l.nc).await;
    assert!(matches!(before, MayReceive::No), "one voice: {before:?}");
    put(&l.store, &voice).await;
    let after = shown(&l, "N2 to NC, the node's voice landed", &l.n2, &l.nc).await;
    assert!(matches!(after, MayReceive::Yes), "{after:?}");
}

/// The same for a row about the PEER: C's binding of NC is held in C's voice
/// alone, so NC has no owner and is no node of the contact P addressed.
async fn a_half_binding_of_the_peer_is_a_no_then_yes(dsn: &str) {
    let l = link(dsn).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    address_to(&l.store, &l.p, &l.n1, &l.c.pen.iss, 2_000).await;
    let (_, voice) = half_binding(&l.store, &l.c, &l.nc, None, 1_500).await;
    let before = shown(&l, "N1 to NC, NC's binding half-voiced", &l.n1, &l.nc).await;
    assert!(matches!(before, MayReceive::No), "one voice: {before:?}");
    put(&l.store, &voice).await;
    let after = shown(&l, "N1 to NC, the peer's node voice landed", &l.n1, &l.nc).await;
    assert!(matches!(after, MayReceive::Yes), "{after:?}");
}

/// A node of mine whose binding is held in one voice is not mine yet: it
/// gives no `Yes`, it makes nothing wait, and it blocks no other node's `Yes`.
async fn a_half_bound_node_never_blocks_anothers_yes(dsn: &str) {
    let l = link(dsn).await;
    let n3 = person(dsn, "node").await;
    put(&l.store, &n3.record).await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    // N3's only binding is addressed to C and half-voiced: N3 is not P's.
    let (_, voice3) = half_binding(&l.store, &l.p, &n3, Some(&l.c.pen.iss), 2_000).await;
    let r = shown(&l, "N1 to NC, N3 half-bound", &l.n1, &l.nc).await;
    assert!(matches!(r, MayReceive::No), "nothing addressed: {r:?}");
    // N2's binding addressed to C is whole: Yes at N1, N3 still half-bound.
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    address_to(&l.store, &l.p, &l.n2, &l.c.pen.iss, 2_500).await;
    let r = shown(&l, "N1 to NC, N2 addressed, N3 half-bound", &l.n1, &l.nc).await;
    assert!(matches!(r, MayReceive::Yes), "{r:?}");
    put(&l.store, &voice3).await;
    let r = shown(&l, "N1 to NC, all held", &l.n1, &l.nc).await;
    assert!(matches!(r, MayReceive::Yes), "{r:?}");
}

/// The room members of the pair form row by row (CIRISPersist#1327): the
/// room key's record, the in-room binding of the contact's node in the room
/// key's voice, then the node's, then a new device key of the contact's
/// person in one voice, then both. B accepted A throughout: no step reads No,
/// and the last reads Yes. Then B ends the acceptance: No at every step of
/// the same sequence, never a wait.
async fn the_rooms_forming_never_reads_no_for_an_accepted_contact(dsn: &str) {
    use ciris_persist::ask::produce::{GroupKind, RoomKeyFacts};
    verdict_log::init();
    for accepted in [true, false] {
        let a = person(dsn, "user").await;
        let na = person(dsn, "node").await;
        let b = person(dsn, "user").await;
        let nb = person(dsn, "node").await;
        let ra = person(dsn, "user").await;
        let d = person(dsn, "user").await;
        let store = nb.engine.clone();
        let mut records = Vec::new();
        for x in [&a, &na, &b, &nb, &d] {
            records.push(put(&store, &x.record).await);
        }
        bind_node(&store, &a, &na).await;
        bind_node(&store, &b, &nb).await;
        let addressed = address_to(&store, &b, &nb, &a.pen.iss, 2_000).await;
        if !accepted {
            end_binding(&store, &b, &nb, &addressed, 2_500).await;
        }
        let show = |label: &'static str| {
            let (store, me, peer) = (store.clone(), nb.pen.iss.clone(), na.pen.iss.clone());
            async move {
                let r = store.may_show_address(&me, &peer).await.expect("read");
                println!("SEQUENCE accepted={accepted} {label}: {r:?}");
                r
            }
        };
        let mut steps: Vec<(&str, MayReceive)> = vec![("start", show("start").await)];
        let group = ciris_persist::federation::edition2::group_id::derive_group_id(
            "community",
            &[ra.pen.iss.as_str()],
            1000,
            &[7; 32],
        );
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            &group,
            &ra.pen.kid,
            &a.pen.iss,
            &[5; 32],
        )
        .expect("commitment");
        let xw = vec![0x42u8; 1216];
        let rec = key_record(&KeyRecord {
            key: &ra.key,
            identity_types: &["user"],
            asserted_at_ms: 900,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &group,
                kind: GroupKind::Community,
                kem_xwing_pubkey: &xw,
                seat_commitment: &commitment,
                voice: None,
            }),
            issuer: None,
        })
        .expect("room key record");
        put(&store, &ra.engine.sign_draft(&rec).await.expect("sign")).await;
        steps.push(("room key record", show("room key record").await));
        let draft = owner_binding(
            &ra.pen,
            &na.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Community(&group),
            3_000,
        )
        .expect("in-room binding");
        let by_room = ra.engine.sign_draft(&draft).await.expect("room key signs");
        put(&store, &by_room).await;
        steps.push((
            "in-room binding, room key's voice",
            show("in-room half").await,
        ));
        let by_node = na
            .engine
            .sign_draft(&further_voice(&by_room, &na.pen).expect("voice"))
            .await
            .expect("node signs");
        put(&store, &by_node).await;
        steps.push(("in-room binding, both voices", show("in-room whole").await));
        let occ = occurrence(
            &a.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &a.pen.iss,
                occurrence_key_id: &d.pen.iss,
                device_class: "phone",
                asserted_at_ms: 3_500,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &records[0].0,
                further_heads: &[],
                cites: &[records[4].0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("occurrence draft");
        let by_a = a.engine.sign_draft(&occ).await.expect("person signs");
        let by_d = d
            .engine
            .sign_draft(&further_voice(&by_a, &d.pen).expect("voice"))
            .await
            .expect("device signs");
        put(&store, &by_d).await;
        steps.push(("new device key, its voice only", show("device half").await));
        put(&store, &by_a).await;
        steps.push(("new device key, both voices", show("device whole").await));
        for (step, got) in &steps {
            if accepted {
                assert!(
                    !matches!(got, MayReceive::No),
                    "accepted: never No while the room forms; step `{step}`: {got:?}"
                );
            } else {
                assert!(
                    matches!(got, MayReceive::No),
                    "withdrawn: No, not a wait, while the room forms; step `{step}`: {got:?}"
                );
            }
        }
        if accepted {
            let last = &steps.last().expect("steps").1;
            assert!(matches!(last, MayReceive::Yes), "{last:?}");
        }
    }
}

/// A binding of N2 addressed to C, signed by P's SECOND device D (`kid` the
/// device, `iss` the person) and voiced by N2; the device's record, issued by
/// P, is held only where `with_record`. The binding row's id and the record's
/// statement.
async fn device_signed_binding(
    store: &Engine,
    p: &Person,
    d: &Person,
    node: &Person,
    contact: &str,
    at: u64,
    with_record: bool,
) -> (RowId, Vec<u8>) {
    let rec = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    })
    .expect("device record draft");
    let record = d.engine.sign_draft(&rec).await.expect("signs");
    if with_record {
        put(store, &record).await;
        let head = RowId::of_statement(&p.record).expect("row id");
        let r = RowId::of_statement(&record).expect("row id");
        occurrence_of(
            store,
            p,
            d,
            2_000,
            None,
            &Named {
                head,
                cites: vec![r],
            },
        )
        .await;
    }
    let by_device = Pen {
        kid: d.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let draft = ciris_persist::ask::produce::owner_binding_for(
        &by_device,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact,
            contact_code: None,
        }),
        at,
    )
    .expect("addressed binding");
    let o = d.engine.sign_draft(&draft).await.expect("the device signs");
    let v = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("node signs");
    let id = put(store, &o).await;
    put(store, &v).await;
    (id, record)
}

/// The device list of P lacks a row (the device's record, issued by P): the
/// binding D signed cannot be counted, and the answer is a wait that names a
/// row, at the node that holds the binding and at P's other node, never a no.
async fn a_device_list_that_lacks_a_row_is_a_wait(dsn: &str) {
    let l = link(dsn).await;
    let d = person(dsn, "user").await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    device_signed_binding(&l.store, &l.p, &d, &l.n2, &l.c.pen.iss, 3_500, false).await;
    let at_n2 = shown(&l, "N2 to NC, D's record not held", &l.n2, &l.nc).await;
    let at_n1 = shown(&l, "N1 to NC, D's record not held", &l.n1, &l.nc).await;
    for (what, r) in [("at the second node", &at_n2), ("at the first", &at_n1)] {
        assert!(
            !matches!(r, MayReceive::No),
            "a row of the device list is missing, never a No, {what}: {r:?}"
        );
    }
}

/// The signing device's side, as the Kernel will read it (Kernel 0.7.4 counts
/// a binding signed by a second device of the owner's person): two people
/// who accepted each other get a direct link whichever device accepted.
/// N2's binding addressed to C is signed by P's second device D: `Yes` for C
/// asked at N2, and at N1 (P's other node, which holds nothing of N2's
/// binding but the shared store here).
async fn a_second_devices_acceptance_gives_the_link(dsn: &str) {
    let l = link(dsn).await;
    let d = person(dsn, "user").await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    device_signed_binding(&l.store, &l.p, &d, &l.n2, &l.c.pen.iss, 3_500, true).await;
    let at_n2 = shown(&l, "N2 to NC, D accepted", &l.n2, &l.nc).await;
    let at_n1 = shown(&l, "N1 to NC, D accepted at N2", &l.n1, &l.nc).await;
    let to_s = shown(&l, "N2 to NS, a stranger", &l.n2, &l.ns).await;
    assert!(matches!(at_n2, MayReceive::Yes), "at N2: {at_n2:?}");
    assert!(matches!(at_n1, MayReceive::Yes), "at N1: {at_n1:?}");
    assert!(matches!(to_s, MayReceive::No), "a stranger: {to_s:?}");
}

/// As above with the first device's node absent: the store holds only the
/// second device's node and its binding.
async fn a_second_devices_acceptance_without_the_first_node(dsn: &str) {
    let l = link_at_n2(dsn).await;
    let d = person(dsn, "user").await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    device_signed_binding(&l.store, &l.p, &d, &l.n2, &l.c.pen.iss, 3_500, true).await;
    let at_n2 = shown(&l, "N2 to NC, first node absent", &l.n2, &l.nc).await;
    assert!(matches!(at_n2, MayReceive::Yes), "{at_n2:?}");
}

/// A second device that ends its own key without naming the binding it
/// signed gives no link: a row it only had before is not in that end's past.
/// (Removals have no date limits: a time stated on the end changes nothing.)
async fn a_second_device_that_ends_itself_without_naming_its_binding_gives_no_link(dsn: &str) {
    let l = link_at_n2(dsn).await;
    let d = person(dsn, "user").await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    device_signed_binding(&l.store, &l.p, &d, &l.n2, &l.c.pen.iss, 3_500, true).await;
    let revoke = ciris_persist::ask::produce::revoke_key(
        &d.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &d.pen.iss,
            revoked_after_ms: Some(2_500),
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 2_600,
        },
    )
    .expect("revocation");
    put(
        &l.store,
        &d.engine.sign_draft(&revoke).await.expect("signs"),
    )
    .await;
    let r = shown(&l, "N2 to NC, D ended itself, naming nothing", &l.n2, &l.nc).await;
    assert!(!matches!(r, MayReceive::Yes), "{r:?}");
}

/// The binding the second device signed is withdrawn by the owner: No.
async fn a_withdrawn_second_device_binding_is_no(dsn: &str) {
    let l = link_at_n2(dsn).await;
    let d = person(dsn, "user").await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node_at(&l.store, &l.p, &l.n2, 600).await;
    let (held, _) =
        device_signed_binding(&l.store, &l.p, &d, &l.n2, &l.c.pen.iss, 3_500, true).await;
    let yes = shown(&l, "N2 to NC, D accepted", &l.n2, &l.nc).await;
    assert!(matches!(yes, MayReceive::Yes), "{yes:?}");
    end_binding(&l.store, &l.p, &l.n2, &held, 4_000).await;
    let r = shown(&l, "N2 to NC, withdrawn", &l.n2, &l.nc).await;
    assert!(matches!(r, MayReceive::No), "{r:?}");
}

/// CC 5.4.6: the occurrence producer refuses `dial_hints` on a row placed in a
/// room, a community, a family or a group, and keeps them at `self`, addressed
/// to one contact, and at `federation`. A row without hints is kept in every
/// placement.
#[allow(clippy::result_large_err)]
async fn dial_hints_are_not_placed_in_a_group(dsn: &str) {
    use ciris_verify_core::edition2::fedcode::Hint;
    let node = person(dsn, "node").await;
    let contact = person(dsn, "user").await;
    let record = RowId::of_statement(&node.record).expect("row id");
    let hints = [Hint::Tcp {
        host: "node.example".to_owned(),
        port: 4242,
    }];
    let aspects = ["node".to_owned()];
    let build = |at: BindingScope<'_>, to: Option<&str>, with: bool| {
        occurrence(
            &node.pen,
            &Occurrence {
                kind: OccurrenceKind::SelfRoute,
                identity_key_id: &node.pen.iss,
                occurrence_key_id: &node.pen.iss,
                device_class: "server",
                asserted_at_ms: 5_000,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: Some(OccurrenceTransport {
                    reticulum_x25519_pubkey: &[1; 32],
                    reticulum_ed25519_pubkey: &[2; 32],
                    app_name: "ciris",
                    aspects: &aspects,
                    transit_xwing_pubkey: None,
                    onion_hop_xwing_pubkey: None,
                }),
                dial_hints: if with { &hints } else { &[] },
                head: &record.0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: to,
                at,
            },
        )
    };
    let group = "group-id";
    for (name, at) in [
        ("a community", BindingScope::Community(group)),
        ("a family", BindingScope::Family(group)),
        ("a group of affiliations", BindingScope::Affiliations(group)),
    ] {
        let at2 = match name {
            "a community" => BindingScope::Community(group),
            "a family" => BindingScope::Family(group),
            _ => BindingScope::Affiliations(group),
        };
        let e = build(at, None, true).expect_err(name);
        assert!(
            format!("{e}").contains("dial_hints"),
            "{name}: a clear refusal: {e}"
        );
        build(at2, None, false).unwrap_or_else(|e| panic!("{name} without hints: {e}"));
    }
    build(BindingScope::SelfScope, None, true).expect("self keeps them");
    build(BindingScope::SelfScope, Some(&contact.pen.iss), true)
        .expect("addressed to one contact keeps them");
    build(BindingScope::Federation, None, true).expect("federation keeps them");
}

/// The bind path (`occurrence::bind_payload`, what `publish_bind` states) shares
/// the check: `dial_hints` on `family`, `community` or `affiliations` are
/// refused, and kept at `self`, `federation` and with no scope; no hints are
/// kept at every scope. `BindTerms` states its placement only as the
/// `cohort_scope` word, so these are all the group placements it can name.
#[allow(clippy::result_large_err)]
async fn the_bind_path_refuses_dial_hints_in_a_group_too(_dsn: &str) {
    use ciris_persist::federation::edition2::occurrence::{bind_payload, BindTerms};
    use ciris_verify_core::edition2::fedcode::Hint;
    let hints = vec![Hint::Tcp {
        host: "node.example".to_owned(),
        port: 4242,
    }];
    let terms = |scope: Option<&str>, with: bool| BindTerms {
        author: "ed25519:a".to_owned(),
        identity_key_id: "ed25519:a".to_owned(),
        occurrence_key_id: "ed25519:a".to_owned(),
        device_class: "server".to_owned(),
        asserted_at_ms: 5_000,
        dial_hints: if with { hints.clone() } else { Vec::new() },
        cohort_scope: scope.map(str::to_owned),
        scope_id: scope
            .filter(|s| ["family", "community", "affiliations"].contains(s))
            .map(|s| {
                (
                    if s == "family" {
                        "family_id"
                    } else {
                        "community_id"
                    }
                    .to_owned(),
                    "group-id".to_owned(),
                )
            }),
        ..Default::default()
    };
    for scope in ["family", "community", "affiliations"] {
        let e = bind_payload(&terms(Some(scope), true)).expect_err(scope);
        assert!(
            format!("{e}").contains("dial_hints"),
            "{scope}: a clear refusal: {e}"
        );
        bind_payload(&terms(Some(scope), false))
            .unwrap_or_else(|e| panic!("{scope} without hints: {e}"));
    }
    for scope in [Some("self"), Some("federation"), None] {
        bind_payload(&terms(scope, true))
            .unwrap_or_else(|e| panic!("{scope:?} keeps the hints: {e}"));
    }
}

/// CC 5.4.6 (only a peer the owner addressed): people who only share a room
/// do not see each other's address. PA owns NA, PB owns NB; PA founds a
/// public room and PB joins it (a node is seated in no such room, CC
/// 3.1.3.2); each node's route row is placed in the room.
/// Route: shown to the co-member (the room's audience). Address: `No` both
/// sides, with no wait. After PA accepts PB: NA's address is shown to NB
/// (through the contact, not the room), NB's to NA still `No`; after PB
/// accepts too: `Yes` both. Both withdrawn while still in the room: `No`
/// again. Devices of one person: `Yes` with no contact row.
async fn people_who_only_share_a_room_do_not_see_each_others_address(dsn: &str) {
    verdict_log::init();
    let pa = person(dsn, "user").await;
    let pb = person(dsn, "user").await;
    let na = person(dsn, "node").await;
    let nb = person(dsn, "node").await;
    let na2 = person(dsn, "node").await;
    let store = na.engine.clone();
    let mut records = Vec::new();
    for x in [&pa, &pb, &na, &nb, &na2] {
        records.push(put(&store, &x.record).await);
    }
    bind_node(&store, &pa, &na).await;
    bind_node(&store, &pb, &nb).await;
    bind_node_at(&store, &pa, &na2, 600).await;
    let (group, founding) = public_room(&store, &pa).await;
    let head = join_room(&store, &pa, &pb, &group, &founding, 1_500).await;
    route_of_node(&store, &na, head, BindingScope::Community(&group), None).await;
    route_of_node(&store, &nb, head, BindingScope::Community(&group), None).await;
    let both = |label: &'static str| {
        let (store, a, b) = (store.clone(), na.pen.iss.clone(), nb.pen.iss.clone());
        async move {
            let ab = store.may_show_address(&a, &b).await.expect("address");
            let ba = store.may_show_address(&b, &a).await.expect("address");
            println!("ROOMONLY {label}: NA to NB {ab:?}, NB to NA {ba:?}");
            (ab, ba)
        }
    };
    let route = store
        .may_show_route(&na.pen.iss, &nb.pen.iss)
        .await
        .expect("route");
    assert!(
        matches!(route, MayReceive::Yes),
        "the room's co-member receives the route row: {route:?}"
    );
    let (ab, ba) = both("strangers in one room").await;
    assert!(matches!(ab, MayReceive::No), "{ab:?}");
    assert!(matches!(ba, MayReceive::No), "{ba:?}");
    let a_to_b = address_to(&store, &pa, &na, &pb.pen.iss, 2_000).await;
    let (ab, ba) = both("PA accepted PB").await;
    assert!(matches!(ab, MayReceive::Yes), "through the contact: {ab:?}");
    assert!(matches!(ba, MayReceive::No), "one side only: {ba:?}");
    let b_to_a = address_to(&store, &pb, &nb, &pa.pen.iss, 2_100).await;
    let (ab, ba) = both("both accepted").await;
    assert!(matches!(ab, MayReceive::Yes), "{ab:?}");
    assert!(matches!(ba, MayReceive::Yes), "{ba:?}");
    end_binding(&store, &pa, &na, &a_to_b, 3_000).await;
    end_binding(&store, &pb, &nb, &b_to_a, 3_100).await;
    let (ab, ba) = both("both withdrawn, still in the room").await;
    assert!(matches!(ab, MayReceive::No), "{ab:?}");
    assert!(matches!(ba, MayReceive::No), "{ba:?}");
    let own = store
        .may_show_address(&na.pen.iss, &na2.pen.iss)
        .await
        .expect("own");
    assert!(
        matches!(own, MayReceive::Yes),
        "a node of the same person: {own:?}"
    );
}

/// `signer`'s refusal of `peer` about `node` (CC 3.4), kept in `store`: the
/// statement. An owner's refusal names its binding of the node as `head`.
async fn refuse(
    store: &Engine,
    signer: &Person,
    node: &Person,
    peer: &Person,
    head: Option<&RowId>,
    at: u64,
) -> Vec<u8> {
    let d = ciris_persist::ask::moderation::refuse_peer(
        &signer.pen,
        &ciris_persist::ask::moderation::RefusedPeer {
            node: &node.pen.iss,
            peer: &peer.pen.iss,
            head: head.map(|h| &h.0),
            asserted_at_ms: at,
        },
    )
    .expect("refusal draft");
    let st = signer.engine.sign_draft(&d).await.expect("signs");
    put(store, &st).await;
    st
}

/// `signer` withdraws its own row `st`, naming `head` where it stands on a
/// binding.
async fn withdraw(store: &Engine, signer: &Person, st: &[u8], head: Option<&RowId>, at: u64) {
    let d = ciris_persist::ask::produce::claim_withdraw(&signer.pen, st, head.map(|h| &h.0), at)
        .expect("withdrawal draft");
    put(store, &signer.engine.sign_draft(&d).await.expect("signs")).await;
}

/// v63.4.0 (CC 5.4.6: "A yes also ends when its giver's node refuses the
/// peer (CC 3.4), and the link returns to its forwarder"). P accepted C and
/// S: N1's address is shown to each of their nodes. N1 refuses C: `No` for
/// both of C's nodes, and S, whom N1 does not refuse, still reads `Yes`. The
/// refusal withdrawn: `Yes` again. The owner's own refusal does the same.
///
/// CC 3.4: "A node whose owner is undecided is the peer's only while a held
/// binding names the peer as its owner, and its rows wait." NX is bound by C
/// and by S, so it has no one owner, and P addressed it by its own key: `Yes`
/// while N1 refuses nobody; a wait naming C's binding while N1 refuses C,
/// never a `Yes`; and `No` once S ends its binding and C is the one owner.
async fn a_refusal_ends_the_address_yes(dsn: &str) {
    let l = link(dsn).await;
    let nc2 = person(dsn, "node").await;
    let nx = person(dsn, "node").await;
    for x in [&nc2, &nx] {
        put(&l.store, &x.record).await;
    }
    let p_owns_n1 = bind_node(&l.store, &l.p, &l.n1).await;
    bind_node(&l.store, &l.c, &l.nc).await;
    bind_node_at(&l.store, &l.c, &nc2, 600).await;
    bind_node(&l.store, &l.s, &l.ns).await;
    let c_owns_nx = bind_node_at(&l.store, &l.c, &nx, 700).await;
    let s_owns_nx = bind_node_at(&l.store, &l.s, &nx, 710).await;
    address_to(&l.store, &l.p, &l.n1, &l.c.pen.iss, 2_000).await;
    address_to(&l.store, &l.p, &l.n1, &l.s.pen.iss, 2_100).await;
    address_to(&l.store, &l.p, &l.n1, &nx.pen.iss, 2_200).await;
    let all = [("NC", &l.nc), ("NC2", &nc2), ("NS", &l.ns), ("NX", &nx)];
    for (what, peer) in all {
        let r = shown(&l, &format!("N1 to {what}, no refusal"), &l.n1, peer).await;
        assert!(matches!(r, MayReceive::Yes), "{what}: {r:?}");
    }

    // N1 refuses C.
    let refusal = refuse(&l.store, &l.n1, &l.n1, &l.c, None, 4_000).await;
    for (what, peer) in [("NC", &l.nc), ("NC2", &nc2)] {
        let r = shown(&l, &format!("N1 to {what}, C refused"), &l.n1, peer).await;
        assert!(
            matches!(r, MayReceive::No),
            "a node of the refused peer, {what}: {r:?}"
        );
    }
    let r = shown(&l, "N1 to NS, C refused", &l.n1, &l.ns).await;
    assert!(
        matches!(r, MayReceive::Yes),
        "a refusal names one peer: {r:?}"
    );
    let r = shown(&l, "N1 to NX, C refused, two owners", &l.n1, &nx).await;
    assert_eq!(
        waits(&r),
        vec![c_owns_nx],
        "whether NX is the refused peer's cannot be told: a wait naming the peer's binding"
    );

    // The refusal withdrawn: every ground has its answer back.
    withdraw(&l.store, &l.n1, &refusal, None, 5_000).await;
    for (what, peer) in all {
        let r = shown(&l, &format!("N1 to {what}, refusal lifted"), &l.n1, peer).await;
        assert!(matches!(r, MayReceive::Yes), "lifted, {what}: {r:?}");
    }

    // The owner's refusal of C, standing on its binding of N1.
    let by_owner = refuse(&l.store, &l.p, &l.n1, &l.c, Some(&p_owns_n1), 6_000).await;
    let r = shown(&l, "N1 to NC, the owner refused C", &l.n1, &l.nc).await;
    assert!(matches!(r, MayReceive::No), "the owner's refusal: {r:?}");
    // S ends its binding of NX: C is its one owner, and NX is refused with C.
    end_binding(&l.store, &l.s, &nx, &s_owns_nx, 6_500).await;
    let r = shown(&l, "N1 to NX, C its one owner", &l.n1, &nx).await;
    assert!(
        matches!(r, MayReceive::No),
        "a node the refused peer owns: {r:?}"
    );
    withdraw(&l.store, &l.p, &by_owner, Some(&p_owns_n1), 7_000).await;
    for (what, peer) in [("NC", &l.nc), ("NX", &nx)] {
        let r = shown(
            &l,
            &format!("N1 to {what}, the owner lifted it"),
            &l.n1,
            peer,
        )
        .await;
        assert!(
            matches!(r, MayReceive::Yes),
            "lifted by the owner, {what}: {r:?}"
        );
    }
}

/// What the door of `store` answers for `st`.
async fn offered(store: &Engine, st: &[u8]) -> Result<(), String> {
    store
        .put_edition2_statement(st, None)
        .await
        .map(|_| ())
        .map_err(|err| format!("{err:?}"))
}

/// Refused as a refused peer's row (CC 3.4).
fn is_refused(r: &Result<(), String>) -> bool {
    r.as_ref().is_err_and(|m| m.contains("refused_peer"))
}

/// `owner`'s binding of `node` addressed to `contact`, not sent: the owner's
/// statement and the node's voice. A contact request is this row.
async fn addressed_pair(
    owner: &Person,
    node: &Person,
    contact: &str,
    at: u64,
) -> (Vec<u8>, Vec<u8>) {
    let draft = ciris_persist::ask::produce::owner_binding_for(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact,
            contact_code: None,
        }),
        at,
    )
    .expect("addressed binding");
    let o = owner.engine.sign_draft(&draft).await.expect("owner signs");
    let v = node
        .engine
        .sign_draft(&further_voice(&o, &node.pen).expect("voice"))
        .await
        .expect("node signs");
    (o, v)
}

/// v63.4.0 (CC 3.4: "A row addressed to the node's person as a request is
/// none of the three, whatever its family, and it is not taken"). N1 is P's
/// node and P has a second device D. C's contact request (its binding of NC
/// addressed to P) is taken before N1 refuses C. After:
///
/// - a new request is not taken, in either voice, whether it is addressed to
///   the owner, to the node's own key or to a key of the owner's person, and
///   nothing of it is kept;
/// - C's binding of a further node, addressed to nobody, is taken (the third
///   kind), and so is C's device-list row addressed to P (the peer's own
///   list row, addressed or not);
/// - C's withdrawal of the request N1 holds is taken, though it names P in
///   `for_key_id` (the second kind asks for nothing); its withdrawal of a
///   request N1 never held ends nothing held and is not taken;
/// - a request from S, whom N1 does not refuse, is taken in both voices;
/// - the refusal lifted, C's request is taken again.
async fn a_refused_peers_request_is_not_taken(dsn: &str) {
    let l = link(dsn).await;
    let d = person(dsn, "user").await;
    let dc = person(dsn, "user").await;
    let nc2 = person(dsn, "node").await;
    put(&l.store, &nc2.record).await;
    bind_node(&l.store, &l.p, &l.n1).await;
    bind_node(&l.store, &l.c, &l.nc).await;
    let p_head = RowId::of_statement(&l.p.record).expect("row id");
    let rec = device_record(&l.store, &l.p, &d).await;
    occurrence_of(
        &l.store,
        &l.p,
        &d,
        2_000,
        None,
        &Named {
            head: p_head,
            cites: vec![rec],
        },
    )
    .await;
    let voices = |st: &[u8]| {
        let (store, id) = (l.store.clone(), RowId::of_statement(st).expect("row id"));
        async move {
            store
                .federation_directory()
                .edition2_voices(&id)
                .await
                .expect("read")
                .len()
        }
    };

    // Before the refusal C's request is taken, both voices.
    let (held_o, held_v) = addressed_pair(&l.c, &l.nc, &l.p.pen.iss, 2_500).await;
    assert_eq!(offered(&l.store, &held_o).await, Ok(()), "no refusal");
    assert_eq!(offered(&l.store, &held_v).await, Ok(()), "no refusal");

    let refusal = refuse(&l.store, &l.n1, &l.n1, &l.c, None, 4_000).await;

    // A new request: not taken, whichever key of N1's person it names.
    let mut again = Vec::new();
    for (n, (what, to)) in [
        ("the owner", &l.p.pen.iss),
        ("the node", &l.n1.pen.iss),
        ("the owner's second device", &d.pen.iss),
    ]
    .into_iter()
    .enumerate()
    {
        let (o, v) = addressed_pair(&l.c, &l.nc, to, 4_100 + n as u64).await;
        for (voice, st) in [("the peer's statement", &o), ("its node's voice", &v)] {
            let r = offered(&l.store, st).await;
            assert!(
                is_refused(&r),
                "a request addressed to {what}, {voice}: {r:?}"
            );
        }
        assert_eq!(voices(&o).await, 0, "nothing of a request is kept ({what})");
        again.push((o, v));
    }

    // The third kind: the peer's binding of a further node, addressed to
    // nobody, and the peer's own device-list row, addressed to P.
    bind_node_at(&l.store, &l.c, &nc2, 4_300).await;
    let c_head = RowId::of_statement(&l.c.record).expect("row id");
    let rec = device_record(&l.store, &l.c, &dc).await;
    occurrence_of(
        &l.store,
        &l.c,
        &dc,
        4_400,
        Some(&l.p.pen.iss),
        &Named {
            head: c_head,
            cites: vec![rec],
        },
    )
    .await;

    // The second kind: C's withdrawal of the request N1 holds.
    let ends_held = ciris_persist::ask::produce::claim_withdraw(&l.c.pen, &held_o, None, 4_500)
        .expect("withdrawal draft");
    let ends_held = l.c.engine.sign_draft(&ends_held).await.expect("signs");
    assert_eq!(
        offered(&l.store, &ends_held).await,
        Ok(()),
        "an ending of a held row asks for nothing: taken, whatever key it names"
    );
    // Its withdrawal of a request N1 never held ends nothing held.
    let ends_unheld =
        ciris_persist::ask::produce::claim_withdraw(&l.c.pen, &again[0].0, None, 4_600)
            .expect("withdrawal draft");
    let ends_unheld = l.c.engine.sign_draft(&ends_unheld).await.expect("signs");
    let r = offered(&l.store, &ends_unheld).await;
    assert!(is_refused(&r), "a withdrawal of a row not held: {r:?}");

    // S is not refused: its request is taken, both voices.
    let (o, v) = addressed_pair(&l.s, &l.ns, &l.p.pen.iss, 4_700).await;
    assert_eq!(
        offered(&l.store, &o).await,
        Ok(()),
        "another peer's request"
    );
    assert_eq!(offered(&l.store, &v).await, Ok(()), "and its node's voice");

    // Lifted: C's request is taken again.
    withdraw(&l.store, &l.n1, &refusal, None, 5_000).await;
    let (o, v) = &again[0];
    assert_eq!(offered(&l.store, o).await, Ok(()), "lifted");
    assert_eq!(offered(&l.store, v).await, Ok(()), "lifted");
}

/// `signer` (a pen over the person `p`; the person's own key, or another device
/// signing as the person) states `p`'s PAIR row (identity = occurrence = `p`)
/// at `scope`, addressed to `to` where given, carrying a room key made of the
/// byte `xw`. Whether the door kept it, and the row's id.
#[allow(clippy::too_many_arguments)]
async fn pair_row(
    store: &Engine,
    p: &Person,
    signer: &Person,
    pen: &Pen,
    at_ms: u64,
    scope: BindingScope<'_>,
    to: Option<&str>,
    xw: u8,
) -> (bool, RowId) {
    let key = vec![xw; 1216];
    let head = RowId::of_statement(&p.record).expect("row id");
    let draft = occurrence(
        pen,
        &Occurrence {
            kind: OccurrenceKind::SelfRoute,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &p.pen.iss,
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
            room_binding_xwing_pubkey: Some(&key),
            for_key_id: to,
            at: scope,
        },
    )
    .expect("pair row draft");
    let st = signer.engine.sign_draft(&draft).await.expect("signs");
    let id = RowId::of_statement(&st).expect("row id");
    let kept = store.put_edition2_statement(&st, None).await.is_ok();
    (kept, id)
}

/// The identity's own first key carries its own room key: its pair row at
/// `self`, addressed to a contact, and at `federation` is kept by the door and
/// read by `devices_of` (newest stated instant first), the row seating nothing.
async fn the_first_key_carries_its_own_room_key(dsn: &str) {
    let p = person(dsn, "user").await;
    let c = person(dsn, "user").await;
    let store = p.engine.clone();
    put(&store, &p.record).await;
    let own = |label: &'static str| {
        let (store, who) = (store.clone(), p.pen.iss.clone());
        async move {
            let dir = store.federation_directory();
            let d = ciris_persist::ask::seats::devices_of(
                dir.as_ref(),
                &who,
                false,
                ciris_persist::ask::seats::Reader::Everyone,
            )
            .await
            .expect("devices");
            let me = d.into_iter().find(|x| x.key == who).expect("P is listed");
            println!("FIRSTKEY {label}: {me:?}");
            me
        }
    };
    let before = own("no pair row").await;
    assert!(before.live && before.room_binding_xwing_pubkey.is_none());
    assert!(before.occurrence_row.is_none());
    let cases: [(&str, BindingScope<'_>, Option<&str>, u8); 3] = [
        ("self", BindingScope::SelfScope, None, 0x41),
        (
            "addressed to a contact",
            BindingScope::SelfScope,
            Some(c.pen.iss.as_str()),
            0x42,
        ),
        ("federation", BindingScope::Federation, None, 0x43),
    ];
    for (n, (label, scope, to, xw)) in cases.into_iter().enumerate() {
        let (kept, id) = pair_row(
            &store,
            &p,
            &p,
            &p.pen,
            2_000 + 100 * n as u64,
            scope,
            to,
            xw,
        )
        .await;
        assert!(kept, "the door keeps a pair row {label}");
        let d = own(label).await;
        assert_eq!(
            d.room_binding_xwing_pubkey.as_deref(),
            Some(&vec![xw; 1216][..]),
            "the binding key of the newest pair row, {label}"
        );
        assert_eq!(d.device_class.as_deref(), Some("phone"), "{label}");
        assert_eq!(d.occurrence_row, Some(id), "{label}");
        assert!(!d.row_seats, "the pair row seats nothing, {label}");
    }
    let dir = store.federation_directory();
    let history = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    assert_eq!(history.len(), 1, "the list is unchanged: P alone");
}

/// A pair row signed by ANOTHER device of the person, as the person, changes
/// nothing: P's room key is P's own to state.
async fn another_device_cannot_state_the_first_keys_room_key(dsn: &str) {
    let p = person(dsn, "user").await;
    let db = person(dsn, "user").await;
    let store = p.engine.clone();
    put(&store, &p.record).await;
    let r1 = device_record(&store, &p, &db).await;
    let head = RowId::of_statement(&p.record).expect("row id");
    occurrence_with_room_key(
        &store,
        &p,
        &db,
        3_000,
        &Named {
            head,
            cites: vec![r1],
        },
    )
    .await;
    let by_db_as_person = Pen {
        kid: db.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let (kept, _) = pair_row(
        &store,
        &p,
        &db,
        &by_db_as_person,
        4_000,
        BindingScope::SelfScope,
        None,
        0x99,
    )
    .await;
    println!("FIRSTKEY the door kept the other device's pair row: {kept}");
    let dir = store.federation_directory();
    let d = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    let me = d.iter().find(|x| x.key == p.pen.iss).expect("P is listed");
    assert!(
        me.room_binding_xwing_pubkey.is_none() && me.occurrence_row.is_none(),
        "another device's row does not state P's room key: {me:?}"
    );
    let other = d
        .iter()
        .find(|x| x.key == db.pen.iss)
        .expect("dB is listed");
    assert_eq!(
        other.room_binding_xwing_pubkey.as_deref(),
        Some(&vec![0x42u8; 1216][..]),
        "dB's own entry is as before"
    );
}

/// An invitee whose only key is its first key, carrying its own room key, is
/// owed the invitation seal, citing its roster heads and the pair row.
async fn an_invitee_with_only_its_first_key_is_owed_the_seal(dsn: &str) {
    an_hour_into_the_story();
    use ciris_persist::ask::owed::OwedAct;
    let a = person(dsn, "user").await;
    let inv = person(dsn, "user").await;
    let store = a.engine.clone();
    put(&store, &a.record).await;
    put(&store, &inv.record).await;
    let (group, founding) = public_room(&store, &a).await;
    let prop = propose_member(
        &a.pen,
        &inv.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 1_200 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop_row = put(&store, &a.engine.sign_draft(&prop).await.expect("sign")).await;
    let before = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert!(before.owed.is_empty(), "no room key yet: {before:?}");
    let (kept, pair) = pair_row(
        &store,
        &inv,
        &inv,
        &inv.pen,
        3_000,
        BindingScope::SelfScope,
        None,
        0x44,
    )
    .await;
    assert!(kept, "the door keeps the pair row");
    let after = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    println!("FIRSTKEY owed: {after:?}");
    assert_eq!(after.owed.len(), 1, "{after:?}");
    match &after.owed[0].act {
        OwedAct::InvitationSeal {
            proposal,
            invitee,
            device,
        } => {
            assert_eq!(proposal, &prop_row);
            assert_eq!(invitee, &inv.pen.iss);
            assert_eq!(device, &inv.pen.iss, "sealed to the first key's room key");
        }
        other => panic!("{other:?}"),
    }
    assert!(
        after.owed[0].cites.contains(&pair),
        "it cites the pair row: {after:?}"
    );
}

/// A contact X holds only the pair row addressed to X (not the `self` one):
/// `devices_of` at X still gives P's room key, which an invitation depends on.
async fn a_contact_reads_the_first_keys_room_key_from_the_addressed_row(dsn: &str) {
    an_hour_into_the_story();
    let p = person(dsn, "user").await;
    let x = person(dsn, "user").await;
    let store = x.engine.clone();
    put(&store, &p.record).await;
    put(&store, &x.record).await;
    let (kept, id) = pair_row(
        &store,
        &p,
        &p,
        &p.pen,
        2_000,
        BindingScope::SelfScope,
        Some(x.pen.iss.as_str()),
        0x45,
    )
    .await;
    assert!(kept, "the addressed pair row is kept");
    let dir = store.federation_directory();
    let d = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    let me = d.iter().find(|v| v.key == p.pen.iss).expect("P is listed");
    assert_eq!(
        me.room_binding_xwing_pubkey.as_deref(),
        Some(&vec![0x45u8; 1216][..]),
        "{me:?}"
    );
    assert_eq!(me.occurrence_row, Some(id));
    // X invites P: the seal is owed to P's room key.
    use ciris_persist::ask::owed::OwedAct;
    let (group, founding) = public_room(&store, &x).await;
    let prop = propose_member(
        &x.pen,
        &p.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 3_000,
            expires_at_ms: 3_000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    let prop_row = put(&store, &x.engine.sign_draft(&prop).await.expect("sign")).await;
    let owed = store.owed_by(&x.pen.iss, &[], &[]).await.expect("read");
    println!("FIRSTKEY X's duties: {owed:?}");
    assert_eq!(owed.owed.len(), 1, "{owed:?}");
    match &owed.owed[0].act {
        OwedAct::InvitationSeal {
            proposal, device, ..
        } => {
            assert_eq!(proposal, &prop_row);
            assert_eq!(device, &p.pen.iss, "sealed to P's room key");
        }
        other => panic!("{other:?}"),
    }
}

/// Where the person's first key carries its own pair row, a contact is owed
/// that row addressed to it, as for any device; with no pair row nothing is
/// owed for the first key. P alone, one node bound and addressed to C.
async fn the_first_keys_pair_row_is_owed_to_each_contact(dsn: &str) {
    use ciris_persist::ask::owed::OwedAct;
    let p = person(dsn, "user").await;
    let n = person(dsn, "node").await;
    let c = person(dsn, "user").await;
    let store = n.engine.clone();
    for x in [&p, &n, &c] {
        put(&store, &x.record).await;
    }
    bind_node(&store, &p, &n).await;
    address_to(&store, &p, &n, &c.pen.iss, 2_500).await;
    let owed = |label: &'static str| {
        let (store, who) = (store.clone(), p.pen.iss.clone());
        async move {
            let r = store.owed_by(&who, &[], &[]).await.expect("read");
            println!("FIRSTKEY owed {label}: {r:?}");
            r
        }
    };
    let duties = |r: &ciris_persist::ask::owed::OwedReading| {
        r.owed
            .iter()
            .filter_map(|o| match &o.act {
                OwedAct::AddressedOccurrence {
                    device, contact, ..
                } => Some((
                    device.clone(),
                    contact.clone(),
                    o.signer.clone(),
                    o.with.len(),
                )),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let none = owed("no pair row").await;
    assert!(
        duties(&none).is_empty(),
        "nothing for the first key: {none:?}"
    );
    let (kept, _) = pair_row(
        &store,
        &p,
        &p,
        &p.pen,
        3_000,
        BindingScope::SelfScope,
        None,
        0x46,
    )
    .await;
    assert!(kept, "the pair row is kept");
    let with = owed("pair row at self").await;
    assert_eq!(
        duties(&with),
        vec![(p.pen.iss.clone(), c.pen.iss.clone(), p.pen.iss.clone(), 0)],
        "owed to C, P signs it alone: {with:?}"
    );
    let (kept, _) = pair_row(
        &store,
        &p,
        &p,
        &p.pen,
        3_100,
        BindingScope::SelfScope,
        Some(c.pen.iss.as_str()),
        0x46,
    )
    .await;
    assert!(kept, "the addressed pair row is kept");
    let done = owed("addressed to C").await;
    assert!(duties(&done).is_empty(), "{done:?}");
    // The planner owes the same row at each cohort a node binding sits at,
    // and plans no roster change for the pair row.
    let plan = ciris_persist::ask::occurrence_plan::plan_occurrences(
        store.federation_directory().as_ref(),
        &p.pen.iss,
        &[],
    )
    .await
    .expect("plan");
    println!("FIRSTKEY plan: {plan:?}");
    assert!(
        !plan
            .owed
            .iter()
            .any(|o| o.scope == ciris_persist::ask::occurrence_plan::OwedScope::SelfScope),
        "no self add is planned for the first key: {plan:?}"
    );
}

/// The rows here are dated in the first seconds of 1970 and an invitation ends at
/// most 30 days after it was made (CC 3.1.3.2), so the node's clock stands an hour
/// later. One test, one process: nextest runs them so.
fn an_hour_into_the_story() {
    let at = chrono::DateTime::from_timestamp(3_600, 0).expect("instant");
    ciris_persist::host::clock::install(Arc::new(ciris_persist::host::clock::FixedClock::new(at)));
}

/// The first key is taken off the list by two other devices: it has no room
/// key any more and is owed no invitation seal. P, d2 and d3 are on the list;
/// d2 and d3 remove P.
async fn the_first_key_removed_gives_no_room_key(dsn: &str) {
    an_hour_into_the_story();
    use ciris_persist::ask::moderation::{roster_vote, VoteState};
    use ciris_persist::ask::owed::OwedAct;
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let p = person(dsn, "user").await;
    let d2 = person(dsn, "user").await;
    let d3 = person(dsn, "user").await;
    let a = person(dsn, "user").await;
    let store = a.engine.clone();
    for x in [&a, &p] {
        put(&store, &x.record).await;
    }
    let row = |st: &[u8]| RowId::of_statement(st).expect("row id");
    let p_row = row(&p.record);
    let rec_of = |dev: &Person| {
        key_record(&KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&p.pen.iss),
        })
        .expect("record")
    };
    let d2_rec = d2.engine.sign_draft(&rec_of(&d2)).await.expect("sign");
    let d3_rec = d3.engine.sign_draft(&rec_of(&d3)).await.expect("sign");
    let add = |dev: &Person, head: &RowId, cites: &[[u8; 32]], at: u64| {
        occurrence(
            &p.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &p.pen.iss,
                occurrence_key_id: &dev.pen.iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head.0,
                further_heads: &[],
                cites,
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("add")
    };
    let add2_p = p
        .engine
        .sign_draft(&add(&d2, &p_row, &[row(&d2_rec).0], 2_000))
        .await
        .expect("sign");
    let add2_d = d2
        .engine
        .sign_draft(&further_voice(&add2_p, &d2.pen).expect("voice"))
        .await
        .expect("sign");
    let add2_row = row(&add2_p);
    let add3_p = p
        .engine
        .sign_draft(&add(&d3, &add2_row, &[row(&d3_rec).0], 3_000))
        .await
        .expect("sign");
    let add3_d = d3
        .engine
        .sign_draft(&further_voice(&add3_p, &d3.pen).expect("voice"))
        .await
        .expect("sign");
    let add3_row = row(&add3_p);
    let yes = roster_vote(
        d2.engine.federation_directory().as_ref(),
        &d2.pen,
        VoteState::Assent,
        &p.pen.iss,
        &add3_row.0,
        &p.pen.iss,
        None,
        3_001,
    )
    .await
    .expect("assent");
    let yes = d2.engine.sign_draft(&yes).await.expect("sign");
    for st in [&d2_rec, &d3_rec, &add2_p, &add2_d, &add3_p, &add3_d, &yes] {
        put(&store, st).await;
    }
    // P's own pair row carries its room key.
    let (kept, _) = pair_row(
        &store,
        &p,
        &p,
        &p.pen,
        3_500,
        BindingScope::SelfScope,
        None,
        0x47,
    )
    .await;
    assert!(kept);
    // A invites P's person.
    let (group, founding) = public_room(&store, &a).await;
    let prop = propose_member(
        &a.pen,
        &p.pen.iss,
        &Proposal {
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            kind: GroupKind::Community,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 4_000,
            expires_at_ms: 4_000 + 7 * 86_400_000,
            voice: RoomVoice::Public,
        },
    )
    .expect("proposal");
    put(&store, &a.engine.sign_draft(&prop).await.expect("sign")).await;
    let dir = store.federation_directory();
    let key_of = |keys: &[ciris_persist::ask::seats::Device]| {
        keys.iter()
            .find(|d| d.key == p.pen.iss)
            .and_then(|d| d.room_binding_xwing_pubkey.clone())
    };
    let before = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    assert_eq!(key_of(&before), Some(vec![0x47u8; 1216]), "{before:?}");
    let seals = |r: &ciris_persist::ask::owed::OwedReading| {
        r.owed
            .iter()
            .filter(|o| matches!(o.act, OwedAct::InvitationSeal { .. }))
            .count()
    };
    let owed_before = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert_eq!(seals(&owed_before), 1, "{owed_before:?}");
    // d2 removes P, d3 votes with it (the person's iss).
    let pen_d2 = Pen {
        kid: d2.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let cites = [
        p_row.0,
        row(&d2_rec).0,
        add2_row.0,
        row(&d3_rec).0,
        add3_row.0,
        row(&yes).0,
    ];
    let ev = evict_device(
        &pen_d2,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p.pen.iss,
            occurrence_key_id: &p.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 6_000,
            effective_at_ms: 6_000,
            head: &add3_row.0,
            further_heads: &[],
            cites: &cites,
            trusted_through: &[],
            asserted_at_ms: 6_000,
        },
    )
    .expect("eviction");
    let ev_st = d2.engine.sign_draft(&ev).await.expect("sign");
    let pen_d3 = Pen {
        kid: d3.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let second = d3
        .engine
        .sign_draft(&further_voice(&ev_st, &pen_d3).expect("voice"))
        .await
        .expect("sign");
    let r1 = store.put_edition2_statement(&ev_st, None).await;
    let r2 = store.put_edition2_statement(&second, None).await;
    println!("FIRSTKEY removal of P: {r1:?} / {r2:?}");
    let after = ciris_persist::ask::seats::devices_of(
        dir.as_ref(),
        &p.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .expect("devices");
    println!(
        "FIRSTKEY list after: {:?}",
        after.iter().map(|d| (&d.key, d.live)).collect::<Vec<_>>()
    );
    assert!(
        !after.iter().any(|d| d.key == p.pen.iss),
        "P is off the list: {after:?}"
    );
    let owed_after = store.owed_by(&a.pen.iss, &[], &[]).await.expect("read");
    assert_eq!(
        seals(&owed_after),
        0,
        "no invitation for P's room key: {owed_after:?}"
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

both!(person_addressee, addressed_to_a_person);
both!(
    owed_binding,
    a_node_owes_its_binding_to_each_accepted_contact
);
both!(
    owed_binding_by_device,
    a_second_devices_binding_is_waited_on_not_owed_again
);
both!(node_addressee, addressed_to_a_node);
both!(unaddressed_commons, unaddressed_and_commons);
both!(senders_node, the_senders_node_keeps_its_addressed_rows);
both!(
    later_devices_node,
    a_later_devices_node_receives_the_addressed_binding
);
both!(
    first_node_serves,
    the_first_node_serves_a_later_devices_node
);
both!(
    stranger_reaches_node,
    a_stranger_reaches_the_person_through_its_node
);
both!(show_route, a_nodes_address_follows_its_route_rows);
both!(
    show_address,
    an_address_is_shown_only_to_whom_its_person_chose
);

both!(node_answers, a_node_answers_for_a_key_as_the_store_can_say);
both!(
    node_answers_second_device,
    a_node_answers_for_the_owners_second_device
);
both!(
    standing_survives_half_voiced,
    a_contacts_standing_survives_a_half_voiced_key_of_their_person
);

both!(
    standing_survives_in_room_binding,
    a_contacts_standing_survives_their_nodes_in_room_binding
);

both!(
    later_device_owes,
    a_later_device_owes_its_occurrence_to_each_earlier_contact
);

both!(
    later_invitee_device_seal,
    a_later_invitee_device_is_owed_the_seal
);

both!(
    later_member_epoch_grant,
    a_later_member_or_device_is_owed_the_epoch_grant
);

both!(
    private_voice_epoch_grant,
    a_private_voices_further_key_is_owed_the_epoch_grant
);
both!(
    voice_owes_a_room_seat,
    a_voice_with_fewer_room_keys_than_devices_owes_a_seat
);

both!(
    new_member_current_epoch_only,
    a_new_member_is_owed_only_the_current_epoch
);
both!(removal_closes_the_epoch, a_removal_closes_the_newest_epoch);
both!(two_let_in_at_once_grants, two_let_in_at_once);
both!(waiting_grant_not_owed, a_waiting_grant_is_not_owed_again);

both!(founder_voice_room_seat, a_founder_voice_owes_a_room_seat);
both!(
    waiting_roster_is_a_wait,
    a_waiting_voice_roster_does_not_fail_the_read
);

both!(
    rivals_do_not_fail_the_read,
    a_room_with_rivals_does_not_fail_the_read
);
both!(
    members_grant_hides_nothing,
    a_members_grant_of_the_mint_reaches_nothing_and_hides_nothing
);
both!(holder_switch, the_holder_duty_follows_the_one_switch);
#[cfg(feature = "test-anchor")]
both!(cost_is_linear, owed_by_costs_linearly_in_the_grants);

both!(direct_stranger, a_stranger_holding_the_code_is_no);
both!(
    direct_my_half_binding,
    a_half_binding_of_mine_is_a_no_then_yes
);
both!(
    direct_peer_half_binding,
    a_half_binding_of_the_peer_is_a_no_then_yes
);
both!(
    direct_half_bound_node,
    a_half_bound_node_never_blocks_anothers_yes
);
both!(
    direct_room_forming,
    the_rooms_forming_never_reads_no_for_an_accepted_contact
);
both!(
    direct_device_list_lacks_a_row,
    a_device_list_that_lacks_a_row_is_a_wait
);
both!(
    direct_second_device,
    a_second_devices_acceptance_gives_the_link
);
both!(
    direct_second_device_alone,
    a_second_devices_acceptance_without_the_first_node
);
both!(
    direct_second_device_ended_itself,
    a_second_device_that_ends_itself_without_naming_its_binding_gives_no_link
);
both!(
    direct_second_device_withdrawn,
    a_withdrawn_second_device_binding_is_no
);

both!(
    dial_hints_not_in_a_group,
    dial_hints_are_not_placed_in_a_group
);
both!(
    bind_path_dial_hints_not_in_a_group,
    the_bind_path_refuses_dial_hints_in_a_group_too
);

both!(
    room_only_no_address,
    people_who_only_share_a_room_do_not_see_each_others_address
);
both!(refusal_ends_address, a_refusal_ends_the_address_yes);
both!(
    refused_request_not_taken,
    a_refused_peers_request_is_not_taken
);

both!(first_key_room_key, the_first_key_carries_its_own_room_key);
both!(
    first_key_not_another_devices,
    another_device_cannot_state_the_first_keys_room_key
);
both!(
    first_key_invitation_seal,
    an_invitee_with_only_its_first_key_is_owed_the_seal
);
both!(
    first_key_room_key_from_addressed_row,
    a_contact_reads_the_first_keys_room_key_from_the_addressed_row
);
both!(
    first_key_owed_to_contacts,
    the_first_keys_pair_row_is_owed_to_each_contact
);
both!(first_key_removed, the_first_key_removed_gives_no_room_key);
