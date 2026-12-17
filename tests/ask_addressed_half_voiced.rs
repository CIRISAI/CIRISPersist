//! v62.1.1 (CIRISPersist#1315; Server 0.6, Client's add-device run) -- an
//! ADDRESSED device row held in ONE voice, the device's, with the person's
//! (the author's) statement not landed yet.
//!
//! What went wrong on v62.1.0, on a real node: the owner's device row
//! addressed to a contact reached the owner's node as the device's further
//! voice first. The row is in the key lane of the node's owner, so the node's
//! OWNER READING waited on it (`waiting on [] (not presentable:
//! NoAuthorStatement)`). The receive door for an addressed row reads this
//! node's owner, read the wait as "no owner", and refused the person's
//! statement (`federation_addressed_not_recipient`), the one statement that
//! would have made the row presentable. The node read itself unowned for good.
//!
//! Two rules, each witnessed here on both backends:
//! - a reading leaves out a held voice of a row its author has not stated,
//!   where only a selector brought the row in; asked for by id it still waits;
//! - the door keeps a statement of a row this node already holds a voice of.
//!
//! Postgres runs on a database of its own when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::produce::{
    further_voice, key_record, occurrence, owner_binding, owner_binding_for, BindingScope,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::ask::rows::rows_about_in_family;
use ciris_persist::ask::seats::{owner_reading, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const OWNERSHIP: &str = "ownership:{relation}:{target_kind}:{version}";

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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "half-voiced").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("half-voiced-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("half-voiced".into()),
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

/// How many statements of `row` the store holds.
async fn voices(store: &Engine, row: &RowId) -> usize {
    store
        .federation_directory()
        .edition2_voices(row)
        .await
        .expect("voices")
        .len()
}

/// The owner reading of `node` over its held owner bindings and `more`.
async fn owner_of(store: &Engine, node: &str, more: &[RowId]) -> Result<Option<String>, AskError> {
    let dir = store.federation_directory();
    let mut ids = rows_about_in_family(dir.as_ref(), &family_id(OWNERSHIP), node)
        .await
        .expect("the bindings about the node");
    ids.extend_from_slice(more);
    owner_reading(
        dir.as_ref(),
        &node.to_owned(),
        &ids,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|r| r.owner)
}

/// B owns node NB (a binding at `self`, taken as a claim is). B has a device
/// D. A is B's contact. The store is NB's.
struct World {
    store: Engine,
    a: Person,
    b: Person,
    nb: Person,
    /// B's statement of the device row addressed to A.
    by_person: Vec<u8>,
    /// D's further voice over it.
    by_device: Vec<u8>,
    row: RowId,
}

async fn world(dsn: &str) -> World {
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
    let occ = occurrence(
        &b.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &b.pen.iss,
            occurrence_key_id: &d.pen.iss,
            device_class: "phone",
            asserted_at_ms: 3_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &b_head.0,
            further_heads: &[],
            cites: &[],
            room_binding_xwing_pubkey: None,
            for_key_id: Some(&a.pen.iss),
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_person = b.engine.sign_draft(&occ).await.expect("person signs");
    let by_device = d
        .engine
        .sign_draft(&further_voice(&by_person, &d.pen).expect("voice"))
        .await
        .expect("device signs");
    let row = RowId::of_statement(&by_person).expect("row id");
    World {
        store,
        a,
        b,
        nb,
        by_person,
        by_device,
        row,
    }
}

/// The device's voice lands first. The node still reads its owner; the row,
/// asked for by id, waits; the person's statement is then kept, and the row
/// is served to the contact it addresses.
async fn the_devices_voice_alone_does_not_stop_the_owner_reading(dsn: &str) {
    let w = world(dsn).await;
    let node = w.nb.pen.iss.as_str();
    let owner = Some(w.b.pen.iss.clone());
    assert_eq!(
        owner_of(&w.store, node, &[]).await.expect("before"),
        owner,
        "the claimed node reads its owner"
    );

    w.store
        .put_edition2_statement(&w.by_device, None)
        .await
        .expect("the device's voice is kept: this node is the signer's");
    assert_eq!(voices(&w.store, &w.row).await, 1, "one voice, the device's");

    // The row is in the key lane of the node's owner (its `identity_key_id`
    // is the owner), with no statement by its author. The reading answers.
    assert_eq!(
        owner_of(&w.store, node, &[])
            .await
            .expect("the owner reading answers over a voice whose row has no author yet"),
        owner,
        "and names the same owner"
    );
    // Asked for by id, the row is needed: that reading waits.
    let asked = owner_of(&w.store, node, &[w.row]).await;
    assert!(
        matches!(asked, Err(AskError::Waiting { .. })),
        "a row asked for by id waits for its author: {asked:?}"
    );

    // The person's statement: kept.
    w.store
        .put_edition2_statement(&w.by_person, None)
        .await
        .expect("the author's statement is kept");
    assert_eq!(voices(&w.store, &w.row).await, 2, "both voices");
    assert_eq!(
        owner_of(&w.store, node, &[w.row]).await.expect("after"),
        owner,
        "the reading answers with the row in it"
    );
    let dir = w.store.federation_directory();
    assert_eq!(
        may_receive(dir.as_ref(), &w.row, &w.a.pen.iss)
            .await
            .expect("audience"),
        MayReceive::Yes,
        "the contact it addresses may be served it"
    );
}

/// The door keeps a statement of a row it already holds a voice of, even
/// while this node's owner reading waits for another reason: here an
/// addressed copy of the owner binding held in the node's voice only
/// (CIRISPersist#1303). Before v62.1.1 the wait read as "no owner" and the
/// author's statement was refused.
async fn the_authors_statement_of_a_held_row_is_kept_while_the_owner_reading_waits(dsn: &str) {
    let w = world(dsn).await;
    let node = w.nb.pen.iss.as_str();
    w.store
        .put_edition2_statement(&w.by_device, None)
        .await
        .expect("the device's voice is kept");
    assert_eq!(voices(&w.store, &w.row).await, 1);

    // The addressed copy of the binding, in the node's voice first.
    let abd = owner_binding_for(
        &w.b.pen,
        &w.nb.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&ciris_persist::ask::produce::Addressed {
            contact: &w.a.pen.iss,
            contact_code: Some("CIRIS-V4-HALFVOICED"),
        }),
        3_500,
    )
    .expect("addressed binding");
    let ao = w.b.engine.sign_draft(&abd).await.expect("sign");
    // The node's own voice over the binding copy lands FIRST (this node is the
    // signer): the copy carries the node's proven voice and lacks the
    // owner's. A binding with no voice of the node would be left out of the
    // reading while the claimed binding concludes (v62.8.0, #1327); one the
    // node has spoken on is not.
    let voice =
        w.nb.engine
            .sign_draft(&further_voice(&ao, &w.nb.pen).expect("voice"))
            .await
            .expect("node signs");
    put(&w.store, &voice).await;
    // The premise: a binding held in one voice makes the owner reading wait
    // (#1303). If that changes, this test needs another cause of waiting.
    let waiting = owner_of(&w.store, node, &[]).await;
    assert!(
        matches!(waiting, Err(AskError::Waiting { .. })),
        "the premise: the owner reading waits on the half-voiced binding: {waiting:?}"
    );

    w.store
        .put_edition2_statement(&w.by_person, None)
        .await
        .expect("the author's statement of a row already held is kept");
    assert_eq!(voices(&w.store, &w.row).await, 2, "both voices");

    // The owner's voice over the binding copy is still kept.
    put(&w.store, &ao).await;

    // v62.3.0 (CC rc23 2.6.8; CIRISServer#942) — the owner's contacts read
    // lists the binding's contact with the code it was added from.
    let dir = w.store.federation_directory();
    let cs = ciris_persist::ask::person::contacts_of(dir.as_ref(), &w.b.pen.iss)
        .await
        .expect("contacts");
    assert!(
        cs.iter().any(|c| c.contact == w.a.pen.iss
            && c.contact_code.as_deref() == Some("CIRIS-V4-HALFVOICED")
            && c.node == w.nb.pen.iss),
        "the contact and its code: {cs:?}"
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

both!(
    reading,
    the_devices_voice_alone_does_not_stop_the_owner_reading
);
both!(
    door,
    the_authors_statement_of_a_held_row_is_kept_while_the_owner_reading_waits
);
