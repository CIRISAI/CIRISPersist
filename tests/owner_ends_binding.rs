//! An owner's `withdraws` of its own binding, and the node's, end the binding:
//! a withdrawal is read as a withdrawal and never as a half-signed binding.
//! Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of as accord_owner_of;
use ciris_persist::ask::produce::{
    claim_withdraw, further_voice, owner_binding, BindingScope, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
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

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "voice-issuer").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("voice-issuer-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("voice-issuer".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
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

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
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

/// The owner's binding of `node` at federation scope, both voices: the
/// owner's statement and the row.
async fn bind(e: &Engine, owner: &Person, node: &Person, at: u64) -> (Vec<u8>, RowId) {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        at,
    )
    .expect("binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    let id = put(e, &n).await;
    (o, id)
}

/// What the owner reading of `node` answers: `Ok((owner, live count))`, or the
/// error printed.
async fn read(e: &Engine, node: &str) -> Result<(Option<String>, usize), String> {
    let dir = e.federation_directory();
    accord_owner_of(
        dir.as_ref(),
        node,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|r| (r.owner, r.live.len()))
    .map_err(|e| e.to_string())
}

async fn world(dsn: &str) -> (Person, Person, Person, Engine) {
    let o = person(dsn).await;
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for x in [&o, &n, &s] {
        put(&store, &x.record).await;
    }
    (o, n, s, store)
}

async fn withdraw(who: &Person, binding: &[u8], head: Option<&RowId>, at: u64) -> Vec<u8> {
    let d = claim_withdraw(&who.pen, binding, head.map(|h| &h.0), at).expect("withdraw draft");
    sign(who, &d).await
}

/// The owner binds and withdraws its own binding: no owner, nothing live, and
/// the read answers.
async fn owner_ends_its_binding(dsn: &str) {
    let (o, n, _s, store) = world(dsn).await;
    let (b, id) = bind(&store, &o, &n, 500).await;
    assert_eq!(
        read(&store, &n.pen.iss).await,
        Ok((Some(o.pen.iss.clone()), 1))
    );
    put(&store, &withdraw(&o, &b, Some(&id), 600).await).await;
    assert_eq!(read(&store, &n.pen.iss).await, Ok((None, 0)));
}

/// The node withdraws the binding itself: no owner, and no waiting.
async fn node_ends_its_binding(dsn: &str) {
    let (o, n, _s, store) = world(dsn).await;
    let (b, _id) = bind(&store, &o, &n, 500).await;
    put(&store, &withdraw(&n, &b, None, 600).await).await;
    assert_eq!(read(&store, &n.pen.iss).await, Ok((None, 0)));
}

/// Two bindings of one owner, one withdrawn: the owner stays through the other.
async fn the_other_binding_stands(dsn: &str) {
    let (o, n, _s, store) = world(dsn).await;
    let (b1, id1) = bind(&store, &o, &n, 500).await;
    let (_b2, _id2) = bind(&store, &o, &n, 700).await;
    put(&store, &withdraw(&o, &b1, Some(&id1), 800).await).await;
    assert_eq!(
        read(&store, &n.pen.iss).await,
        Ok((Some(o.pen.iss.clone()), 1)),
        "the owner stands through the one binding in force"
    );
}

/// A stranger's withdrawal changes nothing, and nothing waits.
async fn a_strangers_withdrawal_changes_nothing(dsn: &str) {
    let (o, n, s, store) = world(dsn).await;
    let (b, id) = bind(&store, &o, &n, 500).await;
    let st = withdraw(&s, &b, Some(&id), 600).await;
    let _ = store.put_edition2_statement(&st, None).await;
    assert_eq!(
        read(&store, &n.pen.iss).await,
        Ok((Some(o.pen.iss.clone()), 1))
    );
}

/// Withdrawn, then bound again: the owner again.
async fn bound_again_after_a_withdrawal(dsn: &str) {
    let (o, n, _s, store) = world(dsn).await;
    let (b, id) = bind(&store, &o, &n, 500).await;
    put(&store, &withdraw(&o, &b, Some(&id), 600).await).await;
    assert_eq!(read(&store, &n.pen.iss).await, Ok((None, 0)));
    bind(&store, &o, &n, 700).await;
    assert_eq!(
        read(&store, &n.pen.iss).await,
        Ok((Some(o.pen.iss.clone()), 1)),
        "the owner stands through the one binding in force"
    );
}

/// A binding held in one foreign voice beside a good one is not waited on
/// (CIRISPersist#1327): the reason that check exists.
async fn a_half_signed_foreign_binding_is_not_waited_on(dsn: &str) {
    let (o, n, s, store) = world(dsn).await;
    bind(&store, &o, &n, 500).await;
    let d = owner_binding(
        &s.pen,
        &n.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        650,
    )
    .expect("binding");
    let foreign = sign(&s, &d).await;
    let _ = store.put_edition2_statement(&foreign, None).await;
    assert_eq!(
        read(&store, &n.pen.iss).await,
        Ok((Some(o.pen.iss.clone()), 1))
    );
}

both!(the_owner_ends_its_binding, owner_ends_its_binding);
both!(the_node_ends_its_binding, node_ends_its_binding);
both!(
    the_other_binding_stands_when_one_is_withdrawn,
    the_other_binding_stands
);
both!(
    a_strangers_withdrawal_changes_nothing_and_nothing_waits,
    a_strangers_withdrawal_changes_nothing
);
both!(
    a_binding_made_after_a_withdrawal_stands,
    bound_again_after_a_withdrawal
);
both!(
    a_half_signed_foreign_binding_is_not_waited_on_beside_a_good_one,
    a_half_signed_foreign_binding_is_not_waited_on
);

/// `owner`'s second device, seated on `e` by the owner's own occurrence row.
async fn second_device(e: &Engine, owner: &Person, dsn: &str) -> Person {
    use ciris_persist::ask::produce::{
        key_record, occurrence, KeyRecord, Occurrence, OccurrenceKind,
    };
    let dev = person(dsn).await;
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&owner.pen.iss),
    })
    .expect("device record draft");
    let rec = sign(&dev, &rec).await;
    put(e, &rec).await;
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let head = RowId::of_statement(&owner.record).expect("row id");
    let occ = occurrence(
        &owner.pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &owner.pen.iss,
            occurrence_key_id: &dev.pen.iss,
            device_class: "phone",
            asserted_at_ms: 2_000,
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
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_owner = sign(owner, &occ).await;
    let by_dev = sign(&dev, &further_voice(&by_owner, &dev.pen).expect("voice")).await;
    put(e, &by_owner).await;
    put(e, &by_dev).await;
    dev
}

/// The owner's second device withdraws the owner's binding, signing as the
/// owner. Printed, not asserted: the Kernel's reading of a device's
/// withdrawal as the person's flips with its release.
async fn a_second_device_withdraws_the_binding(dsn: &str) {
    let (o, n, _s, store) = world(dsn).await;
    let dev = second_device(&store, &o, dsn).await;
    let (b, id) = bind(&store, &o, &n, 500).await;
    let as_owner = Pen {
        kid: dev.pen.kid,
        iss: o.pen.iss.clone(),
    };
    let d = claim_withdraw(&as_owner, &b, Some(&id.0), 900).expect("withdraw draft");
    let st = sign(&dev, &d).await;
    let put_result = store.put_edition2_statement(&st, None).await;
    println!(
        "second device withdraws the binding: door {:?}; owner reading {:?} (flips with the Kernel's release)",
        put_result.map(|_| ()),
        read(&store, &n.pen.iss).await
    );
}

both!(
    a_second_device_withdraws_the_binding_is_printed,
    a_second_device_withdraws_the_binding
);
