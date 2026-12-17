//! A person's contacts follow the bindings still in force: two addressed
//! bindings, one ended by a withdrawal or by the owner's revocation, give 2,
//! then 1, then 0 contacts. Both backends; postgres runs on a database of its
//! own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::person::contacts_of;
use ciris_persist::ask::produce::{
    claim_withdraw, further_voice, owner_binding, owner_binding_for, revoke_owner_binding,
    Addressed, BindingScope, GrantPlacement, KeyRevocation, Pen,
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

/// The owner's federation binding of `node` (makes the owner), both voices.
async fn bind(e: &Engine, owner: &Person, node: &Person) {
    let d = owner_binding(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    put(e, &n).await;
}

/// The owner's binding of `node` at `self`, addressed to `contact`, both
/// voices: the owner's statement and its row.
async fn bind_to(
    e: &Engine,
    owner: &Person,
    node: &Person,
    contact: &Person,
    at: u64,
) -> (Vec<u8>, RowId) {
    let d = owner_binding_for(
        &owner.pen,
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::SelfScope,
        Some(&Addressed {
            contact: &contact.pen.iss,
            contact_code: None,
        }),
        at,
    )
    .expect("addressed binding");
    let o = sign(owner, &d).await;
    let n = sign(node, &further_voice(&o, &node.pen).expect("voice")).await;
    put(e, &o).await;
    let id = put(e, &n).await;
    (o, id)
}

async fn count(e: &Engine, owner: &Person) -> usize {
    let dir = e.federation_directory();
    contacts_of(dir.as_ref(), &owner.pen.iss)
        .await
        .expect("contacts")
        .len()
}

async fn scene(dsn: &str) -> (Person, Person, Engine, [(Vec<u8>, RowId); 2]) {
    let b = person(dsn).await;
    let nb = person(dsn).await;
    let a1 = person(dsn).await;
    let a2 = person(dsn).await;
    let store = nb.engine.clone();
    for p in [&b, &nb, &a1, &a2] {
        put(&store, &p.record).await;
    }
    bind(&store, &b, &nb).await;
    let x = bind_to(&store, &b, &nb, &a1, 1_500).await;
    let y = bind_to(&store, &b, &nb, &a2, 1_600).await;
    assert_eq!(count(&store, &b).await, 2, "both contacts are listed");
    (b, nb, store, [x, y])
}

/// Withdrawing each addressed binding takes the contact list from 2 to 1 to 0.
async fn withdrawals_end_contacts(dsn: &str) {
    let (b, _nb, store, bs) = scene(dsn).await;
    for (i, (st, id)) in bs.iter().enumerate() {
        let d = claim_withdraw(&b.pen, st, Some(&id.0), 2_000 + i as u64).expect("draft");
        put(&store, &sign(&b, &d).await).await;
        assert_eq!(count(&store, &b).await, 1 - i, "after withdrawal {i}");
    }
}

/// The owner's revocation of each addressed binding does the same.
async fn revocations_end_contacts(dsn: &str) {
    let (b, nb, store, bs) = scene(dsn).await;
    for (i, (_, id)) in bs.iter().enumerate() {
        let d = revoke_owner_binding(
            &b.pen,
            &KeyRevocation {
                revoked_key: &nb.pen.iss,
                revoked_after_ms: Some(2_000 + i as u64),
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: 2_000 + i as u64,
            },
            &id.0,
        )
        .expect("draft");
        put(&store, &sign(&b, &d).await).await;
        assert_eq!(count(&store, &b).await, 1 - i, "after revocation {i}");
    }
}

both!(a_withdrawal_ends_a_contact, withdrawals_end_contacts);
both!(
    an_owners_revocation_ends_a_contact,
    revocations_end_contacts
);
