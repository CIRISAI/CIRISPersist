//! v63.5.0 (Kernel 0.10.1; CC 2.4.1.1 "An end is a cut") -- a key that ended
//! itself with a stated moment: an act it signed stands where it is dated before
//! the moment, and the end names it or this node held it before the end. The
//! date alone holds nothing up (whoever has the key writes it), and held first
//! saves no act that says itself it is later than the moment. An end that states
//! no moment voids the act in every case.
//!
//! The act here is an owner binding, a row of TWO voices, so the instant of the
//! revoked key's own statement has to be known, not only the row's. Both
//! backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[path = "common/seat_device.rs"]
mod seat_device;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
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

async fn ended(o: &Person, moment: Option<u64>, cites: &[[u8; 32]], at: u64) -> Vec<u8> {
    use ciris_persist::ask::produce::{revoke_key, GrantPlacement, KeyRevocation};
    let d = revoke_key(
        &o.pen,
        &KeyRevocation {
            revoked_key: &o.pen.iss,
            revoked_after_ms: moment,
            placement: GrantPlacement::Federation,
            cites,
            trusted_through: &[],
            asserted_at_ms: at,
        },
    )
    .expect("draft");
    sign(o, &d).await
}

/// Every case of the cut: the end states a moment or none, the act is dated
/// before the moment or after it, the end names the act or not, and this node
/// held the act first or the end.
async fn held_before_and_after(dsn: &str) {
    const MOMENT: u64 = 3_000;
    let cases = [Some(MOMENT), None].into_iter().flat_map(|m| {
        [2_000u64, 3_500].into_iter().flat_map(move |at| {
            [true, false]
                .into_iter()
                .flat_map(move |named| [true, false].map(move |first| (m, at, named, first)))
        })
    });
    for (moment, dated, named, act_first) in cases {
        let case = format!(
            "moment {moment:?}, dated {dated}, named by the end {named}, act first {act_first}"
        );
        // O has a second device D. D binds N as O, and D is then lost: its key
        // ends itself, and O keeps the first key.
        let (o, n, d) = (person(dsn).await, person(dsn).await, person(dsn).await);
        let e = n.engine.clone();
        put(&e, &o.record).await;
        put(&e, &n.record).await;
        seat_device::seat(
            &e, &o.engine, &o.pen, &o.record, &d.engine, &d.pen, &d.key, 100,
        )
        .await;
        let as_o = Pen {
            kid: d.pen.kid,
            iss: o.pen.iss.clone(),
        };
        let binding = owner_binding(
            &as_o,
            &n.pen.iss,
            &["infra:serve".to_owned()],
            &BindingScope::Federation,
            dated,
        )
        .expect("draft");
        let act = sign(&d, &binding).await;
        let voice = sign(&n, &further_voice(&act, &n.pen).expect("voice")).await;
        let row = RowId::of_statement(&act).expect("row");
        let cites: &[[u8; 32]] = if named { &[row.0] } else { &[] };
        let end = ended(&d, moment, cites, 4_000).await;
        let order: [&[u8]; 3] = if act_first {
            [&act, &voice, &end]
        } else {
            [&end, &act, &voice]
        };
        for st in order {
            let out = e.put_edition2_statement(st, None).await;
            out.unwrap_or_else(|e| panic!("kept, whatever it counts for: {e:?}"));
        }
        let dir = e.federation_directory();
        let each = dir.edition2_first_held_each(&row).await.expect("each");
        assert_eq!(each.len(), 2, "both voices are held: {each:?}");
        let reading = ciris_persist::ask::seats::owner_reading(
            dir.as_ref(),
            &n.pen.iss.clone(),
            &[row],
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .expect("read");
        // Its date precedes the moment, AND the end has it in its past or this
        // node held it first.
        let stands = moment.is_some_and(|m| dated < m) && (named || act_first);
        assert_eq!(reading.owner, stands.then(|| o.pen.iss.clone()), "{case}");
    }
}

both!(a_backdated_act_after_the_end_falls, held_before_and_after);
