//! v63.5.0 (CIRISPersist#1368; CC 5.4.6, 3.4.13 Q5) -- a node that holds a
//! statement placing its owner in a minor band drafts and voices no public owner
//! binding, serves one it holds to no stranger, and takes its announcement back
//! without leaving the node without an owner. Both backends.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::age_guard::{MinorAnnouncement, TOKEN};
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::produce::{
    age_self_declared, claim_withdraw, further_voice, owner_binding, BindingScope, Pen,
};
use ciris_persist::ask::seats::Reader;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str, ty: &str) -> Person {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "minor").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("minor-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("minor".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let d: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record");
    let record = engine.sign_draft(&d).await.expect("sign");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row")
}

/// Node N with its owner O and a stranger S, all known at N.
struct World {
    n: Person,
    o: Person,
    s: Person,
}

async fn world(dsn: &str) -> World {
    let n = person(dsn, "node").await;
    let o = person("sqlite::memory:", "user").await;
    let s = person("sqlite::memory:", "user").await;
    for p in [&n, &o, &s] {
        put(&n.engine, &p.record).await;
    }
    World { n, o, s }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

impl World {
    fn scopes() -> Vec<String> {
        vec!["infra:serve".to_owned()]
    }

    async fn half(&self, at: &BindingScope<'_>, ms: u64) -> Vec<u8> {
        let d = owner_binding(&self.o.pen, &self.n.pen.iss, &Self::scopes(), at, ms).unwrap();
        self.o.engine.sign_draft(&d).await.expect("sign")
    }

    async fn bind(&self, at: &BindingScope<'_>, ms: u64) -> RowId {
        let half = self.half(at, ms).await;
        self.n
            .engine
            .submit_owner_binding(&half)
            .await
            .expect("bound");
        RowId::of_statement(&half).unwrap()
    }

    async fn states(&self, who: &Person, band: &str) {
        let d = age_self_declared(&who.pen, band, now_ms() - 1_000, None).expect("draft");
        put(&self.n.engine, &who.engine.sign_draft(&d).await.unwrap()).await;
    }

    async fn stranger_gets(&self, row: &RowId) -> MayReceive {
        let dir = self.n.engine.federation_directory();
        may_receive(dir.as_ref(), row, &self.s.pen.iss)
            .await
            .expect("read")
    }

    async fn owner(&self) -> Option<String> {
        let dir = self.n.engine.federation_directory();
        owner_of(dir.as_ref(), &self.n.pen.iss, Reader::Everyone)
            .await
            .expect("read")
            .owner
    }
}

fn is_ours<T: std::fmt::Debug>(r: Result<T, ciris_persist::federation::Error>, what: &str) {
    let e = r.expect_err(what);
    assert!(format!("{e:?}").contains(TOKEN), "{what}: {e:?}");
}

/// Every way to make a new announcement is refused, and a private binding, a
/// stated adult and a stranger's age are not in the way.
async fn no_new_announcement(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.n.engine;
    let (fed, own) = (BindingScope::Federation, BindingScope::SelfScope);
    let kid = hex::encode(w.o.pen.kid);
    let draft = |at: BindingScope<'static>| {
        let (node, owner, kid) = (w.n.pen.iss.clone(), w.o.pen.iss.clone(), kid.clone());
        async move {
            e.owner_binding_draft(&node, &World::scopes(), &owner, &kid, &at, None, 900)
                .await
        }
    };
    // No age, an adult, and somebody else's minor statement: no refusal.
    draft(BindingScope::Federation)
        .await
        .expect("no age stated");
    w.states(&w.o, "adult").await;
    w.states(&w.s, "under_13").await;
    draft(BindingScope::Federation).await.expect("an adult");

    w.states(&w.o, "13_15").await;
    is_ours(draft(BindingScope::Federation).await, "the draft");
    draft(BindingScope::SelfScope).await.expect("a private one");
    let public = w.half(&fed, 1_000).await;
    is_ours(e.submit_owner_binding(&public).await, "the owner's half");
    // The half arrives by the plain door: it is kept, and the node adds no voice.
    let row = put(e, &public).await;
    is_ours(
        e.voice_held_row(&row.hex(), None).await,
        "the node's voice over a held row",
    );
    let voice = further_voice(&public, &w.n.pen).unwrap();
    let voice = e.sign_draft(&voice).await.unwrap();
    is_ours(
        e.put_edition2_statement(&voice, None).await,
        "the node's voice, signed by hand",
    );
    assert_eq!(w.owner().await, None, "nothing concluded");
    w.bind(&own, 1_100).await;
    assert_eq!(
        w.owner().await,
        Some(w.o.pen.iss.clone()),
        "still their node"
    );
}

/// A node announced already: it stops serving the binding, says when the owner
/// can withdraw it, and keeps its owner throughout.
async fn an_announcement_is_taken_back(dsn: &str) {
    let w = world(dsn).await;
    let e = &w.n.engine;
    let public = w.bind(&BindingScope::Federation, 1_000).await;
    assert_eq!(w.stranger_gets(&public).await, MayReceive::Yes);
    assert!(e.minor_announcements().await.unwrap().is_empty());

    w.states(&w.o, "16_17").await;
    assert_eq!(w.stranger_gets(&public).await, MayReceive::No);
    assert_eq!(
        e.minor_announcements().await.unwrap(),
        vec![MinorAnnouncement::NeedsPrivateBinding { binding: public }],
        "the only binding is not to be taken away"
    );
    assert_eq!(w.owner().await, Some(w.o.pen.iss.clone()));

    w.bind(&BindingScope::SelfScope, 2_000).await;
    assert_eq!(
        e.minor_announcements().await.unwrap(),
        vec![MinorAnnouncement::ToWithdraw { binding: public }]
    );
    // The OWNER withdraws it.
    let dir = e.federation_directory();
    let target = dir.edition2_voices(&public).await.unwrap().remove(0);
    let d = claim_withdraw(&w.o.pen, &target, None, now_ms()).expect("draft");
    put(e, &w.o.engine.sign_draft(&d).await.unwrap()).await;
    assert_eq!(
        w.owner().await,
        Some(w.o.pen.iss.clone()),
        "the node keeps its owner"
    );
    assert!(
        e.minor_announcements().await.unwrap().is_empty(),
        "nothing left to take back"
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

both!(new_announcement, no_new_announcement);
both!(taken_back, an_announcement_is_taken_back);
