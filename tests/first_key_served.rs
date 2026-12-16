//! v63.1.0 -- the first key of a rotation chain, read through the served
//! path (the Kernel's `key_end::first_key` over the key lane and the self
//! roster of `Presented::read_keys`, the inputs `successor` takes).
//!
//! (a) A key stored through Persist's real producers (a person's own record, a
//! device's record issued by the person) is its own first key.
//! (b) A rotation built from Persist's key-record payload, a `refs.target`
//! naming the old key's record, and the old key's co-signed voice
//! (`further_voice`, the `predecessor_key` second signer): stored, read back
//! served, `first_key(new)` is the old key; a third key's co-sign and a
//! co-sign of a renewal are refused `iss_not_in_role`.
//! Persist writes no rotation producer; the key's owner does.
//!
//! Both backends; postgres runs on a database of its own when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::ask::seats::presented_over;
use ciris_persist::federation::edition2::emit::{
    key_record_draft, key_record_statement_draft, refs_target, self_key_record_payload,
    with_member, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::key_end;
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

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "seated-voice").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("seated-voice-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("seated-voice".into()),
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
    e.put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|err| panic!("panicked-detail put: {err:?}"));
    RowId::of_statement(st).expect("row id")
}

/// `first_key(key)` over the key lane and self roster read for `rows`/`keys`.
async fn first_key(
    store: &Engine,
    rows: Vec<RowId>,
    keys: Vec<String>,
    key: &str,
) -> Option<String> {
    let dir = store.federation_directory();
    let p = presented_over(dir.as_ref(), rows, keys)
        .await
        .expect("presented");
    p.read_keys(|kr| key_end::first_key(kr.c, &key.to_owned(), None, &kr.roster))
}

/// (a) Keys stored through the real producers are their own first key.
async fn an_unrotated_key_is_its_own_first_key(dsn: &str) {
    let store = person(dsn, "node").await;
    let a = person(dsn, "user").await;
    let b = person(dsn, "user").await;
    for st in [&store.record, &a.record, &b.record] {
        put(&store.engine, st).await;
    }
    for p in [&a, &b] {
        let row = RowId::of_statement(&p.record).expect("id");
        let got = first_key(
            &store.engine,
            vec![row],
            vec![p.pen.iss.clone()],
            &p.pen.iss,
        )
        .await;
        assert_eq!(
            got.as_deref(),
            Some(p.pen.iss.as_str()),
            "its own first key"
        );
    }
}

/// A rotation draft: `new`'s record naming `target`'s record as `refs.target`,
/// signed by `new`.
async fn rotation(new: &Person, target: &RowId, from: u64) -> Vec<u8> {
    let payload = self_key_record_payload(&new.key, &["user"], from, None, None).expect("payload");
    let payload = with_member(payload, "refs", refs_target(&target.0)).expect("refs");
    let draft: Draft = key_record_statement_draft(&new.key, &payload).expect("rotation draft");
    new.engine.sign_draft(&draft).await.expect("new signs")
}

async fn voice(by: &Person, st: &[u8]) -> Vec<u8> {
    by.engine
        .sign_draft(&further_voice(st, &by.pen).expect("voice"))
        .await
        .expect("voice signed")
}

fn refused_iss_not_in_role<T: std::fmt::Debug>(r: &Result<T, impl std::fmt::Debug>, what: &str) {
    let shown = format!("{r:?}");
    assert!(
        shown.contains("edition2_family_invalid") && shown.contains("iss_not_in_role"),
        "panicked-detail {what}: expected iss_not_in_role, got {shown}"
    );
}

/// (b) A co-signed rotation (CC 3.1.3 `predecessor_key`, the target's key):
/// stored, read back served, `first_key(new)` is the old key; a third key's
/// co-sign and a co-sign of a renewal (a target of the record's own key) are
/// refused `iss_not_in_role`, and the renewal is no rotation.
async fn a_cosigned_rotation_is_stored_and_read_back(dsn: &str) {
    let store = person(dsn, "node").await;
    let old = person(dsn, "user").await;
    let new = person(dsn, "user").await;
    let third = person(dsn, "user").await;
    put(&store.engine, &store.record).await;
    let old_row = put(&store.engine, &old.record).await;
    put(&store.engine, &third.record).await;

    // The new key's rotation, naming the old key's record.
    let by_new = rotation(&new, &old_row, 1_000).await;
    let rot_row = put(&store.engine, &by_new).await;

    // A third key's co-sign is no predecessor: refused.
    let by_third = voice(&third, &by_new).await;
    let r = store.engine.put_edition2_statement(&by_third, None).await;
    refused_iss_not_in_role(&r, "a third key's co-sign");

    // The old key's co-sign is stored.
    let by_old = voice(&old, &by_new).await;
    let r = store.engine.put_edition2_statement(&by_old, None).await;
    assert!(
        r.is_ok(),
        "panicked-detail the old key's co-sign is stored: {r:?}"
    );

    // Read back served: the new key's first key is the old key.
    let got = first_key(
        &store.engine,
        vec![old_row, rot_row],
        vec![old.pen.iss.clone(), new.pen.iss.clone()],
        &new.pen.iss,
    )
    .await;
    assert_eq!(
        got.as_deref(),
        Some(old.pen.iss.as_str()),
        "panicked-detail first_key(new) is the old key"
    );

    // A reader that never admitted these rows (no admission notes of this
    // engine's) reads the same: the co-sign is a voice it proves itself.
    let reader = person(dsn, "node").await;
    let got = first_key(
        &reader.engine,
        vec![old_row, rot_row],
        vec![old.pen.iss.clone(), new.pen.iss.clone()],
        &new.pen.iss,
    )
    .await;
    assert_eq!(
        got.as_deref(),
        Some(old.pen.iss.as_str()),
        "panicked-detail a fresh reader's first_key(new) is the old key"
    );

    // Every statement of the rotation, the old key's co-sign included, reads
    // Proven (`voice_readings`, no admission memo).
    let readings = reader.engine.voice_readings(&rot_row.0).await.expect("why");
    assert_eq!(
        readings.len(),
        2,
        "the rotation holds its author and the co-sign"
    );
    for (_, r) in &readings {
        assert!(
            matches!(r, ciris_persist::ask::admit::VoiceReading::Proven),
            "panicked-detail a rotation statement reads {r:?}"
        );
    }

    // A renewal (a record of `new` naming `new`'s own record) is no
    // rotation: the old key's co-sign is refused, and the first key stands.
    let renewal = rotation(&new, &rot_row, 2_000).await;
    let renewal_row = put(&store.engine, &renewal).await;
    let r = store
        .engine
        .put_edition2_statement(&voice(&old, &renewal).await, None)
        .await;
    refused_iss_not_in_role(&r, "a co-sign of a renewal");
    let got = first_key(
        &store.engine,
        vec![old_row, rot_row, renewal_row],
        vec![old.pen.iss.clone(), new.pen.iss.clone()],
        &new.pen.iss,
    )
    .await;
    assert_eq!(
        got.as_deref(),
        Some(old.pen.iss.as_str()),
        "panicked-detail a renewal changes no first key"
    );
}

/// A stranger's co-sign that arrives BEFORE the rotation's target is held is
/// not proven (no grant of the role to any key, no proof note); once the
/// target lands it reads `iss_not_in_role`, and never Proven.
async fn a_stranger_cosign_before_the_target_waits(dsn: &str) {
    use ciris_persist::ask::admit::VoiceReading as V;
    let store = person(dsn, "node").await;
    let old = person(dsn, "user").await;
    let new = person(dsn, "user").await;
    let stranger = person(dsn, "user").await;
    put(&store.engine, &store.record).await;
    put(&store.engine, &stranger.record).await;
    // The target (the old key's record) is not held yet; its row id is known.
    let old_row = RowId::of_statement(&old.record).expect("id");
    let by_new = rotation(&new, &old_row, 1_000).await;
    let rot_row = put(&store.engine, &by_new).await;
    let r = store
        .engine
        .put_edition2_statement(&voice(&stranger, &by_new).await, None)
        .await;
    assert!(r.is_ok(), "panicked-detail held for its target: {r:?}");
    let count =
        |rs: &[([u8; 32], V)], f: &dyn Fn(&V) -> bool| rs.iter().filter(|(_, r)| f(r)).count();
    let before = store.engine.voice_readings(&rot_row.0).await.expect("why");
    assert_eq!(
        count(&before, &|r| matches!(r, V::Proven)),
        1,
        "panicked-detail only the author is proven before the target: {before:?}"
    );
    assert_eq!(
        count(&before, &|r| matches!(r, V::Waiting(_))),
        1,
        "panicked-detail the stranger waits: {before:?}"
    );
    // The target lands: the stranger's co-sign is refused, and never Proven.
    put(&store.engine, &old.record).await;
    let after = store.engine.voice_readings(&rot_row.0).await.expect("why");
    assert_eq!(
        count(&after, &|r| matches!(r, V::Proven)),
        1,
        "panicked-detail still only the author is proven: {after:?}"
    );
    assert_eq!(
        count(
            &after,
            &|r| matches!(r, V::Invalid(l) if l == "iss_not_in_role")
        ),
        1,
        "panicked-detail the stranger reads iss_not_in_role: {after:?}"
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
                // A file, so a second engine on it reads with none of this
                // one's admission notes.
                let dir = tempfile::tempdir().expect("tempdir");
                let dsn = format!("sqlite:///{}", dir.path().join("fk.db").display());
                big(move || async move {
                    $body(&dsn).await;
                    drop(dir);
                });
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

both!(unrotated_first_key, an_unrotated_key_is_its_own_first_key);
both!(
    cosigned_rotation_stored,
    a_cosigned_rotation_is_stored_and_read_back
);
both!(
    stranger_cosign_waits,
    a_stranger_cosign_before_the_target_waits
);
