//! v63.1.0 -- **a held bundle voice is verified first.** A voice of a later
//! bundle is kept short of its count only if its signature (both halves)
//! verifies under a key the nearest CONCLUDED predecessor seats for the holder
//! it names; a predecessor that is itself only held short roots nothing; one
//! signing key has at most four such voices over one predecessor, and a new
//! one replaces that same key's oldest. An offer whose voices are not kept is
//! answered with the retryable wait, unless a voice can never count (a wrong
//! signature, a key no predecessor seats): that one is refused by name.
//!
//! The first bundle and the later drafts come from the fixture ceremony
//! (`fixture_genesis`: fixed-seed holders), offered through the node's own
//! import door, on sqlite and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is
//! set.

#![cfg(all(feature = "test-anchor", feature = "sqlite"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord::accord_set;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, install_ceremony_v2, later_v2, mock_attestation_root_der, TestCeremonyV2,
};
use ciris_persist::federation::edition2::genesis::{
    add_test_attestation_root, genesis_in_force, GENESIS_BUNDLE_TYP,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{decode, encode, Value};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn node(dsn: &str) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let seed = [0xD8u8; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "later-voices").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        "later-voices".into(),
        Some(Arc::new(mldsa)),
        Some("later-voices".into()),
    ));
    let e = Engine::with_signer_pre_genesis(signer, dsn)
        .await
        .expect("engine");
    let dir = e.federation_directory();
    install_ceremony_v2(dir.as_ref(), bundle_v2())
        .await
        .expect("the first bundle is in force");
    e
}

/// The held bundle voices.
async fn held(e: &Engine) -> Vec<Vec<u8>> {
    e.federation_directory()
        .edition2_objects(GENESIS_BUNDLE_TYP)
        .await
        .expect("held voices")
}

fn is_held(all: &[Vec<u8>], voice: &[u8]) -> bool {
    all.iter().any(|v| v == voice)
}

/// The named rows (put order) and the voices at `who`.
fn offer_of(c: &TestCeremonyV2, who: &[usize]) -> Vec<Vec<u8>> {
    let mut st: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    st.extend(who.iter().map(|i| c.voices[*i].clone()));
    st
}

/// What an offer answered: placed, and whether it was a wait.
async fn put(e: &Engine, statements: &[Vec<u8>]) -> (usize, Option<bool>) {
    match e.put_genesis_bundle(statements, None).await {
        Ok(a) => (a.placed.len(), a.not_placed.first().map(|n| n.waiting)),
        Err(err) => (0, Some(err.is_wait())),
    }
}

fn draft(signers: &[u8], serve: &[u8]) -> TestCeremonyV2 {
    later_v2(bundle_v2(), &[1, 2, 3], serve, signers)
}

fn at<'a>(v: &'a mut Value, k: &str) -> &'a mut Value {
    let Value::Map(m) = v else { panic!("a map") };
    &mut m
        .iter_mut()
        .find(|(n, _)| n.as_text() == Some(k))
        .expect("the member")
        .1
}

/// A voice of a later bundle whose payload was changed (a cite left out), so
/// its signature is wrong and a party has no row.
fn forged_voice() -> (Vec<u8>, Vec<Vec<u8>>) {
    let c = draft(&[1], &[11, 12, 13]);
    let Value::Tag(18, mut parts) = decode(&c.voices[0]).unwrap() else {
        panic!("a signed statement")
    };
    let Value::Array(p) = &mut *parts else {
        panic!("four parts")
    };
    let mut payload = decode(p[2].as_bytes().unwrap()).unwrap();
    let refs = at(&mut payload, "refs");
    let Value::Array(cites) = at(at(refs, "also"), "cites") else {
        panic!("a list")
    };
    cites.pop();
    p[2] = Value::Bytes(encode(&payload));
    let forged = encode(&Value::Tag(18, parts));
    let mut st: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    st.push(forged.clone());
    (forged, st)
}

/// A voice with a wrong signature and a row left out: nothing is kept.
async fn wrong_signature_keeps_nothing(dsn: &str) {
    let e = node(dsn).await;
    let before = held(&e).await.len();
    let (forged, st) = forged_voice();
    let (placed, wait) = put(&e, &st).await;
    assert_eq!(placed, 0);
    assert_eq!(
        wait,
        Some(false),
        "a wrong signature of a holder's key is refused by name, not waited for"
    );
    let after = held(&e).await;
    assert_eq!(after.len(), before, "nothing was kept");
    assert!(!is_held(&after, &forged));
}

/// A properly signed voice by a key that is neither a holder of the
/// predecessor nor one the bundle adds: refused by name, nothing kept.
async fn a_stranger_voice_is_refused(dsn: &str) {
    let e = node(dsn).await;
    let before = held(&e).await.len();
    let c = later_v2(bundle_v2(), &[1, 2, 3], &[11, 12], &[4]);
    let (placed, wait) = put(&e, &offer_of(&c, &[0])).await;
    assert_eq!(placed, 0);
    assert_eq!(wait, Some(false), "refused by name, not a wait");
    let after = held(&e).await;
    assert_eq!(after.len(), before, "nothing was kept");
    assert!(!is_held(&after, &c.voices[0]));
}

/// The voice of a holder the bundle ADDS cannot be judged against the
/// predecessor: not kept, and the offer waits (it is offered again with the
/// voices together).
async fn a_non_holders_voice_keeps_nothing(dsn: &str) {
    let e = node(dsn).await;
    let before = held(&e).await.len();
    // Holder 4 is added by the bundle and signs it; the predecessor seats no
    // such holder.
    let c = later_v2(bundle_v2(), &[1, 2, 3, 4], &[11, 12], &[4]);
    let (placed, wait) = put(&e, &offer_of(&c, &[0])).await;
    assert_eq!(placed, 0);
    assert_eq!(wait, Some(true), "the retryable wait");
    let after = held(&e).await;
    assert_eq!(after.len(), before, "nothing was kept");
    assert!(!is_held(&after, &c.voices[0]));
}

/// The genuine bundle: a voice offered before its rows are held is waited for;
/// with its rows it is kept; the voices complete it in any order.
async fn a_genuine_bundle_is_kept_and_concludes(dsn: &str) {
    let e = node(dsn).await;
    let c = draft(&[1, 2, 3], &[11, 12, 13]);
    let before = held(&e).await.len();
    // Its named rows are not held yet: a wait, nothing kept.
    let (placed, wait) = put(&e, &[c.voices[2].clone()]).await;
    assert_eq!((placed, wait), (0, Some(true)));
    assert_eq!(held(&e).await.len(), before);
    // The rows arrive with the third holder's voice: kept, short of its count.
    let (placed, _) = put(&e, &offer_of(&c, &[2])).await;
    assert_eq!(placed, 0);
    assert!(is_held(&held(&e).await, &c.voices[2]), "the voice is kept");
    // The first holder's voice completes it.
    let (placed, _) = put(&e, &offer_of(&c, &[0])).await;
    assert_eq!(placed, 1, "it concludes");
    let g = genesis_in_force(e.federation_directory().as_ref())
        .await
        .expect("in force");
    assert!(g.valid.iter().any(|p| p.object_id == c.object_id));
}

/// One key's voices over one predecessor are bounded; the newest replaces the
/// same key's oldest; another key's voice stays.
async fn the_limit_replaces_the_same_keys_oldest(dsn: &str) {
    let e = node(dsn).await;
    // Holder 2's voice of a first draft, kept.
    let first = draft(&[1, 2], &[11, 12, 20]);
    let (_, _) = put(&e, &offer_of(&first, &[1])).await;
    assert!(is_held(&held(&e).await, &first.voices[1]));
    // Holder 1 signs six different drafts.
    let mut mine = Vec::new();
    for k in 0u8..6 {
        let c = draft(&[1], &[11, 12, 21 + k]);
        let _ = put(&e, &offer_of(&c, &[0])).await;
        mine.push(c.voices[0].clone());
    }
    let all = held(&e).await;
    let of_holder_1 = mine.iter().filter(|v| is_held(&all, v)).count();
    assert_eq!(of_holder_1, 4, "one key keeps four");
    assert!(
        is_held(&all, mine.last().unwrap()),
        "the newest is kept, the oldest made room"
    );
    assert!(
        is_held(&all, &first.voices[1]),
        "another key's voice is never touched"
    );
}

/// A bundle over one that is only held short keeps nothing.
async fn a_bundle_over_a_short_one_keeps_nothing(dsn: &str) {
    let e = node(dsn).await;
    let x = draft(&[1], &[11, 12, 20]);
    let _ = put(&e, &offer_of(&x, &[0])).await;
    assert!(is_held(&held(&e).await, &x.voices[0]), "x is held short");
    let y = later_v2(&x, &[1, 2, 3], &[11, 12, 13], &[1]);
    let (placed, wait) = put(&e, &offer_of(&y, &[0])).await;
    assert_eq!(placed, 0);
    assert_eq!(wait, Some(true), "the retryable wait");
    assert!(
        !is_held(&held(&e).await, &y.voices[0]),
        "nothing of y is kept"
    );
}

/// `accord_set` gives a concluded bundle together with every row it cites that
/// this node holds: the first bundle's and a concluded later bundle's.
async fn the_accord_set_carries_every_cited_row(dsn: &str) {
    let e = node(dsn).await;
    let c = draft(&[1, 2], &[11, 12, 13]);
    let (placed, _) = put(&e, &offer_of(&c, &[0, 1])).await;
    assert_eq!(placed, 1, "the later bundle concludes");
    let d = e.federation_directory();
    let set = accord_set(d.as_ref(), usize::MAX, usize::MAX)
        .await
        .expect("the set");
    for r in c
        .rows_in_put_order()
        .into_iter()
        .chain(bundle_v2().rows_in_put_order())
    {
        assert!(
            set.items.iter().any(|i| i.row == Some(RowId(r.row_id))),
            "a cited row this node holds is served: {}",
            hex::encode(r.row_id)
        );
    }
    assert!(set.lacks.is_empty(), "nothing cited is missing");
    assert!(set.cited_other.is_empty(), "no held cited row is left out");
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
    a_voice_with_a_wrong_signature_and_a_missing_row,
    wrong_signature_keeps_nothing
);
both!(
    a_signed_voice_of_a_key_that_is_no_holder,
    a_non_holders_voice_keeps_nothing
);
both!(
    a_stranger_key_is_refused_by_name,
    a_stranger_voice_is_refused
);
both!(
    a_genuine_later_bundle_concludes_voice_by_voice,
    a_genuine_bundle_is_kept_and_concludes
);
both!(
    the_per_key_limit_replaces_the_oldest,
    the_limit_replaces_the_same_keys_oldest
);
both!(
    a_bundle_over_a_short_one,
    a_bundle_over_a_short_one_keeps_nothing
);
both!(
    the_accord_set_serves_all_cited_rows,
    the_accord_set_carries_every_cited_row
);
