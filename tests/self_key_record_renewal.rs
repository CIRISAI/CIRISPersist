//! What `register_self_federation_key` signs when a key registers again with
//! something different, and what the readings say of the key after it.
//!
//! Every case goes through `register_self_federation_key` itself. The readings
//! are printed (the line starts with `test` so the probe keeps it).
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::ask::admit::identity_types_of;
use ciris_persist::ask::route_read::{key_state_of, route_of_node};
use ciris_persist::ask::rows::rows_about_in_family;
use ciris_persist::ask::seats::{
    devices_of, owner_reading, person_keys, person_of_key, row_reading,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let pq_id = format!("self-renewal-mldsa-{seed}");
    let pq = MlDsa65SoftwareSigner::from_seed_bytes(&[seed.wrapping_add(100); 32], &pq_id)
        .expect("ml-dsa seed");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("self-renewal-{seed}"),
        Some(Arc::new(pq) as Arc<dyn PqcSigner>),
        Some(pq_id),
    ))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// What the store holds and reads of `iref` now.
async fn show(eng: &Engine, iref: &str, what: &str) -> usize {
    let d = eng.federation_directory();
    let rows = rows_about_in_family(d.as_ref(), "key:record", iref)
        .await
        .expect("rows");
    let mut readings = Vec::new();
    for r in &rows {
        readings.push(format!("{:?}", row_reading(d.as_ref(), r).await));
    }
    let key = iref.to_owned();
    let types = identity_types_of(d.as_ref(), iref).await;
    let keys = person_keys(d.as_ref(), &key).await.map(|k| k.len());
    let person = person_of_key(
        d.as_ref(),
        &key,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|p| p.map(|k| k == key));
    let devices = devices_of(
        d.as_ref(),
        &key,
        true,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|v| v.len());
    let owner = owner_reading(
        d.as_ref(),
        &key,
        &[],
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .map(|_| "reads")
    .map_err(|e| format!("{e:?}"));
    let state = key_state_of(d.as_ref(), iref, now_ms()).await;
    let route = route_of_node(d.as_ref(), iref, now_ms(), None)
        .await
        .map(|_| "reads")
        .map_err(|e| format!("{e:?}"));
    println!(
        "test self-record {what}: records {}; readings {readings:?}; identity_types {types:?}; person_keys {keys:?}; person_of_key is itself {person:?}; devices_of {devices:?}; owner_reading {owner:?}; key_state {state:?}; route_of_node {route:?} ok",
        rows.len()
    );
    rows.len()
}

/// Case 1: `user` without evidence, then the same key with evidence. The
/// second record names the first, so the key has one first record and its
/// device list reads.
async fn user_with_evidence_later(dsn: &str) {
    let s = signer(71);
    let eng = Engine::with_signer(s.clone(), dsn).await.expect("engine");
    let iref = s.federation_id().await;
    eng.register_self_federation_key("user", None, None)
        .await
        .expect("first registration");
    show(&eng, &iref, "user, no evidence").await;
    let evidence = serde_json::json!({ "hardware_type": "software_only", "note": "renewal" });
    let second = eng
        .register_self_federation_key("user", None, Some(evidence))
        .await;
    println!("test self-record user with evidence: the call answered {second:?} ok");
    let n = show(&eng, &iref, "user, then evidence").await;
    assert_eq!(n, 2, "a changed registration signs one more record");
    let d = eng.federation_directory();
    let key = iref.clone();
    assert!(
        person_keys(d.as_ref(), &key).await.is_ok(),
        "the person's device list reads: the second record names the first"
    );
    assert_eq!(
        person_of_key(
            d.as_ref(),
            &key,
            ciris_persist::ask::seats::Reader::Everyone
        )
        .await
        .expect("person"),
        Some(key.clone()),
        "the key is its own person"
    );
    // The same registration again signs nothing more.
    eng.register_self_federation_key(
        "user",
        None,
        Some(serde_json::json!({ "hardware_type": "software_only", "note": "renewal" })),
    )
    .await
    .expect("third");
    assert_eq!(
        show(&eng, &iref, "user, evidence again").await,
        2,
        "the unchanged call signs nothing"
    );
}

/// A store that already holds two own records naming nothing of each other
/// (what an earlier build signed): printed whether a third record that names
/// both heals it.
async fn two_unlinked_records(dsn: &str) {
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let s = signer(77);
    let eng = Engine::with_signer(s.clone(), dsn).await.expect("engine");
    let iref = s.federation_id().await;
    eng.register_self_federation_key("user", None, None)
        .await
        .expect("first");
    let key = composite_public_key(&s).await.expect("key");
    let evidence = serde_json::json!({ "hardware_type": "software_only" });
    let hand = key_record_draft(&key, &["user"], 5_000, None, Some(&evidence)).expect("draft");
    let st = eng.sign_draft(&hand).await.expect("sign");
    eng.put_edition2_statement(&st, None)
        .await
        .expect("a second first record is held");
    show(&eng, &iref, "two unlinked records").await;
    let third = eng
        .register_self_federation_key(
            "user",
            None,
            Some(serde_json::json!({ "hardware_type": "software_only", "note": "heal" })),
        )
        .await;
    println!("test self-record a third record: the call answered {third:?} ok");
    show(&eng, &iref, "a third record naming both").await;
}

/// Case 2: the same call twice, unchanged: nothing new is signed.
async fn unchanged_twice(dsn: &str) {
    for role in ["user", "node", "agent"] {
        let s = signer(match role {
            "user" => 72,
            "node" => 73,
            _ => 74,
        });
        let eng = Engine::with_signer(s.clone(), dsn).await.expect("engine");
        let iref = s.federation_id().await;
        eng.register_self_federation_key(role, None, None)
            .await
            .expect("first");
        eng.register_self_federation_key(role, None, None)
            .await
            .expect("second");
        let n = show(&eng, &iref, &format!("{role} twice, unchanged")).await;
        assert_eq!(n, 1, "{role}: the same call twice signs nothing new");
    }
}

/// Case 3: `node` and `agent` renewed with a different end.
async fn node_and_agent_renewals(dsn: &str) {
    for (role, seed) in [("node", 75u8), ("agent", 76u8)] {
        let s = signer(seed);
        let eng = Engine::with_signer(s.clone(), dsn).await.expect("engine");
        let iref = s.federation_id().await;
        let day = 24 * 3600 * 1000;
        let end = |days: i64| {
            chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now_ms() + days * day)
        };
        eng.register_self_federation_key(role, end(300), None)
            .await
            .expect("first");
        show(&eng, &iref, &format!("{role}, first record")).await;
        let second = eng.register_self_federation_key(role, end(200), None).await;
        println!("test self-record {role} renewal: the call answered {second:?} ok");
        show(&eng, &iref, &format!("{role}, renewed")).await;
    }
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[cfg(feature = "sqlite")]
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $body("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $body(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            }
        }
    };
}

both!(
    a_user_key_registered_again_with_evidence_names_its_first_record,
    user_with_evidence_later
);
both!(
    the_same_registration_twice_signs_nothing_new,
    unchanged_twice
);
both!(
    a_node_and_an_agent_renewed_print_their_readings,
    node_and_agent_renewals
);
both!(
    a_third_record_over_two_unlinked_ones_prints_its_readings,
    two_unlinked_records
);
