//! v63.3.0 (CIRISServer#1050) — **the accord's invocations and lifecycle rows
//! since an instant.** A drill, then a constitutional halt, then one voice of
//! its confirmation are listed in the order they were asserted, each with its
//! kind, its signer, whether the signer is a holder in force and whether the
//! row is the halt this node holds in force. A `since` after the drill leaves
//! the drill out.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord::AccordEventKind;
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, FAMILY_KEY_ID};
use ciris_persist::federation::edition2::halt::{
    put_accord_row, FAMILY_CONSTITUTIONAL, FAMILY_DRILL, FAMILY_LIFECYCLE,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const HOUR_MS: u64 = 3_600_000;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "accord-history").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("accord-history-{seed}"),
        Some(Arc::new(mldsa)),
        Some("accord-history".into()),
    ))
}

fn map(mut m: Vec<(&str, Value)>) -> Value {
    let t = |s: &str| Value::Text(s.into());
    m.sort_by_key(|(k, _)| cde::encode(&t(k)));
    Value::Map(m.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// Holder `i`'s invocation of `family`.
fn invocation(i: usize, family: &str, id: &str, nonce: u8, at: u64) -> Vec<u8> {
    let s = bundle_v2();
    let m = map(vec![
        ("accord_root", Value::Text(FAMILY_KEY_ID.into())),
        ("asserted_at", Value::Uint(at)),
        ("author", Value::Text(s.holder_identity_ref(i).into())),
        ("invocation_id", Value::Text(id.into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("valid_until", Value::Uint(at + HOUR_MS)),
    ]);
    sign_row_statement(
        &s.holder_key(i),
        s.holder_identity_ref(i),
        FAMILY_KEY_ID,
        "scores",
        family,
        &m,
        vec![],
    )
    .unwrap()
}

/// Holder `i`'s voice of the `confirmed` lifecycle row of `target`.
fn confirmation(i: usize, target: &[u8; 32], nonce: u8, at: u64) -> Vec<u8> {
    let s = bundle_v2();
    let m = map(vec![
        (
            "refs",
            map(vec![
                ("head", row_ref(&s.object_id)),
                ("target", row_ref(target)),
            ]),
        ),
        (
            "dimension",
            Value::Text("accord:lifecycle:confirmed:v1".into()),
        ),
        ("accord_root", Value::Text(FAMILY_KEY_ID.into())),
        ("invocation_id", Value::Text("history-confirm".into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("asserted_at", Value::Uint(at)),
        ("valid_until", Value::Uint(at + HOUR_MS)),
    ]);
    sign_row_statement(
        &s.holder_key(i),
        s.holder_identity_ref(i),
        FAMILY_KEY_ID,
        "scores",
        FAMILY_LIFECYCLE,
        &m,
        vec![],
    )
    .unwrap()
}

async fn world(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD3), dsn)
        .await
        .expect("engine");
    let dir = node.federation_directory();
    let s = bundle_v2();
    let at = now_ms();

    assert!(
        node.accord_history(0).await.expect("read").is_empty(),
        "nothing is held yet"
    );

    let drill = invocation(0, FAMILY_DRILL, "history-drill", 0x61, at);
    let halt = invocation(1, FAMILY_CONSTITUTIONAL, "history-halt", 0x62, at + 10);
    let halt_row = RowId::of_statement(&halt).expect("halt row");
    let confirm = confirmation(2, &halt_row.0, 0x63, at + 20);
    for st in [&drill, &halt, &confirm] {
        put_accord_row(dir.as_ref(), st)
            .await
            .expect("the door keeps the row");
    }

    let all = node.accord_history(0).await.expect("read");
    let kinds: Vec<_> = all.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            AccordEventKind::Drill,
            AccordEventKind::Halt,
            AccordEventKind::Confirmed
        ],
        "in the order asserted: {all:?}"
    );
    assert_eq!(
        all.iter().map(|e| e.asserted_at_ms).collect::<Vec<_>>(),
        vec![at, at + 10, at + 20]
    );
    for (e, i) in all.iter().zip([0usize, 1, 2]) {
        assert_eq!(e.signer, s.holder_identity_ref(i), "{e:?}");
        assert!(e.signer_holder, "a holder in force signed it: {e:?}");
        assert_eq!(e.withdrawn, Some(false), "no withdrawal is held: {e:?}");
        assert_eq!(e.accord_root.as_deref(), Some(FAMILY_KEY_ID), "{e:?}");
    }
    assert_eq!(all[1].row, halt_row);
    assert_eq!(
        all.iter().map(|e| e.in_force_here).collect::<Vec<_>>(),
        vec![false, true, false],
        "only the halt is the one this node holds in force"
    );

    // The confirmation holds one voice where a strict majority of the three
    // holders is asked: it waits on a voice, and is listed for the holders
    // who have not given one (`pending_for`), not for the one who has.
    {
        use ciris_persist::ask::pending::PendingKind;
        use std::collections::BTreeSet;
        let holder = |i: usize| s.holder_identity_ref(i).to_string();
        let asks = |i: usize| BTreeSet::from([holder(i)]);
        let waiting = node.pending_for(&asks(0)).await.expect("pending_for");
        assert_eq!(waiting.len(), 1, "listed for the first holder: {waiting:?}");
        let w = &waiting[0];
        assert_eq!(w.row, RowId::of_statement(&confirm).expect("confirm row"));
        assert_eq!(
            w.kind,
            PendingKind::AccordLifecycle {
                kind: "confirmed".to_owned(),
                halt: Some(halt_row)
            }
        );
        assert_eq!(w.voices_held, vec![holder(2)]);
        assert_eq!(w.voices_needed, 2, "a strict majority of three");
        assert_eq!(
            w.who_may_voice.iter().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([holder(0), holder(1)]),
            "the holders who have not voiced"
        );
        assert!(
            node.pending_for(&asks(2))
                .await
                .expect("pending_for")
                .is_empty(),
            "not listed for the holder who voiced it"
        );
    }

    let later = node.accord_history(at + 1).await.expect("read");
    assert_eq!(
        later.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![AccordEventKind::Halt, AccordEventKind::Confirmed],
        "a since after the drill leaves the drill out"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_history_lists_a_drill_a_halt_and_a_confirmation_in_order() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_history_lists_a_drill_a_halt_and_a_confirmation_in_order() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
