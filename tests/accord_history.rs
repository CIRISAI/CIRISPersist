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
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, FAMILY_KEY_ID};
use ciris_persist::federation::edition2::halt::{
    lifecycle_draft, put_accord_row, LifecycleKind, LifecycleTerms, FAMILY_CONSTITUTIONAL,
    FAMILY_DRILL,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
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

/// Holder `i`'s voice of a lifecycle row of `target`: drafted here, signed with
/// the holder's key alone, as a device without a store does.
fn lifecycle(kind: LifecycleKind, i: usize, target: &[u8; 32], nonce: u8, at: u64) -> Vec<u8> {
    let s = bundle_v2();
    let d = lifecycle_draft(
        &LifecycleTerms {
            kind,
            accord_root: FAMILY_KEY_ID.into(),
            halt: *target,
            head: s.object_id,
            invocation_id: "history-lifecycle".into(),
            nonce: [nonce; 32],
            asserted_at_ms: at,
            valid_until_ms: at + HOUR_MS,
        },
        &s.holder_identity_ref(i),
        &kid_of(i),
    )
    .expect("draft");
    d.assemble(s.holder_key(i).sign(&d.sig_structure).expect("sign"))
}

/// The thumbprint of holder `i`'s key.
fn kid_of(i: usize) -> [u8; 32] {
    ciris_verify_core::edition2::thumbprint(bundle_v2().holder_key(i).public_key())
}

/// Holder `i`'s voice over the payload another holder signed.
fn voice_of(statement: &[u8], i: usize) -> Vec<u8> {
    let s = bundle_v2();
    let pen = Pen {
        kid: kid_of(i),
        iss: s.holder_identity_ref(i).to_string(),
    };
    let d = further_voice(statement, &pen).expect("a further voice");
    d.assemble(s.holder_key(i).sign(&d.sig_structure).expect("sign"))
}

/// v63.6.0 (CIRISPersist#1377, CIRISServer#1049): a confirmation with ONE voice
/// is in the set a node hands on. Another node keeps it, lists it for a holder
/// who has not signed, and that holder's voice given THERE completes it on both.
async fn travels(node: &Engine, dsn_peer: &str, confirm: &[u8], halt_row: &RowId) {
    use ciris_persist::ask::accord::accord_set;
    use ciris_persist::federation::edition2::halt::halt_in_force;
    use std::collections::BTreeSet;
    let peer = Engine::with_signer_test_genesis(signer(0xD4), dsn_peer)
        .await
        .expect("the other node");
    let (here, there) = (node.federation_directory(), peer.federation_directory());
    let set = accord_set(here.as_ref(), 1_000, 8 << 20)
        .await
        .expect("set");
    assert!(!set.truncated, "{:?}", set.not_included);
    let row = RowId::of_statement(confirm).expect("row");
    assert!(
        set.items.iter().any(|i| i.row == Some(row)),
        "the short confirmation is in the set"
    );
    let ours: Vec<_> = set
        .items
        .iter()
        .filter(|i| i.row.is_some())
        .filter(|i| ciris_persist::ask::accord::AccordKind::AccordRow == i.kind)
        .collect();
    for i in &ours {
        put_accord_row(there.as_ref(), &i.bytes)
            .await
            .expect("the other node keeps the row");
    }
    let s = bundle_v2();
    let who = BTreeSet::from([s.holder_identity_ref(0).to_string()]);
    let waiting = peer.pending_for(&who).await.expect("pending");
    assert_eq!(waiting.len(), 1, "listed there for the holder: {waiting:?}");
    assert_eq!(waiting[0].row, row);

    let confirmed = |e: &Engine| {
        let dir = e.federation_directory();
        async move {
            let h = halt_in_force(dir.as_ref(), FAMILY_KEY_ID, chrono::Utc::now())
                .await
                .expect("halt")
                .expect("in force");
            (h.halt_row, h.confirmed)
        }
    };
    assert_eq!(
        confirmed(&peer).await,
        (Some(*halt_row), false),
        "held there"
    );
    // The same payload, another holder: a second voice of one row.
    let second = voice_of(confirm, 0);
    assert_eq!(RowId::of_statement(&second), Some(row));
    for dir in [&there, &here] {
        put_accord_row(dir.as_ref(), &second)
            .await
            .expect("the second voice");
    }
    for (what, e) in [("there", &peer), ("here", node)] {
        assert!(
            e.pending_for(&who).await.expect("pending").is_empty(),
            "{what}: nothing waits any more"
        );
        assert_eq!(confirmed(e).await, (Some(*halt_row), true), "{what}");
    }

    // The end of the halt, the same way: one voice ends nothing, two do.
    let end = lifecycle(LifecycleKind::Active, 1, &halt_row.0, 0x64, now_ms());
    let both = voice_of(&end, 2);
    for (what, dir) in [("there", &there), ("here", &here)] {
        put_accord_row(dir.as_ref(), &end).await.expect("one voice");
        let halt = || halt_in_force(dir.as_ref(), FAMILY_KEY_ID, chrono::Utc::now());
        assert!(halt().await.expect("halt").is_some(), "{what}: it stands");
        put_accord_row(dir.as_ref(), &both).await.expect("two");
        assert!(halt().await.expect("halt").is_none(), "{what}: it ended");
    }
}

async fn world(dsn: &str, dsn_peer: &str) {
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
    let confirm = lifecycle(LifecycleKind::Confirmed, 2, &halt_row.0, 0x63, at + 20);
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

    travels(&node, dsn_peer, &confirm, &halt_row).await;

    let later = node.accord_history(at + 1).await.expect("read");
    assert_eq!(
        later.iter().map(|e| e.kind).collect::<Vec<_>>(),
        vec![
            AccordEventKind::Halt,
            AccordEventKind::Confirmed,
            AccordEventKind::Resume
        ],
        "a since after the drill leaves the drill out"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_history_lists_a_drill_a_halt_and_a_confirmation_in_order() {
    world("sqlite::memory:", "sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_history_lists_a_drill_a_halt_and_a_confirmation_in_order() {
    let (Some((dsn, base, name)), Some((dsn2, _, name2))) =
        (fresh_pg::fresh_pg().await, fresh_pg::fresh_pg().await)
    else {
        return;
    };
    world(&dsn, &dsn2).await;
    fresh_pg::drop_pg(&base, &name).await;
    fresh_pg::drop_pg(&base, &name2).await;
}
