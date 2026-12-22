//! v63.4.0 -- **a room founded by persons whose key records came from
//! `Engine::register_self_federation_key`.**
//!
//! A key record covers the instants from its own `asserted_at` on (CC
//! 2.4.1.1). `register_self_federation_key` stamps the record at the host
//! clock, so a row its key signs for an EARLIER instant has no covering
//! record: the door holds it (`waits_on_key`, naming the key and the instant
//! not covered) until a record that covers the instant is held. A record
//! drafted at instant 0 (`key_record_draft(key, types, 0, ..)`, the shape most
//! fixtures use) covers every instant, which is why the same founding
//! concludes under one and waits under the other.
//!
//! Two persons, each registered on an engine of their own:
//! 1. a room founded at an instant after both records concludes on the
//!    founder's engine, and both are members;
//! 2. a room founded at an instant before the records is held, and the hold
//!    names the covering record it waits on.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    found_room, further_voice, FoundedRoom, Founder, Founding, GroupKind, Pen,
};
use ciris_persist::ask::seats::{group_id32, room_member, Member, Reader};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::edition2::verdict::{row_state, RowState};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// A person on an engine of their own, registered as the engine registers
/// itself.
struct Person {
    engine: Engine,
    pen: Pen,
    /// The record `register_self_federation_key` signed.
    record: Vec<u8>,
    /// Its `asserted_at`, POSIX ms.
    record_at: u64,
}

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "registered-persons").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("registered-persons-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("registered-persons".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    engine
        .register_self_federation_key("user", None, None)
        .await
        .expect("register");
    let dir = engine.federation_directory();
    let rec = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), "key:record", &iss)
        .await
        .expect("a read");
    assert_eq!(rec.len(), 1, "one key record");
    let record = dir
        .edition2_voices(&rec[0])
        .await
        .expect("voices")
        .into_iter()
        .next()
        .expect("the record's statement");
    let Value::Tag(18, inner) = cde::decode(&record).expect("cbor") else {
        panic!("not a statement");
    };
    let payload = cde::decode(inner.as_array().unwrap()[2].as_bytes().unwrap()).unwrap();
    let record_at = payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .expect("the record states its instant");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        record_at,
    }
}

/// A community room of `a` and `b` founded at `at`, both voices put on `a`'s
/// engine: the founding row and the room's group id.
async fn found(a: &Person, b: &Person, at: u64) -> (RowId, String) {
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce = fresh();
    let FoundedRoom { draft, group, .. } = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "registered persons",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: at,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a.engine.sign_draft(&draft).await.expect("a signs");
    let fb = b
        .engine
        .sign_draft(&further_voice(&fa, &b.pen).expect("b's voice"))
        .await
        .expect("b signs");
    let row = RowId::of_statement(&fa).expect("a row id");
    for st in [&fa, &fb] {
        // A statement the door holds is kept and answered as a wait: what
        // the founding concludes is read below, from the row's state.
        let put = a.engine.put_edition2_statement(st, None).await;
        eprintln!("founding voice at {at}: {put:?}");
    }
    (row, group)
}

async fn membership(a: &Person, group: &str, who: &Person) -> Member {
    let dir = a.engine.federation_directory();
    let gid = group_id32(group).expect("a group id");
    room_member(dir.as_ref(), &gid, who.pen.kid, Reader::Everyone)
        .await
        .expect("room_member")
}

async fn world(dsn: &str) {
    let a = person(dsn).await;
    let b = person("sqlite::memory:").await;
    a.engine
        .put_edition2_statement(&b.record, None)
        .await
        .expect("b's record is held at a");
    let dir = a.engine.federation_directory();
    let (first, last) = (a.record_at.min(b.record_at), a.record_at.max(b.record_at));

    // 1. Founded after both records: it concludes on the founder's own
    // engine, and both persons are members.
    let (row, group) = found(&a, &b, last + 1).await;
    let state = row_state(dir.as_ref(), &row).await.expect("row_state");
    assert_eq!(
        state,
        RowState::Concluded,
        "a founding after its founders' records concludes"
    );
    for p in [&a, &b] {
        let m = membership(&a, &group, p).await;
        assert!(
            matches!(m, Member::Member { .. }),
            "a registered person is a member of the room it founded: {m:?}"
        );
    }

    // 2. Founded BEFORE the records: no held record of a founder's key covers
    // the founding's instant, so the door holds it and names what it waits on.
    let early = first - 1_000;
    let (row, group) = found(&a, &b, early).await;
    let state = row_state(dir.as_ref(), &row).await.expect("row_state");
    let held = state
        .held()
        .unwrap_or_else(|| panic!("a founding before its founders' records is held: {state:?}"));
    assert_eq!(held.reason, "waits_on_key", "{held:?}");
    assert!(
        held.detail.contains("CoveringRecord") && held.detail.contains(&early.to_string()),
        "the hold names the covering record and the instant not covered: {held:?}"
    );
    for p in [&a, &b] {
        let m = membership(&a, &group, p).await;
        assert!(
            !matches!(m, Member::Member { .. }),
            "a founding that concludes nothing seats no one: {m:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_registered_persons_found_a_room_after_their_records() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_registered_persons_found_a_room_after_their_records() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
