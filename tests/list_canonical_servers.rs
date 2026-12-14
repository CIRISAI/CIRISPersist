//! v62.12.0 — `Engine::list_canonical_servers` answers from the serve seats of
//! the genesis bundle in force (no scan of every node key record), on both
//! backends: the answer is the seats in force that hold a stored key record,
//! stable-sorted by key, and a node key record that is not seated is not
//! listed. A postgres leg without `CIRIS_PERSIST_TEST_PG_URL` panics, so a
//! pass means it ran.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
#[cfg(feature = "postgres")]
mod fresh_pg;

use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn engine(seed: u8, dsn: &str) -> (Engine, Arc<LocalSigner>) {
    let pq_id = format!("lcs-mldsa-{seed}");
    let pq = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
        &[seed.wrapping_add(100); 32],
        &pq_id,
    )
    .expect("ml-dsa seed");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("lcs-{seed}"),
        Some(Arc::new(pq) as Arc<dyn ciris_keyring::PqcSigner>),
        Some(pq_id),
    ));
    let eng = Engine::with_signer(signer.clone(), dsn)
        .await
        .expect("engine");
    (eng, signer)
}

async fn body(dsn: &str) {
    let (eng, signer) = engine(0x41, dsn).await;
    // A node whose key record is stored and which no bundle seats.
    eng.register_self_federation_key("node", None, None)
        .await
        .expect("register");
    let own = signer.federation_id().await;
    let dir = eng.federation_directory();
    let stored =
        ciris_persist::federation::FederationDirectory::lookup_public_key(dir.as_ref(), &own)
            .await
            .expect("lookup")
            .expect("the node's record is stored");
    assert_eq!(stored.key_id, own);

    // The baked genesis seats a node by its bundle rows; the node's key
    // record is stored by the node itself, as on a host: put the seat's
    // record through the door.
    let seat_record = std::fs::read(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/genesis/humanity-accord-v1/package/seat-record-0.cose"),
    )
    .expect("seat record");
    let seat_key = ciris_persist::ask::rows::decode_statement(&seat_record)
        .expect("decodes")
        .sub;
    let _ = eng.put_edition2_statement(&seat_record, None).await;

    // The seats in force, each with its stored record.
    let seats = ciris_persist::ask::root::in_force(dir.as_ref(), None, None)
        .await
        .expect("the root lane")
        .seats;
    let mut want: Vec<String> = Vec::new();
    for s in &seats {
        let have =
            ciris_persist::federation::FederationDirectory::lookup_public_key(dir.as_ref(), &s.key)
                .await
                .expect("lookup");
        if have.is_some() {
            want.push(s.key.clone());
        }
    }
    want.sort();
    assert!(
        want.contains(&seat_key),
        "the seat's key record is stored: {want:?}"
    );

    let got: Vec<String> = eng
        .list_canonical_servers()
        .await
        .expect("list")
        .into_iter()
        .map(|r| r.key_id)
        .collect();
    assert_eq!(got, want, "the answer is the seats in force");
    assert!(
        !got.contains(&own),
        "a node key record that is not seated is not listed"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_canonical_servers_are_the_seats_in_force() {
    body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_canonical_servers_are_the_seats_in_force() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        panic!("CIRIS_PERSIST_TEST_PG_URL unset, the postgres leg did not run");
    };
    body(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
