//! **I2874–I2875** (I2876, the earlier-form recovery at the family doors, is
//! not restored: it is no halt door) (v62.0.0, JSON-cut slice F; CC 4.2.6, CC 4.2.1.1): an
//! accord holder's recovery in edition 2, and the halt it voids, on sqlite
//! and postgres.
//!
//! In edition 2 a holder's recovery is a later genesis bundle carrying the
//! holder's ONE recovery voice, judged by Verify's bundle reader against the
//! recovery commitment the genesis pre-committed for that holder (I2339). It
//! is not an m-of-n act: the pre-commitment is the safeguard.
//!
//! - I2874: the recovery bundle is placed through the import door
//!   (`put_genesis_bundle`), it is the head, and the holder is still seated
//!   (by identity-ref) on a new key.
//! - I2875: a constitutional halt signed by the holder's OLD key, offered
//!   after the recovery, is not admitted: the bundle in force no longer
//!   seats that key, so it WAITS by name (`federation_attester_key_unknown`,
//!   CC 4.2.1.1), and no halt latches. The same holder's halt under its new
//!   key latches (the control). An old-key halt that latched here would be a
//!   hole, not a reading.
//! - I3957 (v63.9.0; C601, CC 2.6.1.11): the same of an ordinary bundle that
//!   moves a holder's key: under the new key the holder stops the agents and
//!   counts for a confirmation, one voice; under the old one neither.

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;

use super::fixture_genesis::{
    bundle_v2, install_ceremony_v2, install_v2, recover_v2, DAY_MS, FAMILY_KEY_ID, HOLDER_SEEDS,
};
use super::genesis::genesis_in_force;
use super::halt::{put_invocation, FAMILY_CONSTITUTIONAL};
use super::halt_fixture::map;
use crate::federation::{Error, FederationDirectory};

/// A constitutional halt of the accord by `holder` (its identity-ref, the
/// statement's `iss` and `author`), signed by `k`.
fn halt(
    k: &ciris_crypto::composite::CompositeSigningKey,
    holder: &str,
    id: &str,
    nonce: u8,
    at: u64,
) -> Vec<u8> {
    let m = map(vec![
        ("accord_root", Value::Text(FAMILY_KEY_ID.into())),
        ("asserted_at", Value::Uint(at)),
        ("author", Value::Text(holder.into())),
        ("invocation_id", Value::Text(id.into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("valid_until", Value::Uint(at + DAY_MS)),
    ]);
    sign_row_statement(
        k,
        holder,
        FAMILY_KEY_ID,
        "scores",
        FAMILY_CONSTITUTIONAL,
        &m,
        vec![],
    )
    .unwrap()
}

pub(crate) async fn body(d: &dyn FederationDirectory) {
    let first = bundle_v2();
    install_v2(d).await.expect("the genesis is installed");
    let holder = first.holder_identity_ref(0).to_owned();
    let old_key = first.holder_key(0);

    // I2874 — the holder's ONE recovery voice, as a later bundle.
    let r = recover_v2(first, HOLDER_SEEDS[0]);
    assert_eq!(r.voices.len(), 1, "I2874: one recovery statement");
    install_ceremony_v2(d, &r)
        .await
        .expect("I2874: the recovery bundle is placed");
    let new_key = r.holder_key(0);
    let state = genesis_in_force(d).await.unwrap();
    assert_eq!(
        state.head.as_ref().map(|p| p.object_id),
        Some(r.object_id),
        "I2874: the recovery bundle is in force"
    );
    assert!(
        state.is_holder(&holder),
        "I2874: the holder keeps its seat (its identity-ref) across the recovery"
    );
    assert_ne!(
        ciris_verify_core::edition2::thumbprint(new_key.public_key()),
        ciris_verify_core::edition2::thumbprint(old_key.public_key()),
        "I2874: re-seated on a new key (I2875 reads which key the roster places)"
    );

    // I2875 — the old key's halt, offered after the recovery.
    let at = r.asserted_at_ms + 1_000;
    let stale = halt(&old_key, &holder, "f0-old-key-halt", 0x61, at);
    match put_invocation(d, &stale).await {
        Ok(out) => panic!(
            "I2875: HOLE — a halt under the recovered holder's OLD key was admitted \
             (latched: {}); report it, never bless it",
            out.latched
        ),
        Err(e) => assert_eq!(
            e.kind(),
            "federation_attester_key_unknown",
            "I2875: the old key waits by name (no bundle in force seats it): {e:?}"
        ),
    }
    assert!(
        d.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_none(),
        "I2875: no halt latched under the old key"
    );
    // The control: the same holder under its new key.
    let fresh = halt(&new_key, &holder, "f0-new-key-halt", 0x62, at);
    let out = put_invocation(d, &fresh)
        .await
        .expect("I2875: the recovered holder's halt under its new key is admitted");
    assert!(out.new && out.latched, "I2875: latched under the new key");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn i2874_to_i2875_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(body(&b)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn i2874_to_i2875_postgres() {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(body(&b)).await;
}
