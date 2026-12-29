//! **I3083 + I3084** (restored from the v62 delete lane's
//! `standing_invariants`; CC rc20 3.4.7, CC 4.2.1.1) — **a halt signer is
//! conferred by the bundle in force, never declared.** A key whose own
//! `key:record` states `accord_holder` is not a halt signer: its halt waits
//! (no bundle held seats its key), and nothing latches. A
//! holder the bundle in force places IS a halt signer: its halt latches.
//! Sqlite and postgres. Not restored: I3080-I3082 (the reserved-prefix and
//! accord-dimension holds, now `ask::admit`'s) and I3085 (persist's
//! `accord_standing_in` predicate, replaced by the bundle in force).

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{cose_key, sign_row_statement};

use super::fixture_genesis::{bundle_v2, install_v2};
use super::halt::{put_invocation, FAMILY_CONSTITUTIONAL};
use super::halt_fixture::{iref, key, map};
use super::ingest::{put_statement, INGEST_TIER};
use crate::federation::FederationDirectory;

const ACCORD: &str = "humanity-accord";

/// A self-signed `key:record` of `k` stating `accord_holder`, at federation.
fn key_record(k: &CompositeSigningKey, at: u64) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let m = map(vec![
        ("key", cose_key(k.public_key())),
        ("identity_type", Value::Array(vec![t("accord_holder")])),
        ("asserted_at", Value::Uint(at)),
        ("author", t(&iref(k))),
        ("cohort_scope", t("federation")),
    ]);
    sign_row_statement(k, &iref(k), &iref(k), "scores", "key:record", &m, vec![]).unwrap()
}

/// A constitutional halt by `k`.
fn halt(k: &CompositeSigningKey, id: &str, nonce: u8, at: u64, until: u64) -> Vec<u8> {
    let m = map(vec![
        ("accord_root", Value::Text(ACCORD.into())),
        ("asserted_at", Value::Uint(at)),
        ("author", Value::Text(iref(k))),
        ("invocation_id", Value::Text(id.into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("valid_until", Value::Uint(until)),
    ]);
    sign_row_statement(
        k,
        &iref(k),
        ACCORD,
        "scores",
        FAMILY_CONSTITUTIONAL,
        &m,
        vec![],
    )
    .unwrap()
}

/// **I3083 + I3084**: the halt door judges the signer against the bundle in force,
/// never its label.
async fn halt_signer_body(d: &dyn FederationDirectory) {
    let ceremony = bundle_v2();
    install_v2(d).await.expect("the genesis is installed");
    let holder = ceremony.holder_key(0);
    let pretender = key(84);
    put_statement(d, &key_record(&pretender, 0), None, INGEST_TIER)
        .await
        .expect("I3083: its record is live");
    let projected = d
        .lookup_public_key(&iref(&pretender))
        .await
        .unwrap()
        .expect("I3083: the pretender is projected");
    assert!(
        projected.claims_role(crate::federation::types::identity_type::ACCORD_HOLDER),
        "I3083: the pretender states accord_holder ({})",
        projected.identity_type
    );
    let e = put_invocation(
        d,
        &halt(&pretender, "p4-pretend", 0x41, 2_000_000, 3_000_000),
    )
    .await
    .expect_err("I3083: a self-declared accord holder is not a halt signer");
    assert_eq!(
        e.kind(),
        "federation_attester_key_unknown",
        "I3083: a key the bundle does not place waits; it is never admitted"
    );
    assert!(
        d.get_active_halt(ACCORD).await.unwrap().is_none(),
        "I3083: no halt latched"
    );
    // I3084: the placed holder's halt latches.
    let out = put_invocation(d, &halt(&holder, "p4-holder", 0x42, 2_000_000, 3_000_000))
        .await
        .expect("I3084: the placed holder's halt is admitted");
    assert!(out.new && out.latched, "I3084: latched");
    let active = d
        .get_active_halt(ACCORD)
        .await
        .unwrap()
        .expect("I3084: the active halt");
    assert_eq!(
        active.active_halt_id,
        hex::encode(out.invocation.row_id()),
        "I3084: the holder's invocation is the active halt"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn i3083_i3084_sqlite() {
    use crate::store::Backend as _;
    let b = crate::store::sqlite::SqliteBackend::open_in_memory()
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(halt_signer_body(&b)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn i3083_i3084_postgres() {
    use crate::store::Backend as _;
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    let b = crate::store::postgres::PostgresBackend::connect(&dsn)
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    Box::pin(halt_signer_body(&b)).await;
}
