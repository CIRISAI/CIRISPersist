//! The recovery-key gate reads the reader's genesis line: a key is a
//! recovery key when its own record is under the holder that the line
//! commits it for. On both backends.

use std::sync::Arc;

use super::fixture_genesis::*;
use super::recovery_signer::refuse_recovery_key_signer;
use crate::federation::edition2::emit::key_record_draft;
use crate::signing::LocalSigner;
use crate::Engine;

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x2e; 32]),
        "recovery-signer-node".to_owned(),
        None,
        None,
    ))
}

/// A statement signed by the key of `seed` (a key record of itself).
fn signed_by(seed: u8) -> Vec<u8> {
    let key = test_key(seed);
    let d = key_record_draft(key.public_key(), &["user"], 0, None, None).expect("draft");
    d.assemble(key.sign(&d.sig_structure).expect("signs"))
}

async fn refused<F>(dir: &F, seed: u8) -> bool
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    match refuse_recovery_key_signer(dir, &signed_by(seed)).await {
        Ok(()) => false,
        Err(e) => {
            e.to_string().contains("recovery_key_is_not_a_signer")
                || e.to_string().contains("recovery key")
        }
    }
}

async fn body(dsn: &str) {
    let e = Engine::with_signer_pre_genesis(signer(), dsn)
        .await
        .unwrap();
    let dir = e.federation_directory();
    let d = dir.as_ref();
    let v2 = bundle_v2();

    // A node whose anchor names a bundle it does not hold, beside a held
    // first bundle of another family: that family's recovery keys count for
    // nothing.
    super::genesis::set_test_reader_anchor(v2.object_id);
    let foreign = ceremony_v2(&CeremonySpec {
        holders: vec![4, 5, 6],
        serve_nodes: vec![13, 14],
        t0_ms: v2.spec.t0_ms,
        family_key_id: "foreign-accord".to_owned(),
    });
    install_ceremony_v2(d, &foreign).await.unwrap();
    let f1 = recover_v2(&foreign, 4);
    install_ceremony_v2(d, &f1).await.unwrap();
    assert!(
        !refused(d, 4 + RECOVERY_SEED_OFFSET).await,
        "a foreign family's recovery key counts for nothing"
    );

    // The anchored bundle, held beside it: its holder 1's recovery key is
    // committed, and its record is not held yet.
    install_v2(d).await.unwrap();
    let rk1 = 1 + RECOVERY_SEED_OFFSET;
    assert!(
        !refused(d, rk1).await,
        "a committed key whose record is not held"
    );
    assert!(
        !refused(d, 4 + RECOVERY_SEED_OFFSET).await,
        "still a foreign family's"
    );

    // The anchored holder's recovery: its recovery key's record is named by
    // the bundle, under the holder.
    let r1 = recover_v2(v2, 1);
    install_ceremony_v2(d, &r1).await.unwrap();
    assert!(refused(d, rk1).await, "the holder's own recovery key");

    // A concurrent amend over the same bundle: the reading is contested,
    // and the key is still refused.
    let amend = later_v2(v2, &[1, 2, 3], &[11, 12], &[1, 2, 3]);
    install_ceremony_v2(d, &amend).await.unwrap();
    assert!(refused(d, rk1).await, "refused after the contest");

    // Superseded and spent: refused still.
    let r2 = recover_v2(&r1, 1);
    install_ceremony_v2(d, &r2).await.unwrap();
    assert!(refused(d, rk1).await, "refused after it is superseded");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn the_recovery_line_sqlite() {
    Box::pin(body("sqlite::memory:")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn the_recovery_line_postgres() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    Box::pin(body(&dsn)).await;
}
