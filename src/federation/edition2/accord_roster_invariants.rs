//! v62.0.5 (CSD-067 §2 `accord:holders`, §3 "the holder roster") —
//! `Engine::accord_roster`: who the accord is on this node, in one read,
//! on both backends.
//!
//! - **R1**: a node booted pre-genesis answers `held: false`, empty lists and
//!   the strict majority of no holders, never an error.
//! - **R2**: over the fixture genesis, the holders' identity references, kids,
//!   recovery commitments and record ids, the seats, and the one tip's object
//!   id equal the fixture's inputs; the threshold is what `accord_threshold`
//!   answers.
//! - **R3**: a later bundle: the tip names the later bundle (and its `prev`),
//!   and the holders are ITS roster.
//! - **R4**: the PyO3 body (`accord_roster_now`, JSON) carries the same
//!   holders, with the threshold as `{m, n}`.

use std::sync::Arc;

use super::fixture_genesis::*;
use super::genesis::{accord_roster_now, AccordRoster};
use crate::signing::LocalSigner;
use crate::Engine;

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x2d; 32]),
        "accord-roster-node".to_owned(),
        None,
        None,
    ))
}

fn hex32(d: &ciris_verify_core::edition2::Digest32) -> String {
    hex::encode(d)
}

fn assert_roster_of(r: &AccordRoster, c: &TestCeremonyV2, what: &str) {
    assert!(r.held, "{what}: held");
    assert!(!r.forked, "{what}: no fork");
    assert_eq!(
        r.family_key_id.as_deref(),
        Some(c.spec.family_key_id.as_str()),
        "{what}: family"
    );
    assert_eq!(r.tips.len(), 1, "{what}: one tip");
    assert_eq!(r.tips[0].object_id, hex32(&c.object_id), "{what}: tip id");
    assert_eq!(
        r.tips[0].object_id,
        hex32(&super::genesis::bundle_object_id(&c.payload)),
        "{what}: tip id is the payload's object id"
    );
    assert_eq!(u64::from(r.tips[0].version), c.version, "{what}: version");
    assert_eq!(
        r.tips[0].asserted_at_ms, c.asserted_at_ms,
        "{what}: asserted_at"
    );
    assert_eq!(r.tips[0].prev, c.prev.as_ref().map(hex32), "{what}: prev");
    assert!(!r.tips[0].scope.is_empty(), "{what}: charter scope");
    assert_eq!(r.holders.len(), c.holders.len(), "{what}: holder count");
    for h in &c.holders {
        let got = r
            .holders
            .iter()
            .find(|g| g.identity_ref == h.identity_ref)
            .unwrap_or_else(|| panic!("{what}: holder {} listed", h.identity_ref));
        assert_eq!(got.kid, hex32(&h.kid), "{what}: kid");
        assert_eq!(
            got.recovery_commitment,
            hex32(&h.recovery_commitment),
            "{what}: recovery commitment"
        );
        assert_eq!(got.record, hex32(&h.record.row_id), "{what}: record");
        assert_eq!(got.pq_custody, "removable_offline", "{what}: pq custody");
        assert!(!got.hardware_class.is_empty(), "{what}: hardware class");
    }
    assert_eq!(r.seats.len(), c.seats.len(), "{what}: seat count");
    for s in &c.seats {
        let got = r
            .seats
            .iter()
            .find(|g| g.identity_ref == s.identity_ref)
            .unwrap_or_else(|| panic!("{what}: seat {} listed", s.identity_ref));
        assert_eq!(got.kid, hex32(&s.kid), "{what}: seat kid");
        assert_eq!(got.record, hex32(&s.record.row_id), "{what}: seat record");
        assert_eq!(
            got.binding,
            hex32(&s.binding.row_id),
            "{what}: seat binding"
        );
        assert!(got.valid_until_ms > 0, "{what}: seat valid_until");
    }
}

async fn body(dsn: &str) {
    let fresh = Engine::with_signer_pre_genesis(signer(), dsn)
        .await
        .unwrap();

    // R1 — nothing held.
    let none = fresh
        .accord_roster()
        .await
        .expect("R1: nothing held is not an error");
    assert!(!none.held, "R1");
    assert!(
        none.family_key_id.is_none()
            && none.tips.is_empty()
            && none.holders.is_empty()
            && none.seats.is_empty()
            && !none.forked,
        "R1: {none:?}"
    );
    assert_eq!(
        none.threshold,
        (crate::federation::admission::accord_threshold(0), 0),
        "R1: the strict majority of no holders"
    );

    // R2 — the fixture genesis.
    let s = bundle_v2();
    install_v2_engine(&fresh).await.unwrap();
    let r = fresh.accord_roster().await.unwrap();
    assert_roster_of(&r, s, "R2");
    let t = fresh.accord_threshold().await.unwrap();
    assert_eq!(r.threshold, (t.m, t.n), "R2: accord_threshold's answer");
    assert_eq!(r.threshold, (2, 3), "R2: three holders");

    // R4 — the PyO3 body.
    let dir = fresh.federation_directory();
    let now = accord_roster_now(dir.as_ref()).await.unwrap();
    assert_eq!(now, r, "R4: one reading either way");
    let json = serde_json::to_value(&now).unwrap();
    let refs: Vec<&str> = json["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["identity_ref"].as_str().unwrap())
        .collect();
    for h in &s.holders {
        assert!(refs.contains(&h.identity_ref.as_str()), "R4: {refs:?}");
    }

    // R3 — a later bundle: seed 3 out, seed 4 in.
    let later = later_v2(s, &[1, 2, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(dir.as_ref(), &later).await.unwrap();
    // The node acknowledged neither bundle: it reads at its anchor, the fixture
    // genesis it was made with (`genesis::reader_anchor`), so the threshold is
    // that bundle's strict majority of its three holders, and the roster names
    // the later bundle's tip.
    let read = fresh
        .accord_roster()
        .await
        .expect("R3: the threshold is read at the node's anchor");
    assert_eq!(read.threshold, (2, 3), "R3: the anchor's n");
    assert_eq!(read.tips[0].version, 2, "R3: the later bundle is the tip");
    // The pure form over the same state names the later bundle and ITS roster.
    let state = super::genesis::genesis_in_force(dir.as_ref())
        .await
        .unwrap();
    let r2 = super::genesis::accord_roster_of(&state, (0, 0));
    assert_roster_of(&r2, &later, "R3");
    assert_eq!(r2.tips[0].version, 2, "R3");
    assert_eq!(r2.tips[0].prev, Some(hex32(&s.object_id)), "R3: prev");
    let removed = s.holder_identity_ref(2);
    assert!(
        r2.holders.iter().all(|h| h.identity_ref != removed),
        "R3: the removed holder is not on the roster"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn the_accord_roster_sqlite() {
    Box::pin(body("sqlite::memory:")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn the_accord_roster_postgres() {
    let Some(dsn) = crate::test_pg::isolated_dsn() else {
        return;
    };
    Box::pin(body(&dsn)).await;
}
