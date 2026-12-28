//! What a backend answers for fold records and for the read model of keys and their revocations: the claims of
//! `design/ceg-store/step2/KEYS.md` that were run (CIRISPersist#1389).
//!
//! The second backend has to give the same answers. Everything here is made up: no key, no signature and no row is
//! a real one, because the functions under test read none of them.
#![cfg(feature = "sqlite")]

use chrono::{DateTime, TimeZone, Utc};
use ciris_persist::federation::edition2::fold::{FoldRecord, HeldReason};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::projection::{
    slim_key_envelope, KeyProjection, ProjectionSet, RevocationProjection,
};
use ciris_persist::federation::{Error, FederationDirectory};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::identity_ref;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

type Dir = dyn FederationDirectory;

async fn open(address: &str) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ceg-keys".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, address).await.expect("open")
}

fn at(s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, s).unwrap()
}

fn id(n: u8) -> String {
    identity_ref(&[n; 32])
}

/// The projection of key `n`, whose record `signer` signed.
fn key(n: u8, signer: u8) -> KeyProjection {
    KeyProjection {
        key_id: id(n),
        pubkey_ed25519_base64: "A".repeat(44),
        pubkey_ml_dsa_65_base64: "B".repeat(2604),
        identity_type: "agent,user".into(),
        valid_from: at(0),
        valid_until: None,
        registration_envelope: serde_json::json!({ "payload": "not kept" }),
        original_content_hash: "cd".repeat(32),
        scrub_signature_classical: "not kept".into(),
        scrub_key_id: id(signer),
        scrub_timestamp: at(1),
        persist_row_hash: hex::encode([n; 32]),
        attestation_evidence: serde_json::Value::Null,
        record_row_id: [n; 32],
        kid: [n; 32],
    }
}

/// Revocation `n` of the key with the digest `subject`, signed by key `by`.
fn revocation(n: u8, subject: u8, by: u8, effective: DateTime<Utc>) -> RevocationProjection {
    RevocationProjection {
        revocation_id: hex::encode([n; 32]),
        revoked_key_id: id(subject),
        revoking_key_id: id(by),
        reason: (n % 2 == 0).then(|| format!("reason {n}")),
        revoked_at: at(2),
        effective_at: effective,
        revoked_after: None,
        revocation_envelope: serde_json::json!({ "z": n, "a": [1, 2.5, null] }),
        original_content_hash: "ab".repeat(32),
        scrub_signature_classical: format!("signature {n}"),
        scrub_key_id: id(by),
        scrub_timestamp: at(3),
        persist_row_hash: hex::encode([n; 32]),
        revoked_key_sha256_ed25519_raw: digest(subject),
    }
}

fn digest(subject: u8) -> String {
    hex::encode([subject; 32])
}

async fn write(
    d: &Dir,
    keys: Vec<KeyProjection>,
    revocations: Vec<RevocationProjection>,
) -> Result<(), Error> {
    d.upsert_edition2_key_projection(&ProjectionSet { keys, revocations })
        .await
}

fn refused(r: Result<(), Error>) -> String {
    match r {
        Err(Error::Backend(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

/// The revocations of a subject, by number, in the order they are given in.
async fn revoked(d: &Dir, subject: u8) -> Vec<u8> {
    let all = d.revocations_for_subject(&digest(subject)).await.unwrap();
    all.iter()
        .map(|r| hex::decode(&r.revocation_id).unwrap()[0])
        .collect()
}

async fn keys_go_in_and_come_back(d: &Dir) {
    assert!(d.lookup_public_key(&id(1)).await.unwrap().is_none());
    assert!(d.lookup_public_key("").await.unwrap().is_none());
    write(d, vec![key(1, 1)], vec![]).await.unwrap();
    let k = d.lookup_public_key(&id(1)).await.unwrap().unwrap();
    let said = serde_json::to_value(&k).unwrap();
    assert_eq!((k.key_id, k.identity_ref), (id(1), id(1)));
    assert_eq!(
        (k.algorithm.as_str(), k.identity_type.as_str()),
        ("hybrid", "agent,user")
    );
    assert_eq!(k.registration_envelope, slim_key_envelope(&[1; 32]));
    assert_eq!(
        (k.scrub_signature_classical.as_str(), k.scrub_signature_pqc),
        ("", None)
    );
    assert_eq!((k.valid_from, k.valid_until), (at(0), None));
    assert_eq!(
        (k.scrub_timestamp, k.pqc_completed_at),
        (at(1), Some(at(1)))
    );
    assert_eq!((k.attestation_evidence, k.consent_role), (None, None));
    assert!(k.capability_roles.is_empty() && k.additional_scrubs.is_empty());

    // the same again changes nothing, another record of the same key does
    write(d, vec![key(1, 1)], vec![]).await.unwrap();
    let again = d.lookup_public_key(&id(1)).await.unwrap().unwrap();
    assert_eq!(serde_json::to_value(&again).unwrap(), said);
    let mut later = key(1, 1);
    later.valid_until = Some(at(9));
    later.attestation_evidence = serde_json::json!({ "hardware_class": "h" });
    later.record_row_id = [9; 32];
    write(d, vec![later], vec![]).await.unwrap();
    let k = d.lookup_public_key(&id(1)).await.unwrap().unwrap();
    assert_eq!(k.valid_until, Some(at(9)));
    assert_eq!(k.attestation_evidence.unwrap()["hardware_class"], "h");
    assert_eq!(k.registration_envelope, slim_key_envelope(&[9; 32]));
}

/// A key's signer has to be there at the end of the write, a revocation's signer when it is written.
async fn a_signer_has_to_be_held(d: &Dir) {
    let why = refused(write(d, vec![key(20, 20), key(21, 99)], vec![]).await);
    assert_eq!(why, "edition-2 projection: FOREIGN KEY constraint failed");
    assert!(
        d.lookup_public_key(&id(20)).await.unwrap().is_none(),
        "all or none"
    );
    // the signer may come later in the same write
    write(d, vec![key(21, 22), key(22, 22)], vec![])
        .await
        .unwrap();

    let orphan = revocation(30, 21, 99, at(5));
    let why = refused(write(d, vec![key(23, 23)], vec![orphan]).await);
    assert_eq!(
        why,
        "edition-2 revocation projection: FOREIGN KEY constraint failed"
    );
    assert!(d.lookup_public_key(&id(23)).await.unwrap().is_none());
    // the revoked key itself need not be there
    write(d, vec![], vec![revocation(31, 98, 22, at(5))])
        .await
        .unwrap();
    assert_eq!(revoked(d, 98).await, [31]);
    // one that is held is not looked at again, whatever it says now
    let mut other = revocation(31, 97, 99, at(6));
    other.reason = Some("another".into());
    write(d, vec![], vec![other]).await.unwrap();
    let held = d.revocations_for_subject(&digest(98)).await.unwrap();
    assert_eq!((held.len(), &held[0].reason), (1, &None));
    assert!(revoked(d, 97).await.is_empty());
}

async fn what_is_no_hash_is_refused(d: &Dir) {
    let mut k = key(40, 40);
    k.original_content_hash = "no hex".into();
    assert!(refused(write(d, vec![k], vec![]).await).starts_with("original_content_hash hex: "));
    write(d, vec![key(40, 40)], vec![]).await.unwrap();
    for wrong in ["AB".repeat(32), "ab".repeat(31), "zz".repeat(32)] {
        let mut r = revocation(41, 40, 40, at(5));
        r.revoked_key_sha256_ed25519_raw = wrong;
        let why = refused(write(d, vec![], vec![r]).await);
        assert!(
            why.starts_with("edition-2 revocation projection: CHECK constraint failed"),
            "{why}"
        );
    }
}

/// The latest effect first. Of those with the same instant: `ties`.
async fn revocations_come_in_order(d: &Dir, ties: &[u8]) {
    write(d, vec![key(50, 50)], vec![]).await.unwrap();
    for (n, s) in [(56, 5), (53, 7), (55, 5), (57, 5), (54, 1)] {
        write(d, vec![], vec![revocation(n, 50, 50, at(s))])
            .await
            .unwrap();
    }
    let got = revoked(d, 50).await;
    println!("ties: {got:?}");
    assert_eq!((got[0], got[4]), (53, 54));
    assert_eq!(&got[1..4], ties);
    let all = d.revocations_for_subject(&digest(50)).await.unwrap();
    let r = &all[4];
    assert_eq!(r.reason.as_deref(), Some("reason 54"));
    assert_eq!(
        r.revocation_envelope,
        revocation(54, 50, 50, at(1)).revocation_envelope
    );
    assert_eq!((r.revoked_after, r.pqc_completed_at), (None, None));
    assert_eq!(
        (r.observed_region.as_str(), r.scrub_timestamp),
        ("us", at(3))
    );
    assert_eq!(r.scrub_signature_classical, "signature 54");
}

/// A year of five digits is written in a form that is not read again. The answer is then the time of the read.
async fn a_year_of_five_digits_reads_as_now(d: &Dir) {
    let far = Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap();
    let mut k = key(60, 60);
    k.valid_until = Some(far);
    let before = Utc::now();
    write(d, vec![k], vec![]).await.unwrap();
    let k = d.lookup_public_key(&id(60)).await.unwrap().unwrap();
    let said = k.valid_until.unwrap();
    assert!(before <= said && said <= Utc::now(), "{said}");
    // and such an instant sorts below every usual one
    for (n, t) in [(61, far), (62, at(5))] {
        write(d, vec![], vec![revocation(n, 60, 60, t)])
            .await
            .unwrap();
    }
    assert_eq!(revoked(d, 60).await, [62, 61]);
}

fn fold(n: u8, held: Option<(&str, &str)>) -> FoldRecord {
    FoldRecord {
        row_id: RowId([n; 32]),
        family: "family:v1".into(),
        tier: "federation".into(),
        replicated: n % 2 == 1,
        plane: "typed_final".into(),
        slot: format!("slot {n}"),
        held: held.map(|(r, w)| (r.into(), w.into())),
        reads: [format!("row:{n}")].into(),
    }
}

async fn numbers(d: &Dir, after: Option<u8>, limit: u32) -> Vec<u8> {
    let after = after.map(|n| RowId([n; 32]));
    let page = d.fold_held_page(after.as_ref(), limit).await.unwrap();
    page.iter().map(|h| h.row_id.0[0]).collect()
}

async fn fold_records(d: &Dir) {
    let one = RowId([1; 32]);
    assert_eq!(d.fold_held(&one).await.unwrap(), None);
    assert_eq!(d.fold_state(&one).await.unwrap(), None);
    assert!(numbers(d, None, 9).await.is_empty());

    let before = Utc::now().timestamp_micros();
    d.put_fold_record(&fold(1, Some(("count_short", "two of three"))))
        .await
        .unwrap();
    let h = d.fold_held(&one).await.unwrap().unwrap();
    assert!((before..=Utc::now().timestamp_micros()).contains(&h.since_us));
    let want = HeldReason {
        row_id: one,
        family: "family:v1".into(),
        tier: "federation".into(),
        replicated: true,
        plane: "typed_final".into(),
        reason: "count_short".into(),
        detail: "two of three".into(),
        since_us: h.since_us,
    };
    assert_eq!(h, want);
    let s = d.fold_state(&one).await.unwrap().unwrap();
    assert_eq!(
        (s.slot.as_str(), s.replicated, s.held),
        ("slot 1", true, Some(want))
    );

    // the same reason keeps the time and takes the new words; another reason begins anew; a conclusion ends it
    let wait = || tokio::time::sleep(std::time::Duration::from_millis(2));
    wait().await;
    d.put_fold_record(&fold(1, Some(("count_short", "one of three"))))
        .await
        .unwrap();
    let same = d.fold_held(&one).await.unwrap().unwrap();
    assert_eq!(
        (same.since_us, same.detail.as_str()),
        (h.since_us, "one of three")
    );
    d.put_fold_record(&fold(1, Some(("link_unheld", ""))))
        .await
        .unwrap();
    let other = d.fold_held(&one).await.unwrap().unwrap();
    assert!(other.since_us > h.since_us && other.detail.is_empty());
    d.put_fold_record(&fold(1, None)).await.unwrap();
    assert_eq!(d.fold_held(&one).await.unwrap(), None);
    let s = d.fold_state(&one).await.unwrap().unwrap();
    assert_eq!((s.family.as_str(), s.held), ("family:v1", None));
    wait().await;
    d.put_fold_record(&fold(1, Some(("link_unheld", "again"))))
        .await
        .unwrap();
    assert!(d.fold_held(&one).await.unwrap().unwrap().since_us > other.since_us);

    // pages: by the row's id, `after` left out and not asked to be there, what is concluded left out
    for n in [9, 3, 5, 7] {
        let held = (n != 5).then_some(("count_short", "x"));
        d.put_fold_record(&fold(n, held)).await.unwrap();
    }
    assert_eq!(numbers(d, None, 100).await, [1, 3, 7, 9]);
    assert_eq!(numbers(d, None, u32::MAX).await, [1, 3, 7, 9]);
    assert_eq!(numbers(d, None, 3).await, [1, 3, 7]);
    assert_eq!(numbers(d, Some(3), 1).await, [7]);
    assert_eq!(numbers(d, Some(4), 100).await, [7, 9]);
    assert_eq!(numbers(d, Some(9), 100).await, [0u8; 0]);
    assert_eq!(numbers(d, None, 0).await, [0u8; 0]);
}

/// Everything on one store. `ties` is the order of revocations with one instant.
async fn all(address: &str, ties: &[u8]) {
    let engine = open(address).await;
    let d = engine.federation_directory();
    let d: &Dir = d.as_ref();
    keys_go_in_and_come_back(d).await;
    a_signer_has_to_be_held(d).await;
    what_is_no_hash_is_refused(d).await;
    revocations_come_in_order(d, ties).await;
    a_year_of_five_digits_reads_as_now(d).await;
    fold_records(d).await;
}

#[tokio::test]
async fn the_answers_of_sqlite() {
    all("sqlite::memory:", &[56, 55, 57]).await;
}
