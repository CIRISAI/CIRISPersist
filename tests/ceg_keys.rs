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
        reason: n.is_multiple_of(2).then(|| format!("reason {n}")),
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
    let mut other = revocation(31, 98, 99, at(6));
    other.reason = Some("another".into());
    write(d, vec![], vec![other]).await.unwrap();
    let held = d.revocations_for_subject(&digest(98)).await.unwrap();
    assert_eq!((held.len(), &held[0].reason), (1, &None));
    assert_eq!(held[0].effective_at, at(5));
}

/// A revocation's id counts once in the whole store, whatever key it comes with.
async fn a_held_id_under_another_subject(d: &Dir) {
    write(d, vec![], vec![revocation(31, 97, 22, at(6))])
        .await
        .unwrap();
    assert!(revoked(d, 97).await.is_empty());
    // also where both come in one call
    let both = [32, 32].into_iter().zip([96, 95]);
    let both = both.map(|(n, subject)| revocation(n, subject, 22, at(6)));
    write(d, vec![], both.collect()).await.unwrap();
    assert_eq!(
        (revoked(d, 96).await, revoked(d, 95).await),
        (vec![32], vec![])
    );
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

async fn halts(d: &Dir) {
    let halt = |accord: &'static str| async move {
        let h = d.get_active_halt(accord).await.unwrap();
        h.map(|h| {
            assert_eq!(h.family_key_id, accord);
            (h.active_halt_id, h.latch_json, h.set_at)
        })
    };
    assert_eq!(halt("accord a").await, None);
    d.clear_active_halt("accord a", "one").await.unwrap();
    let before = Utc::now();
    d.set_active_halt("accord a", "one", Some(r#"{"a": 1}"#))
        .await
        .unwrap();
    let (id, latch, first) = halt("accord a").await.unwrap();
    assert_eq!(
        (id.as_str(), latch.as_deref()),
        ("one", Some(r#"{"a": 1}"#))
    );
    assert!(before <= first && first <= Utc::now());
    // the same halt keeps its time and takes the new latch, none too
    let wait = || tokio::time::sleep(std::time::Duration::from_millis(2));
    wait().await;
    d.set_active_halt("accord a", "one", None).await.unwrap();
    assert_eq!(halt("accord a").await, Some(("one".into(), None, first)));
    let why = d
        .set_active_halt("accord a", "one", Some("{"))
        .await
        .unwrap_err();
    let failed = "set_active_halt: CHECK constraint failed";
    assert!(why.to_string().contains(failed), "{why}");
    assert_eq!(halt("accord a").await, Some(("one".into(), None, first)));
    // another halt takes its place, and only that one can be cleared
    d.set_active_halt("accord a", "two", None).await.unwrap();
    let (id, _, second) = halt("accord a").await.unwrap();
    assert!(id == "two" && second > first);
    d.clear_active_halt("accord a", "one").await.unwrap();
    d.clear_active_halt("accord b", "two").await.unwrap();
    assert!(halt("accord a").await.is_some());
    assert_eq!(halt("accord b").await, None);
    d.clear_active_halt("accord a", "two").await.unwrap();
    assert_eq!(halt("accord a").await, None);
    d.set_active_halt("accord c", "three", Some("3"))
        .await
        .unwrap();
    // a latch stays where no halt stands, and is not a halt
    let latch = |accord: &'static str| async move { d.get_halt_latch(accord).await.unwrap() };
    assert_eq!(latch("accord c").await.as_deref(), Some("3"));
    assert_eq!(latch("accord a").await, None);
    d.set_active_halt("accord d", "", Some("4")).await.unwrap();
    assert_eq!(halt("accord d").await, None);
    assert_eq!(latch("accord d").await.as_deref(), Some("4"));
    d.set_active_halt("accord d", "four", None).await.unwrap();
    assert!(halt("accord d").await.is_some());
    assert_eq!(latch("accord d").await, None);
}

async fn attestations(engine: &Engine) {
    let ask = |limit| {
        engine.list_attestations(
            ciris_persist::ceg::AttestationFilter::default(),
            None,
            limit,
            ciris_persist::scope::CallerScope::Unauthenticated,
        )
    };
    let page = ask(10_000).await.unwrap();
    assert!(page.items.is_empty() && page.next_cursor.is_none());
    for limit in [0, -1, 10_001] {
        let why = ask(limit).await.unwrap_err().to_string();
        assert!(
            why.contains(&format!("limit must be in [1, 10000], got {limit}")),
            "{why}"
        );
    }
}

/// Everything on one store. `ties` is the order of revocations with one instant.
async fn all(engine: &Engine, ties: &[u8]) {
    let d = engine.federation_directory();
    let d: &Dir = d.as_ref();
    keys_go_in_and_come_back(d).await;
    a_signer_has_to_be_held(d).await;
    a_held_id_under_another_subject(d).await;
    what_is_no_hash_is_refused(d).await;
    revocations_come_in_order(d, ties).await;
    a_year_of_five_digits_reads_as_now(d).await;
    fold_records(d).await;
    halts(d).await;
    attestations(engine).await;
    let none = d.list_settled_edition2_roster_proposals(&id(1)).await;
    assert!(none.unwrap().is_empty());
}

const TIES: &[u8] = &[56, 55, 57];

#[cfg(not(feature = "ceg-under-test"))] // the switch opens the other store here
#[tokio::test]
async fn the_answers_of_sqlite() {
    let engine = open("sqlite::memory:").await;
    all(&engine, TIES).await;
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn the_answers_of_the_ceg_store() {
    all(&open("ceg::memory:").await, TIES).await;
}

/// What the answers are made of, to compare them before and after an open.
#[cfg(feature = "ceg")]
async fn answers(engine: &Engine) -> String {
    let d = engine.federation_directory();
    let mut said = format!("{:?}", d.fold_held_page(None, 1000).await.unwrap());
    said += &format!("{:?}", d.get_active_halt("accord c").await.unwrap());
    for n in 0..=99 {
        // the key of the far year reads as the present time
        if n != 60 {
            let key = d.lookup_public_key(&id(n)).await.unwrap();
            said += &serde_json::to_string(&key).unwrap();
            let revoked = d.revocations_for_subject(&digest(n)).await.unwrap();
            said += &serde_json::to_string(&revoked).unwrap();
        }
        said += &format!("{:?}", d.fold_state(&RowId([n; 32])).await.unwrap());
    }
    said
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn the_same_after_a_close_and_an_open() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    let before = {
        let engine = open(&address).await;
        all(&engine, TIES).await;
        answers(&engine).await
    };
    assert!(
        before.contains("count_short") && before.contains("three") && before.contains("reason 54")
    );
    let engine = open(&address).await;
    assert_eq!(answers(&engine).await, before);
    // the order of revocations with one instant goes on behind those that were there
    let d = engine.federation_directory();
    write(d.as_ref(), vec![], vec![revocation(52, 50, 50, at(5))])
        .await
        .unwrap();
    assert_eq!(revoked(d.as_ref(), 50).await, [53, 56, 55, 57, 52, 54]);
}

/// The files of the store that begin so, with what is in them.
#[cfg(feature = "ceg")]
fn files(folder: &std::path::Path, beginning: &str) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(beginning)
        })
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();
    all.sort();
    all
}

/// The door projects a key at each offer of its record. What is there already must not cost a sync each time.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn what_is_there_already_is_not_written_again() {
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let engine = open(&format!("ceg://{}", store.display())).await;
    let d = engine.federation_directory();
    let again = || async {
        write(
            d.as_ref(),
            vec![key(1, 1)],
            vec![revocation(2, 1, 1, at(5))],
        )
        .await
        .unwrap();
        d.put_fold_record(&fold(3, Some(("count_short", "x"))))
            .await
            .unwrap();
        files(&store, "own")
    };
    let first = again().await;
    assert!(!first.is_empty(), "the log of facts has another name");
    assert!(first == again().await, "written again");
    write(d.as_ref(), vec![key(4, 4)], vec![]).await.unwrap();
    assert!(
        first != files(&store, "own"),
        "this looks at the wrong files"
    );
}

/// A fact whose value is damaged is no missing fact: the read fails. The next write mends it.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn a_damaged_fact_is_said_to_be_damaged_and_is_mended_by_the_next_write() {
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let address = format!("ceg://{}", store.display());
    let (row, words) = (RowId([3; 32]), "a detail found once");
    let mut marked = key(1, 1);
    marked.identity_type = "a type found once".into();
    let mut ended = revocation(2, 1, 1, at(5));
    ended.reason = Some("a reason found once".into());
    let put = |engine: Engine| {
        let (marked, ended) = (marked.clone(), ended.clone());
        async move {
            let d = engine.federation_directory();
            write(d.as_ref(), vec![marked], vec![ended]).await.unwrap();
            d.put_fold_record(&fold(3, Some(("count_short", words))))
                .await
                .unwrap();
            let latch = Some(r#""a latch found once""#);
            d.set_active_halt("accord a", "one", latch).await.unwrap();
            engine
        }
    };
    drop(put(open(&address).await).await);
    for text in [
        "a type found once",
        "a reason found once",
        "a latch found once",
        words,
    ] {
        let mut found = 0;
        for (path, mut bytes) in files(&store, "own") {
            while let Some(at) = bytes.windows(text.len()).position(|w| w == text.as_bytes()) {
                bytes[at] ^= 1;
                std::fs::write(&path, &bytes).unwrap();
                found += 1;
            }
        }
        // the record of the halts is kept twice
        let copies = if text == "a latch found once" { 2 } else { 1 };
        assert_eq!(found, copies, "{text}");
    }
    let engine = open(&address).await;
    let d = engine.federation_directory();
    let said = |e: Error| e.to_string();
    for why in [
        said(d.fold_held(&row).await.unwrap_err()),
        said(d.fold_state(&row).await.unwrap_err()),
        said(d.fold_held_page(None, 9).await.unwrap_err()),
        said(d.lookup_public_key(&id(1)).await.unwrap_err()),
        said(d.revocations_for_subject(&digest(1)).await.unwrap_err()),
    ] {
        assert!(why.contains("damaged"), "{why}");
    }
    assert_eq!(d.fold_held(&RowId([4; 32])).await.unwrap(), None);
    // a halt has to arrive, so the record of the halts gives no error: a halt stands for it (`ceg_halt_arrives.rs`)
    use ciris_persist::store::ceg::UNREADABLE_HALTS;
    assert_eq!(d.get_halt_latch("accord a").await.unwrap(), None);
    d.clear_active_halt("accord a", "one").await.unwrap();
    let stands = d.get_active_halt("accord a").await.unwrap().unwrap();
    assert_eq!(stands.active_halt_id, UNREADABLE_HALTS);
    let engine = put(engine).await;
    let d = engine.federation_directory();
    assert_eq!(d.fold_held(&row).await.unwrap().unwrap().detail, words);
    assert_eq!(numbers(d.as_ref(), None, 9).await, [3]);
    let key = d.lookup_public_key(&id(1)).await.unwrap().unwrap();
    assert_eq!(key.identity_type, "a type found once");
    assert_eq!(revoked(d.as_ref(), 1).await, [2]);
    assert!(d.get_active_halt("accord a").await.unwrap().is_some());
    assert!(d.get_halt_latch("accord a").await.unwrap().is_some());
}

/// The places in the order of serving. No read gives them yet, so this looks at the facts below every door.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn each_place_in_the_order_of_serving_is_later_than_all_before() {
    use sha2::Digest as _;
    let engine = open("ceg::memory:").await;
    let d = engine.federation_directory();
    let ciris_persist::BackendDispatch::Ceg(backend) = engine.backend() else {
        panic!("another backend")
    };
    let places = |space: &'static str, key: Vec<u8>| async move {
        let fact = backend.for_tests().fact(space, &key).await.unwrap();
        let fact: serde_json::Value = serde_json::from_slice(&fact.unwrap()).unwrap();
        let place = |name: &str| {
            fact[name]
                .as_str()
                .map(|t| t.parse::<DateTime<Utc>>().unwrap())
        };
        (place("admitted_at").unwrap(), place("mutated_at"))
    };
    let of_key = |n: u8| places("KEYS", sha2::Sha256::digest(id(n)).to_vec());
    let of_revocation = |n: u8| {
        let id = sha2::Sha256::digest(hex::encode([n; 32]));
        places("REVOCATIONS", [[1; 32], id.into()].concat())
    };
    // a clock that went back: the last place given is in the year 2200
    let last = Utc.with_ymd_and_hms(2200, 1, 1, 0, 0, 0).unwrap();
    for space in ["KEYS", "REVOCATIONS"] {
        let value = serde_json::to_vec(&last.to_rfc3339()).unwrap();
        backend
            .for_tests()
            .put_fact(space, &[0], &value)
            .await
            .unwrap();
    }
    let ended = [2, 3].map(|n| revocation(n, 1, 1, at(5)));
    write(d.as_ref(), vec![key(1, 1), key(2, 2)], ended.into())
        .await
        .unwrap();
    let ((one, none), (two, _)) = (of_key(1).await, of_key(2).await);
    assert!(last < one && one < two && none.is_none(), "{one} {two}");
    let (first, second) = (of_revocation(2).await.0, of_revocation(3).await.0);
    assert!(last < first && first < second, "{first} {second}");
    // the same again keeps its place, a change gives a new one beside it
    write(d.as_ref(), vec![key(1, 1)], vec![]).await.unwrap();
    assert_eq!(of_key(1).await, (one, None));
    let mut other = key(1, 1);
    other.identity_type = "node".into();
    write(d.as_ref(), vec![other], vec![]).await.unwrap();
    let (admitted, changed) = of_key(1).await;
    assert_eq!(admitted, one);
    assert!(changed.unwrap() > two);
}

/// Facts were lost, and nobody knows which. "None" is said and counted by the name of its read, and what is there is given.
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn where_records_were_lost_each_none_is_counted() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    {
        let engine = open(&address).await;
        let d = engine.federation_directory();
        let ended = revocation(2, 1, 1, at(5));
        write(d.as_ref(), vec![key(1, 1)], vec![ended])
            .await
            .unwrap();
        d.put_fold_record(&fold(1, Some(("count_short", "x"))))
            .await
            .unwrap();
        d.set_active_halt("accord a", "one", None).await.unwrap();
        // not lost: all of these say "none"
        let none = RowId([2; 32]);
        assert_eq!(d.fold_held(&none).await.unwrap(), None);
        assert_eq!(d.fold_state(&none).await.unwrap(), None);
        assert_eq!(numbers(d.as_ref(), None, 9).await, [1]);
        assert!(d.lookup_public_key(&id(2)).await.unwrap().is_none());
        assert!(revoked(d.as_ref(), 2).await.is_empty());
        assert_eq!(d.get_active_halt("accord b").await.unwrap(), None);
    }
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&folder.path().join("store"))
        .unwrap();
    // Opened without an engine, which would ask for its own things first.
    let backend = ciris_persist::store::ceg::CegBackend::open(folder.path().join("store"))
        .await
        .unwrap();
    let d: &Dir = &backend;
    let none = RowId([2; 32]);
    let digest_1 = digest(1);
    for (function, said) in [
        ("fold_held", d.fold_held(&none).await.map(|_| ())),
        ("fold_state", d.fold_state(&none).await.map(|_| ())),
        (
            "fold_held_page",
            d.fold_held_page(None, 9).await.map(|_| ()),
        ),
        (
            "lookup_public_key",
            d.lookup_public_key(&id(2)).await.map(|_| ()),
        ),
        (
            "revocations_for_subject",
            d.revocations_for_subject(&digest_1).await.map(|_| ()),
        ),
        (
            "get_active_halt",
            d.get_active_halt("accord b").await.map(|_| ()),
        ),
        (
            "get_halt_latch",
            d.get_halt_latch("accord b").await.map(|_| ()),
        ),
    ] {
        said.expect(function);
        let given = backend.for_tests().may_have_lacked(function);
        assert_eq!(given, 1, "{function}");
    }
    assert!(d.fold_held(&RowId([1; 32])).await.unwrap().is_some());
    assert!(d.fold_state(&RowId([1; 32])).await.unwrap().is_some());
    assert!(d.lookup_public_key(&id(1)).await.unwrap().is_some());
    assert!(d.get_active_halt("accord a").await.unwrap().is_some());
    // and it can be written to
    d.put_fold_record(&fold(2, None)).await.unwrap();
    assert_eq!(d.fold_held(&none).await.unwrap(), None);
}
