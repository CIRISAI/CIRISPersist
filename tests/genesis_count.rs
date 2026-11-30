//! Does a FIRST genesis bundle count on fewer than every holder's valid voice?
//! The rule (CC 2.6.1.11): no. Each case runs on a fresh PRE-GENESIS engine
//! (except case 4/5, which say so) and prints exactly what the door did.
//! Assertions state what the RULE requires; a red test here is a fault at the
//! trust root, not a test to be bent.

#![cfg(feature = "sqlite")]

use ciris_persist::federation::edition2::genesis::Anchor;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{statement_id, Digest32};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
const ROWS: [&str; 5] = [
    "holder-record-0.cose",
    "holder-record-1.cose",
    "holder-record-2.cose",
    "seat-record-0.cose",
    "seat-binding-0.cose",
];
const VOICES: [&str; 3] = ["voice-0.cose", "voice-1.cose", "voice-2.cose"];

fn read(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn oid() -> Digest32 {
    hex::decode(BUNDLE_OID).unwrap().try_into().unwrap()
}

fn sid_of(bytes: &[u8]) -> Digest32 {
    let Value::Tag(18, inner) = cde::decode(bytes).expect("cbor") else {
        panic!("not tag 18")
    };
    let a = inner.as_array().expect("array");
    statement_id(a[0].as_bytes().unwrap(), a[2].as_bytes().unwrap())
}

/// Flip one bit INSIDE the signature field (parts[3]) of a COSE_Sign1. The
/// signature bytes are located in the raw encoding; protected and payload are
/// untouched, so the statement id (a hash of protected+payload) is unchanged.
fn tamper(bytes: &[u8]) -> Vec<u8> {
    let Value::Tag(18, inner) = cde::decode(bytes).expect("cbor") else {
        panic!("not tag 18")
    };
    let a = inner.as_array().expect("array");
    let sig = a[3].as_bytes().expect("signature bstr").to_vec();
    let pos = bytes
        .windows(sig.len())
        .position(|w| w == sig.as_slice())
        .expect("signature bytes located in the raw statement");
    let mut out = bytes.to_vec();
    out[pos + sig.len() / 2] ^= 0x01;
    println!(
        "   TAMPER: signature field is {} bytes at offset {pos}; flipped bit 0 of byte {} (middle of the signature)",
        sig.len(),
        pos + sig.len() / 2
    );
    // Still decodes, same object/statement.
    let Value::Tag(18, inner2) = cde::decode(&out).expect("tampered still decodes") else {
        panic!()
    };
    let b = inner2.as_array().unwrap();
    assert_eq!(b[0], a[0], "protected unchanged");
    assert_eq!(b[2], a[2], "payload unchanged");
    assert_ne!(b[3], a[3], "signature changed");
    assert_eq!(sid_of(&out), sid_of(bytes), "same statement id");
    out
}

async fn engine() -> Engine {
    let s = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "genesis-count".into(),
        None,
        None,
    ));
    let e = Engine::with_signer_pre_genesis(s, "sqlite::memory:")
        .await
        .expect("engine");
    let g = e.genesis_in_force().await.expect("in force");
    assert_eq!(g.held, 0, "pre-genesis engine holds no bundle");
    e
}

/// The named rows, through the statement door (as seed_genesis.rs does).
async fn put_rows(e: &Engine) {
    for f in ROWS {
        let r = e.put_edition2_statement(&read(f), None).await;
        println!(
            "   rows: {f}: {}",
            r.map(|o| format!("{o:?}"))
                .unwrap_or_else(|e| format!("ERR {e}"))
        );
    }
}

/// Offer; print the exact outcome; return (admitted, refusal tokens).
async fn offer(e: &Engine, label: &str, stmts: &[Vec<u8>]) -> (bool, String) {
    let anchor = Anchor::ObjectId(oid());
    let r = e.put_genesis_bundle(stmts, Some(&anchor)).await;
    match &r {
        Ok(a) => {
            let np = a
                .not_placed
                .iter()
                .map(|n| {
                    format!(
                        "{} waiting={} detail={:?} refused={:?}",
                        n.token, n.waiting, n.detail, n.refused
                    )
                })
                .collect::<Vec<_>>();
            let line = format!(
                "Ok placed={} not_placed={:?} unreadable={:?} in_force held={} valid={}",
                a.placed.len(),
                np,
                a.unreadable,
                a.in_force.held,
                a.in_force.valid.len()
            );
            println!("OUTCOME {label}: {line}");
            (!a.placed.is_empty(), line)
        }
        Err(err) => {
            let line = format!("Err kind={} message={err}", err.kind());
            println!("OUTCOME {label}: {line}");
            (false, line)
        }
    }
}

/// How many of the three package voice statement ids are held; plus whether
/// the held bytes equal the package's; plus the in-force summary.
async fn held(e: &Engine, label: &str, offered: &[Vec<u8>]) -> usize {
    let dir = e.federation_directory();
    let mut n = 0;
    for (i, f) in VOICES.iter().enumerate() {
        let orig = read(f);
        let got = dir.edition2_statement(&sid_of(&orig)).await;
        let state = match &got {
            Ok(Some(b)) if *b == orig => {
                n += 1;
                "held, byte-identical to the package"
            }
            Ok(Some(b)) if offered.iter().any(|o| o == b) => {
                n += 1;
                "held, BUT NOT the package bytes (the offered/tampered one)"
            }
            Ok(Some(_)) => {
                n += 1;
                "held, other bytes"
            }
            Ok(None) => "not held",
            Err(_) => "read error",
        };
        println!("   HELD {label}: voice-{i}: {state}");
    }
    let g = e.genesis_in_force().await.expect("in force");
    println!(
        "   HELD {label}: voices held = {n}; genesis_in_force held={} valid={} head={:?}",
        g.held,
        g.valid.len(),
        g.head.as_ref().map(|h| hex::encode(h.object_id))
    );
    n
}

/// CC 2.6.1.11: a count not yet met concludes nothing, and the bundle is
/// held. Assert exactly the voices at `idx` are held, byte-identical to the
/// package (the valid ones offered), the others not held at all (a tampered
/// statement shares its statement id with the genuine one, so "not held"
/// means neither form is stored), and the bundle is NOT in force.
async fn assert_short_hold(e: &Engine, idx: &[usize]) {
    let dir = e.federation_directory();
    for (i, f) in VOICES.iter().enumerate() {
        let orig = read(f);
        let got = dir.edition2_statement(&sid_of(&orig)).await.expect("read");
        if idx.contains(&i) {
            assert_eq!(
                got.as_deref(),
                Some(orig.as_slice()),
                "voice-{i}: a valid voice of an anchored bundle held short is held byte-identically (CC 2.6.1.11)"
            );
        } else {
            assert!(got.is_none(), "voice-{i} must not be held: {got:?}");
        }
    }
    let g = e.genesis_in_force().await.expect("in force");
    assert_eq!(
        (g.held, g.valid.len(), g.head.is_none()),
        (0, 0, true),
        "a bundle held short is not in force"
    );
}

fn voices() -> Vec<Vec<u8>> {
    VOICES.iter().map(|f| read(f)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn case1_baseline_all_three_admitted() {
    println!("== CASE 1 baseline");
    let e = engine().await;
    put_rows(&e).await;
    let v = voices();
    let (adm, _) = offer(&e, "case1", &v).await;
    held(&e, "case1", &v).await;
    let g = e.genesis_in_force().await.unwrap();
    assert!(adm);
    assert_eq!((g.held, g.valid.len()), (1, 1));
    assert_eq!(hex::encode(g.head.unwrap().object_id), BUNDLE_OID);
}

#[tokio::test(flavor = "multi_thread")]
async fn case2_two_of_three_fresh_store() {
    println!("== CASE 2 two of three (voice-2 dropped), fresh store");
    let e = engine().await;
    put_rows(&e).await;
    let v = voices()[..2].to_vec();
    let (adm, line) = offer(&e, "case2", &v).await;
    let n = held(&e, "case2", &v).await;
    let g = e.genesis_in_force().await.unwrap();
    println!(
        "   case2 token check: contains genesis_bundle_count_unmet = {}",
        line.contains("genesis_bundle_count_unmet")
    );
    assert!(!adm, "a first bundle must NOT count on two of three voices");
    assert!(line.contains("genesis_bundle_count_unmet"), "{line}");
    assert_eq!(g.valid.len(), 0, "no bundle in force");
    assert_eq!(n, 2);
    assert_short_hold(&e, &[0, 1]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case3_one_tampered_fresh_store() {
    println!("== CASE 3 one voice's signature tampered, fresh store");
    let e = engine().await;
    put_rows(&e).await;
    let mut v = voices();
    v[1] = tamper(&v[1]);
    let (adm, line) = offer(&e, "case3", &v).await;
    let n = held(&e, "case3", &v).await;
    let g = e.genesis_in_force().await.unwrap();
    println!(
        "   case3 token check: contains genesis_bundle_count_unmet = {}",
        line.contains("genesis_bundle_count_unmet")
    );
    assert!(
        !adm,
        "a first bundle must NOT count with one voice's signature bad"
    );
    assert_eq!(g.valid.len(), 0);
    assert!(line.contains("genesis_bundle_count_unmet"), "{line}");
    assert!(line.contains("statement_invalid"), "{line}");
    assert_eq!(n, 2);
    // the tampered voice-1 is never held; the two valid ones are
    assert_short_hold(&e, &[0, 2]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case4_one_tampered_store_holds_the_bundle() {
    println!("== CASE 4 store already holds the untampered bundle; then the tampered list");
    let e = engine().await;
    put_rows(&e).await;
    let good = voices();
    let (adm0, _) = offer(&e, "case4 first (untampered)", &good).await;
    assert!(adm0, "setup: untampered bundle admitted");
    let mut v = voices();
    v[1] = tamper(&v[1]);
    let (_adm, _line) = offer(&e, "case4 second (tampered list)", &v).await;
    let n = held(&e, "case4", &v).await;
    let g = e.genesis_in_force().await.unwrap();
    // What the rule requires: still counted, tampered statement not kept.
    assert_eq!((g.held, g.valid.len()), (1, 1), "bundle stays counted");
    let dir = e.federation_directory();
    let held_v1 = dir.edition2_statement(&sid_of(&good[1])).await.unwrap();
    assert_eq!(
        held_v1.as_deref(),
        Some(good[1].as_slice()),
        "the held voice-1 is still the package's, not the tampered bytes"
    );
    assert_eq!(n, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn case5_remaining_voice_after_two_of_three() {
    println!("== CASE 5 two of three, then the third alone");
    let e = engine().await;
    put_rows(&e).await;
    let v = voices();
    let first = v[..2].to_vec();
    let (adm, _) = offer(&e, "case5 two", &first).await;
    let n = held(&e, "case5 after two", &first).await;
    println!("   case5: case 2 left {n} voice(s) behind (admitted={adm})");
    if n > 0 {
        let third = vec![v[2].clone()];
        let (adm2, _) = offer(&e, "case5 remaining voice alone", &third).await;
        held(&e, "case5 after third", &third).await;
        let g = e.genesis_in_force().await.unwrap();
        println!(
            "   case5: bundle in force after the third alone: {}",
            g.valid.len() == 1 && adm2
        );
    } else {
        println!("   case5: nothing left behind; not constructible");
    }
    // The short count holds its valid voices (CC 2.6.1.11) ...
    assert!(!adm);
    assert_eq!(n, 2);
    // ... and the later voice completes the count (the positive witness).
    let g = e.genesis_in_force().await.unwrap();
    assert_eq!(
        (g.held, g.valid.len()),
        (1, 1),
        "the third voice completes it"
    );
    assert_eq!(hex::encode(g.head.unwrap().object_id), BUNDLE_OID);
}

// ---------------------------------------------------------------- cases 6-8

fn rows_and_voices() -> Vec<Vec<u8>> {
    ROWS.iter()
        .map(|f| read(f))
        .chain(VOICES.iter().map(|f| read(f)))
        .collect()
}

/// Offer with an arbitrary anchor; print the outcome and what is held after.
async fn offer_with(
    e: &Engine,
    label: &str,
    stmts: &[Vec<u8>],
    anchor: Option<&Anchor>,
) -> (bool, String) {
    let r = e.put_genesis_bundle(stmts, anchor).await;
    match &r {
        Ok(a) => {
            let np = a
                .not_placed
                .iter()
                .map(|n| {
                    format!(
                        "{} waiting={} detail={:?} refused={:?}",
                        n.token, n.waiting, n.detail, n.refused
                    )
                })
                .collect::<Vec<_>>();
            let line = format!(
                "Ok placed={} not_placed={:?} unreadable={:?} in_force held={} valid={}",
                a.placed.len(),
                np,
                a.unreadable,
                a.in_force.held,
                a.in_force.valid.len()
            );
            println!("OUTCOME {label}: {line}");
            (!a.placed.is_empty(), line)
        }
        Err(err) => {
            let line = format!("Err kind={} message={err}", err.kind());
            println!("OUTCOME {label}: {line}");
            (false, line)
        }
    }
}

/// Count of the package's named rows held (by statement id).
async fn rows_held(e: &Engine, label: &str) -> usize {
    let dir = e.federation_directory();
    let mut n = 0;
    for f in ROWS {
        let held = matches!(dir.edition2_statement(&sid_of(&read(f))).await, Ok(Some(_)));
        println!(
            "   HELD {label}: row {f}: {}",
            if held { "held" } else { "not held" }
        );
        n += usize::from(held);
    }
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn case6_no_anchor() {
    println!("== CASE 6 no anchor; voices and named rows in ONE offer");
    let e = engine().await;
    let v = rows_and_voices();
    let (adm, line) = offer_with(&e, "case6", &v, None).await;
    println!(
        "   case6 token check: genesis_bundle_not_anchored = {}",
        line.contains("genesis_bundle_not_anchored")
    );
    let nv = held(&e, "case6", &v).await;
    let nr = rows_held(&e, "case6").await;
    println!("   case6: voices held {nv}, rows held {nr}");
    assert!(!adm);
    assert_eq!(nv, 0, "nothing of the bundle is held: voices");
    assert_eq!(nr, 0, "nothing of the bundle is held: named rows");
}

#[tokio::test(flavor = "multi_thread")]
async fn case6c_control_right_anchor_same_single_offer() {
    println!("== CASE 6c control: same single offer, RIGHT anchor");
    let e = engine().await;
    let v = rows_and_voices();
    let a = Anchor::ObjectId(oid());
    let (adm, _) = offer_with(&e, "case6c", &v, Some(&a)).await;
    held(&e, "case6c", &v).await;
    rows_held(&e, "case6c").await;
    assert!(adm, "control: the one-list offer is admittable");
}

#[tokio::test(flavor = "multi_thread")]
async fn case7_wrong_anchor() {
    println!("== CASE 7 wrong anchor (0xAB x32); voices and named rows in ONE offer");
    let e = engine().await;
    let v = rows_and_voices();
    let a = Anchor::ObjectId([0xAB; 32]);
    let (adm, line) = offer_with(&e, "case7", &v, Some(&a)).await;
    println!(
        "   case7 token check: genesis_bundle_not_anchored = {}",
        line.contains("genesis_bundle_not_anchored")
    );
    let nv = held(&e, "case7", &v).await;
    let nr = rows_held(&e, "case7").await;
    println!("   case7: voices held {nv}, rows held {nr}");
    assert!(!adm);
    assert_eq!(nv, 0, "nothing of the bundle is held: voices");
    assert_eq!(nr, 0, "nothing of the bundle is held: named rows");
}

#[tokio::test(flavor = "multi_thread")]
async fn case8_one_voice_alone_right_anchor() {
    println!("== CASE 8 one valid voice alone, no named rows, right anchor");
    let e = engine().await;
    let v = vec![read(VOICES[0])];
    let a = Anchor::ObjectId(oid());
    let (adm, _) = offer_with(&e, "case8", &v, Some(&a)).await;
    let nv = held(&e, "case8", &v).await;
    let nr = rows_held(&e, "case8").await;
    println!("   case8: voices held {nv}, rows held {nr}");
    assert!(!adm);
    assert_eq!(nv, 0, "nothing of the bundle is held");
}

#[tokio::test(flavor = "multi_thread")]
async fn case8b_one_voice_alone_rows_already_held() {
    println!("== CASE 8b one valid voice alone, rows already held, right anchor");
    let e = engine().await;
    put_rows(&e).await;
    let v = vec![read(VOICES[0])];
    let a = Anchor::ObjectId(oid());
    let (adm, line) = offer_with(&e, "case8b", &v, Some(&a)).await;
    held(&e, "case8b", &v).await;
    assert!(!adm);
    assert!(line.contains("genesis_bundle_count_unmet"), "{line}");
    assert_short_hold(&e, &[0]).await;
}
