//! Lane ASK-ROOT: `ask::root`, the genesis in force rebuilt on the kernel:
//! Verify decides each bundle's validity, the kernel's root lane decides which
//! bundle is in force. The genesis is the REAL one (`tests/seed_genesis.rs`).
//!
//! A bundle cannot be forged valid in a test (it needs the holders' keys), so
//! "several valid bundles and no reader" is tested on the reader rule
//! (`reader_for`) over presented bundles; a forged second bundle in the store
//! is shown NOT to count.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::root::{
    in_force, in_force_with_halts, reader_for, to_genesis_in_force, Halts, ReaderAcks, RootError,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::genesis::Anchor;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::HeldObject;
use ciris_persist::present::root::{BundleCtx, PBundle};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{object_id, row_ref, statement_id};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
const SEAT_ROUTE_ROW: &str = "4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb";
const ROWS: [&str; 5] = [
    "holder-record-0.cose",
    "holder-record-1.cose",
    "holder-record-2.cose",
    "seat-record-0.cose",
    "seat-binding-0.cose",
];

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-root".into(),
        None,
        None,
    ))
}

async fn engine() -> Engine {
    Engine::with_signer(signer(), "sqlite::memory:")
        .await
        .expect("engine")
}

async fn pre_genesis() -> Engine {
    Engine::with_signer_pre_genesis(signer(), "sqlite::memory:")
        .await
        .expect("pre-genesis engine")
}

fn pkg(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn rid(h: &str) -> RowId {
    RowId(hex::decode(h).unwrap().try_into().unwrap())
}

fn voices() -> Vec<Vec<u8>> {
    (0..3).map(|n| pkg(&format!("voice-{n}.cose"))).collect()
}

/// The real bundle and its seat, read through the kernel.
#[tokio::test(flavor = "multi_thread")]
async fn the_real_genesis_is_in_force() {
    let e = engine().await;
    let d = e.federation_directory();
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    assert_eq!(r.bundle, Some(rid(BUNDLE_OID)));
    assert_eq!(r.heads, vec![rid(BUNDLE_OID)]);
    assert_eq!(r.holders.len(), 3);
    assert_eq!(r.seats.len(), 1);
    let seat_key = decode_statement(&pkg("seat-record-0.cose")).unwrap().sub;
    assert_eq!(r.seats[0].key, seat_key);
    assert_eq!(r.seats[0].binding, Some(rid(SEAT_ROUTE_ROW)));
    assert!(r.lineage.is_some() && r.family_key_id.is_some());
    assert!(r.held_not_counted.is_empty() && r.lacks.is_empty());
    assert_eq!(r.halts, Halts::NotRead);
    let h = in_force_with_halts(d.as_ref(), None, None).await.unwrap();
    assert_eq!(h.halts, Halts::Held(Vec::new()), "no halt row is held");
}

/// ORACLE: the old read on the same engine, field by field.
#[tokio::test(flavor = "multi_thread")]
async fn the_old_shape_equals_the_old_read() {
    let e = engine().await;
    let d = e.federation_directory();
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    let new = to_genesis_in_force(&r);
    let old = e.genesis_in_force().await.expect("old read");
    let mut diff = Vec::new();
    let mut cmp = |name: &str, a: String, b: String| {
        if a != b {
            diff.push(name.to_owned());
            println!("FIELD {name} differs:\n  old {a}\n  new {b}");
        }
    };
    cmp("held", format!("{:?}", old.held), format!("{:?}", new.held));
    cmp(
        "valid",
        format!("{:?}", old.valid),
        format!("{:?}", new.valid),
    );
    cmp("head", format!("{:?}", old.head), format!("{:?}", new.head));
    cmp(
        "forks",
        format!("{:?}", old.forks),
        format!("{:?}", new.forks),
    );
    cmp(
        "common",
        format!("{:?}", old.common),
        format!("{:?}", new.common),
    );
    cmp(
        "statements",
        format!("{:?}", old.statements),
        format!("{:?}", new.statements),
    );
    cmp(
        "other_roots",
        format!("{:?}", old.other_roots),
        format!("{:?}", new.other_roots),
    );
    assert!(diff.is_empty(), "fields that differ: {diff:?}");
}

/// A pre-genesis engine holds nothing in force.
#[tokio::test(flavor = "multi_thread")]
async fn a_pre_genesis_engine_has_nothing_in_force() {
    let e = pre_genesis().await;
    let d = e.federation_directory();
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    assert!(r.bundle.is_none() && r.heads.is_empty() && r.valid().is_empty());
    assert!(r.held_not_counted.is_empty());
    let old = to_genesis_in_force(&r);
    assert_eq!((old.held, old.valid.len()), (0, 0));
    assert!(old.head.is_none() && old.common.is_none());
}

/// The real bundle offered two voices short: held, not counted, nothing in
/// force; the third voice puts it in force.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_short_of_its_count_is_held_not_in_force() {
    let e = pre_genesis().await;
    let d = e.federation_directory();
    for f in ROWS {
        let r = e.put_edition2_statement(&pkg(f), None).await;
        println!("rows: {f}: {r:?}");
    }
    let anchor = Anchor::ObjectId(rid(BUNDLE_OID).0);
    let v = voices();
    let short = e.put_genesis_bundle(&v[..2], Some(&anchor)).await;
    println!("two voices offered: {short:?}");
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    assert!(r.bundle.is_none() && r.valid().is_empty());
    assert_eq!(r.held_not_counted, vec![rid(BUNDLE_OID)]);
    let whole = e.put_genesis_bundle(&v, Some(&anchor)).await;
    println!("three voices offered: {whole:?}");
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    assert_eq!(r.bundle, Some(rid(BUNDLE_OID)));
    assert!(r.held_not_counted.is_empty());
}

/// A second bundle voice (store-level write, a signature Verify rejects) is
/// held and does NOT count: the real bundle stays in force.
fn second_bundle() -> HeldObject {
    let bytes = pkg("voice-0.cose");
    let Value::Tag(18, inner) = cde::decode(&bytes).unwrap() else {
        panic!("tag 18")
    };
    let parts = inner.as_array().unwrap();
    let protected_raw = parts[0].as_bytes().unwrap().to_vec();
    let protected = cde::decode(&protected_raw).unwrap();
    let mut payload = cde::decode(parts[2].as_bytes().unwrap()).unwrap();
    let genesis = object_id(
        "ceg-genesis-bundle/2",
        payload.get_text("author").and_then(Value::as_text),
        parts[2].as_bytes().unwrap(),
    );
    let Value::Map(m) = &mut payload else {
        panic!("map")
    };
    for (k, v) in m.iter_mut() {
        match k.as_text() {
            Some("version") => *v = Value::Uint(2),
            Some("asserted_at") => *v = Value::Uint(v.as_u64().unwrap() + 1_000),
            Some("refs") => {
                if let Value::Map(r) = v {
                    r.push((Value::Text("prev".into()), row_ref(&genesis)));
                }
            }
            _ => {}
        }
    }
    let payload_raw = cde::encode(&payload);
    let author = payload.get_text("author").and_then(Value::as_text);
    let oid = object_id("ceg-genesis-bundle/2", author, &payload_raw);
    let stmt = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_raw.clone()),
            Value::Map(vec![]),
            Value::Bytes(payload_raw.clone()),
            Value::Bytes(vec![0; 64]),
        ])),
    ));
    HeldObject {
        object_id: RowId(oid),
        statement_id: statement_id(&protected_raw, &payload_raw),
        typ: "ceg-genesis-bundle/2".to_owned(),
        kid: protected
            .get_int(4)
            .and_then(Value::as_bytes)
            .unwrap()
            .try_into()
            .unwrap(),
        iss: protected
            .get_int(15)
            .and_then(|c| c.get_int(1))
            .and_then(Value::as_text)
            .unwrap()
            .to_owned(),
        bytes: stmt,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forged_second_bundle_does_not_count() {
    let e = engine().await;
    let d = e.federation_directory();
    let second = second_bundle();
    d.put_edition2_object(&second).await.expect("put object");
    let r = in_force(d.as_ref(), None, None).await.unwrap();
    assert_eq!(r.bundle, Some(rid(BUNDLE_OID)));
    assert_eq!(r.held_not_counted, vec![second.object_id]);
}

/// Several valid bundles and no reader: with the baked anchor among them the
/// reader is at that anchor with no acknowledgements, else
/// `genesis_bundle_not_anchored`; one: the reader is anchored at it; a
/// supplied reader is used as given.
fn bundles() -> (PBundle, PBundle) {
    // the real first bundle, presented
    let real: Vec<HeldObject> = voices()
        .iter()
        .map(|b| {
            let Value::Tag(18, inner) = cde::decode(b).unwrap() else {
                panic!()
            };
            let p = inner.as_array().unwrap();
            let prot = cde::decode(p[0].as_bytes().unwrap()).unwrap();
            HeldObject {
                object_id: rid(BUNDLE_OID),
                statement_id: statement_id(p[0].as_bytes().unwrap(), p[2].as_bytes().unwrap()),
                typ: "ceg-genesis-bundle/2".into(),
                kid: prot
                    .get_int(4)
                    .and_then(Value::as_bytes)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                iss: prot
                    .get_int(15)
                    .and_then(|c| c.get_int(1))
                    .and_then(Value::as_text)
                    .unwrap()
                    .to_owned(),
                bytes: b.clone(),
            }
        })
        .collect();
    let b1 = PBundle::from_object(&real, &BundleCtx::default()).expect("the real bundle");
    let b2 = PBundle::from_object(&[second_bundle()], &BundleCtx::default())
        .expect("the second bundle presents");
    (b1, b2)
}

#[test]
fn several_bundles_with_the_baked_anchor_held_read_at_it() {
    let (b1, b2) = bundles();
    let r = reader_for(&[b1.clone(), b2.clone()], None).expect("anchored at the baked genesis");
    assert_eq!(r.anchor, Some(rid(BUNDLE_OID)));
    assert!(r.acks.is_empty() && r.after.is_none());
    let one = reader_for(std::slice::from_ref(&b1), None).unwrap();
    assert!(one.anchor.is_some() && one.acks.is_empty());
    let given = ReaderAcks {
        anchor: one.anchor,
        thumbs: None,
        acks: Vec::new(),
        after: None,
    };
    assert!(reader_for(&[b1, b2], Some(&given)).is_ok());
}

#[test]
fn several_bundles_without_the_baked_anchor_are_not_anchored() {
    let (_, b2) = bundles();
    match reader_for(&[b2.clone(), b2], None) {
        Err(RootError::Undecided { what, .. }) => {
            assert!(what.starts_with("genesis_bundle_not_anchored"), "{what}");
        }
        other => panic!("expected genesis_bundle_not_anchored, got {other:?}"),
    }
}

#[test]
fn a_lone_valid_bundle_that_is_not_the_anchor_is_not_anchored() {
    let (_, b2) = bundles();
    match reader_for(std::slice::from_ref(&b2), None) {
        Err(RootError::Undecided { what, .. }) => {
            assert!(what.starts_with("genesis_bundle_not_anchored"), "{what}");
        }
        other => panic!("expected genesis_bundle_not_anchored, got {other:?}"),
    }
}
