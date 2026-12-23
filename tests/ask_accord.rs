//! Lane ASK-ACCORD: `ask::accord::accord_set`, the statements a stranger must
//! be handed, fixed by type. The genesis is the REAL one the engine imports
//! at open (`tests/seed_genesis.rs`); other rows are really signed and written
//! with `put_edition2_statement`. The package's three pre-signed halts have
//! their signatures WITHHELD (`WITHHELD.txt`): they are not held as rows, so
//! no accord row is in the fresh set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::accord::{accord_set, AccordKind, NotIncluded};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const OCC: &str = "identity:occurrence";
const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";
const SEAT_ROUTE_ROW: &str = "4c247146dc05b1cc38f6f20f8096c2a045209a64e4307eff1587bc04fa368cdb";
const ALL: usize = usize::MAX;

async fn engine() -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-accord".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("construct engine")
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

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, row_type, family, payload, vec![]).expect("sign")
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

const RECORDS: [&str; 4] = [
    "holder-record-0.cose",
    "holder-record-1.cose",
    "holder-record-2.cose",
    "seat-record-0.cose",
];

fn kinds(s: &ciris_persist::ask::accord::AccordSet) -> Vec<AccordKind> {
    s.items.iter().map(|i| i.kind).collect()
}

/// The real genesis: the three voices of the bundle (rank 0), then the four
/// cited records and the seat's binding (rank 1). Nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn the_fresh_set_is_the_bundle_and_what_it_cites() {
    let e = engine().await;
    let d = e.federation_directory();
    let s = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    assert!(!s.truncated && s.not_included.is_empty() && s.lacks.is_empty());
    let mut want = vec![AccordKind::Bundle; 3];
    want.extend([AccordKind::CitedRecord; 4]);
    want.push(AccordKind::CitedBinding);
    assert_eq!(kinds(&s), want);
    let ranks: Vec<u8> = s.items.iter().map(|i| i.rank).collect();
    assert_eq!(ranks, vec![0, 0, 0, 1, 1, 1, 1, 1]);
    // the records are the package's, after the bundle (rank 1)
    let mut got: Vec<Vec<u8>> = s.items[3..7].iter().map(|i| i.bytes.clone()).collect();
    let mut have: Vec<Vec<u8>> = RECORDS.iter().map(|f| pkg(f)).collect();
    got.sort();
    have.sort();
    assert_eq!(got, have);
    // the bundle: object id, three voices
    let mut voices: Vec<Vec<u8>> = s.items[..3].iter().map(|i| i.bytes.clone()).collect();
    let mut want_v: Vec<Vec<u8>> = (0..3).map(|n| pkg(&format!("voice-{n}.cose"))).collect();
    voices.sort();
    want_v.sort();
    assert_eq!(voices, want_v);
    assert!(s.items[..3]
        .iter()
        .all(|i| i.object_id == Some(rid(BUNDLE_OID)) && i.row.is_none()));
    // the binding, after the bundle
    assert_eq!(s.items[7].row, Some(rid(SEAT_ROUTE_ROW)));
    assert_eq!(s.items[7].bytes, pkg("seat-binding-0.cose"));
    assert!(s.items[3..7].iter().all(|i| i.row.is_some()));
}

/// A bound of N statements stops in order, says so, and names the rest; the
/// bundle (rank 0) is kept and rank 1 is dropped first.
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_bound_keeps_the_bundle_and_drops_rank_one_first() {
    let e = engine().await;
    let d = e.federation_directory();
    let full = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    let s = accord_set(d.as_ref(), 5, ALL).await.unwrap();
    assert!(s.truncated);
    assert_eq!(s.items, full.items[..5].to_vec());
    assert!(s.items[..3].iter().all(|i| i.kind == AccordKind::Bundle));
    // the third and fourth records and the binding are named, in order
    assert_eq!(s.not_included_count, 3);
    assert_eq!(
        s.not_included,
        vec![
            NotIncluded {
                row: full.items[5].row,
                object_id: None,
                kind: AccordKind::CitedRecord
            },
            NotIncluded {
                row: full.items[6].row,
                object_id: None,
                kind: AccordKind::CitedRecord
            },
            NotIncluded {
                row: Some(rid(SEAT_ROUTE_ROW)),
                object_id: None,
                kind: AccordKind::CitedBinding
            },
        ]
    );
    // a bound of 2 cannot hold the bundle whole (3 voices): it is named
    // first, ahead of every rank-1 item
    let two = accord_set(d.as_ref(), 2, ALL).await.unwrap();
    assert!(two.items.is_empty() && two.truncated);
    assert_eq!(two.not_included.len(), 6);
    assert_eq!(two.not_included[0].kind, AccordKind::Bundle);
}

/// A byte bound likewise.
#[tokio::test(flavor = "multi_thread")]
async fn a_byte_bound_truncates_in_order() {
    let e = engine().await;
    let d = e.federation_directory();
    let full = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    let four: usize = full.items[..4].iter().map(|i| i.bytes.len()).sum();
    let s = accord_set(d.as_ref(), ALL, four).await.unwrap();
    assert!(s.truncated);
    assert_eq!(s.items, full.items[..4].to_vec());
    assert_eq!(s.not_included.len(), 4);
    assert_eq!(s.not_included[0].row, full.items[4].row);
}

/// Another node's route row is not in the set; accord rows are, after the
/// bundle's items and in ancestry order (a row after the row it names),
/// whatever their ids.
#[tokio::test(flavor = "multi_thread")]
async fn accord_rows_follow_in_ancestry_order_and_nothing_else_does() {
    let e = engine().await;
    let d = e.federation_directory();
    let base = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    // an unrelated node's route row (no scope, as an ordinary node's)
    let node = ciris_verify_core::edition2::identity_ref(
        &decode_statement(&sign(
            0x61,
            IDENT,
            IDENT,
            "scores",
            "device:label",
            &map(vec![("asserted_at", Value::Uint(1))]),
        ))
        .unwrap()
        .kid,
    );
    let route = map(vec![
        ("asserted_at", Value::Uint(2_000)),
        ("author", t(IDENT)),
        ("identity_key_id", t(IDENT)),
        ("occurrence_key_id", t(&node)),
        ("device_class", t("server")),
        (
            "transport_destination",
            map(vec![
                ("reticulum_x25519_pubkey", Value::Bytes(vec![7; 32])),
                ("reticulum_ed25519_pubkey", Value::Bytes(vec![7; 32])),
                ("app_name", t("ciris")),
                ("aspects", Value::Array(vec![t("mesh")])),
                ("destination_hash", Value::Bytes(vec![7; 16])),
            ]),
        ),
    ]);
    let route_id = put(d.as_ref(), &sign(0x11, IDENT, &node, "scores", OCC, &route)).await;
    // two accord rows; the second names the first
    let fam = "accord:lifecycle:.kind";
    let a = put(
        d.as_ref(),
        &sign(
            0x11,
            IDENT,
            IDENT,
            "scores",
            fam,
            &map(vec![
                ("asserted_at", Value::Uint(3_000)),
                ("author", t(IDENT)),
            ]),
        ),
    )
    .await;
    let b = put(
        d.as_ref(),
        &sign(
            0x11,
            IDENT,
            IDENT,
            "scores",
            fam,
            &map(vec![
                ("asserted_at", Value::Uint(3_001)),
                ("author", t(IDENT)),
                ("refs", map(vec![("target", row_ref(&a.0))])),
            ]),
        ),
    )
    .await;
    let s = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    assert_eq!(s.items[..base.items.len()], base.items[..]);
    let tail: Vec<Option<RowId>> = s.items[base.items.len()..].iter().map(|i| i.row).collect();
    assert_eq!(tail, vec![Some(a), Some(b)]);
    assert!(s.items[base.items.len()..]
        .iter()
        .all(|i| i.kind == AccordKind::AccordRow));
    assert!(s.items.iter().all(|i| i.row != Some(route_id)));
}

// ---- classifying a cited row ----------------------------------------------------
//
// A bundle cannot be forged in a test (it needs the holders' keys), so a
// bundle citing a row that is neither a record nor a binding cannot be put
// through `accord_set`; the classifier it uses is tested instead.

fn bare_row(family: &str) -> ciris_persist::present::PRow {
    ciris_persist::present::PRow {
        id: RowId([5; 32]),
        signer: "a".into(),
        names: vec![],
        refs: vec![],
        row_type: "scores".into(),
        family: family.into(),
        sub: "a".into(),
        author: None,
        asserted_at_ms: 1,
        payload: Some(map(vec![("asserted_at", Value::Uint(1))])),
        voices: vec![],
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }
}

#[test]
fn a_cited_row_is_a_record_or_a_binding_or_other() {
    use ciris_persist::ask::accord::classify_cited;
    assert_eq!(
        classify_cited(bare_row("key:record")),
        Ok(Some(AccordKind::CitedRecord))
    );
    // an occurrence row with no route is not a binding
    assert_eq!(classify_cited(bare_row(OCC)), Ok(None));
    assert_eq!(classify_cited(bare_row("chat:general")), Ok(None));
}

/// The real genesis cites only records and its binding: `cited_other` is empty.
#[tokio::test(flavor = "multi_thread")]
async fn the_genesis_cites_nothing_else() {
    let e = engine().await;
    let d = e.federation_directory();
    assert!(accord_set(d.as_ref(), ALL, ALL)
        .await
        .unwrap()
        .cited_other
        .is_empty());
}

// ---- only a bundle that counts is served -----------------------------------------

/// A PRE-GENESIS engine (no baked genesis), the package's rows through the
/// door, then the bundle offered SHORT: two of the three voices, under the
/// object-id anchor (as `genesis_count.rs`). Two voices are held and nothing
/// is in force, so the set carries no rank-0 item and none of the rows the
/// bundle cites, and names the bundle in `uncounted`; offered whole, the full
/// set appears.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_short_of_its_count_is_not_served() {
    use ciris_persist::federation::edition2::genesis::Anchor;
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ask-accord-short".into(),
        None,
        None,
    ));
    let e = Engine::with_signer_pre_genesis(signer, "sqlite::memory:")
        .await
        .expect("pre-genesis engine");
    let d = e.federation_directory();
    for f in RECORDS.iter().chain(&["seat-binding-0.cose"]) {
        let r = e.put_edition2_statement(&pkg(f), None).await;
        println!("rows: {f}: {r:?}");
    }
    let anchor = Anchor::ObjectId(rid(BUNDLE_OID).0);
    let voices: Vec<Vec<u8>> = (0..3).map(|n| pkg(&format!("voice-{n}.cose"))).collect();
    let short = e.put_genesis_bundle(&voices[..2], Some(&anchor)).await;
    println!("two voices offered: {short:?}");
    assert_eq!(e.genesis_in_force().await.unwrap().valid.len(), 0);
    let s = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    assert!(
        s.items.is_empty(),
        "no rank-0 item and no cited row: {:?}",
        kinds(&s)
    );
    assert_eq!(s.uncounted, vec![rid(BUNDLE_OID)]);
    // the whole bundle
    let whole = e.put_genesis_bundle(&voices, Some(&anchor)).await;
    println!("three voices offered: {whole:?}");
    assert_eq!(e.genesis_in_force().await.unwrap().valid.len(), 1);
    let s = accord_set(d.as_ref(), ALL, ALL).await.unwrap();
    assert!(s.uncounted.is_empty());
    let mut want = vec![AccordKind::Bundle; 3];
    want.extend([AccordKind::CitedRecord; 4]);
    want.push(AccordKind::CitedBinding);
    assert_eq!(kinds(&s), want);
}
