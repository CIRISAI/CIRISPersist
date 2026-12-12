//! v62.5.0 — the audience context loads without re-running Verify's lineage
//! reader while the held bundle voices and the rows they name are unchanged,
//! and with it when they change. Edge measured `AudienceContext::load` at
//! 84 ms (debug, one bundle) against 0.5 ms for one row's audience read: the
//! reader re-verified every bundle signature on every load.
//!
//! One test in its own binary: the reader count is the process's.

#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

use ciris_persist::ask::audience::AudienceContext;
use ciris_persist::ask::root::lineage_reads;
use ciris_persist::federation::edition2::genesis::Anchor;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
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

fn pkg(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn rid(h: &str) -> RowId {
    RowId(hex::decode(h).unwrap().try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_load_reads_the_lineage_only_when_its_input_changes() {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "lineage-memo".into(),
        None,
        None,
    ));
    let e = Engine::with_signer_pre_genesis(signer, "sqlite::memory:")
        .await
        .expect("engine");
    let d = e.federation_directory();
    for f in ROWS {
        e.put_edition2_statement(&pkg(f), None).await.expect("row");
    }
    let anchor = Anchor::ObjectId(rid(BUNDLE_OID).0);
    let voices: Vec<Vec<u8>> = (0..3).map(|n| pkg(&format!("voice-{n}.cose"))).collect();
    // Two voices of three: held, not counted.
    let _ = e.put_genesis_bundle(&voices[..2], Some(&anchor)).await;
    let short = AudienceContext::load(d.as_ref()).await.expect("load");
    assert!(
        short.counted.is_empty(),
        "a bundle short of its count counts"
    );
    let r0 = lineage_reads();
    let again = AudienceContext::load(d.as_ref()).await.expect("load");
    assert!(again.counted.is_empty());
    assert_eq!(lineage_reads(), r0, "the same input is read once");
    // The third voice changes the input: read again, and the bundle counts.
    let _ = e.put_genesis_bundle(&voices, Some(&anchor)).await;
    let whole = AudienceContext::load(d.as_ref()).await.expect("load");
    let r1 = lineage_reads();
    println!("LINEAGE READS short {r0}, after the third voice {r1}");
    assert!(r1 > r0, "a changed input is read anew");
    assert!(
        whole.counted.contains(&rid(BUNDLE_OID)),
        "the whole bundle counts: no stale reading"
    );
    for _ in 0..8 {
        let ctx = AudienceContext::load(d.as_ref()).await.expect("load");
        assert_eq!(ctx.counted, whole.counted);
        assert_eq!(ctx.cited, whole.cited);
    }
    assert_eq!(
        lineage_reads(),
        r1,
        "eight loads on the same input read nothing"
    );
}
