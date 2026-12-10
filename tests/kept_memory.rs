//! v62.6.1 (CIRISPersist#1330) — what the kept state costs per store change.
//!
//! On the canonical (v62.5.3) every admitted row deep-copied the whole
//! store's scan, about 1.9 KB per row per copy, and ten copies were alive.
//! Here a store of N rows takes one more row, and the bytes the advance
//! allocates are counted by a counting global allocator: they must stay well
//! under the deep copy's cost per row (the spine of the shared maps is still
//! copied, so the bound is per row, not flat), and at most two generations
//! may be kept.
//!
//! One test in its own binary: the allocator and the counters are the
//! process's.
#![cfg(feature = "sqlite")]

use ciris_persist::ask::counters;
use ciris_persist::ask::rows::{decode_statement, Scan};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct Counting;

static ALLOCATED: AtomicU64 = AtomicU64::new(0);

// SAFETY: forwards every call to the system allocator unchanged; it only
// adds the size of each allocation to a counter.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: the caller's contract is passed through to System.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size as u64, Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, iss: &str, sub: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, "scores", family, payload, vec![]).expect("sign")
}

fn author() -> String {
    let bytes = sign(
        0x31,
        IDENT,
        IDENT,
        "device:label",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).unwrap().kid)
}

/// Row `n`, signed by the one test author.
fn row(author: &str, n: u64) -> Vec<u8> {
    sign(
        0x31,
        author,
        author,
        "chat:general",
        &map(vec![
            ("asserted_at", Value::Uint(1_000 + n)),
            ("author", t(author)),
            ("cohort_scope", t("federation")),
        ]),
    )
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
}

/// The bytes one advance allocates on a store of `n` rows (one row added).
async fn advance_bytes(n: u64) -> (u64, usize) {
    let home = tempfile::tempdir().expect("tempdir");
    let dsn = format!("sqlite:///{}", home.path().join("kept.db").display());
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "kept-memory".into(),
        None,
        None,
    ));
    let engine = Engine::with_signer(signer, &dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let d = dir.as_ref();
    let a = author();
    for i in 0..n {
        put(d, &row(&a, i)).await;
    }
    let base = Scan::shared(d).await.expect("first scan");
    let rows = base.rows.len();
    let one = row(&a, 1_000_000 + n);
    let before_advance = counters();
    put(d, &one).await;
    let start = ALLOCATED.load(Ordering::Relaxed);
    let next = Scan::shared(d).await.expect("advanced scan");
    let spent = ALLOCATED.load(Ordering::Relaxed) - start;
    let after = counters();
    assert_eq!(next.rows.len(), rows + 1);
    assert_eq!(
        after.scans_advanced - before_advance.scans_advanced,
        1,
        "the change is an advance, not a whole read"
    );
    (spent, rows)
}

#[tokio::test(flavor = "current_thread")]
async fn an_advance_does_not_copy_every_row() {
    let mut seen = Vec::new();
    for n in [200u64, 800] {
        let (spent, rows) = advance_bytes(n).await;
        let per_row = spent / u64::try_from(rows).expect("rows");
        println!("KEPT MEMORY {rows} rows: one advance allocated {spent} bytes, {per_row} per row");
        seen.push((rows, spent, per_row));
    }
    let c = counters();
    println!(
        "KEPT MEMORY gauges: scan rows {}, generations kept {}, row cache {} rows / {} bytes",
        c.scan_rows, c.scan_generations_kept, c.row_cache_rows, c.row_cache_bytes
    );
    assert!(
        c.scan_generations_kept <= 2,
        "at most two generations are kept: {}",
        c.scan_generations_kept
    );
    // The deep copy cost about 1.9 KB per row on the canonical. What one
    // more row of the store adds to an advance (the fixed cost of an advance
    // taken out by the two sizes) must stay well under a quarter of that:
    // sharing the rows leaves the maps' spines.
    let (r0, s0, _) = seen[0];
    let (r1, s1, _) = seen[1];
    let marginal = (s1.saturating_sub(s0)) / u64::try_from(r1 - r0).expect("rows");
    println!("KEPT MEMORY marginal: {marginal} bytes per row of the store");
    assert!(
        marginal < 400,
        "each row of the store adds {marginal} bytes to one advance: every row is copied"
    );
}
