//! v62.6.1 / v62.7.0 (CIRISPersist#1330) — what the kept state costs.
//!
//! On the canonical (v62.5.3) every admitted row deep-copied the whole
//! store's scan, about 1.9 KB per row per copy, and ten copies were alive.
//! v62.6.1 shared the rows between generations; the kept state still held one
//! summary per row of the store. v62.7.0 serves the seat and audience lookups
//! from the store's own indexes, and what is kept is two caches with a byte
//! budget each.
//!
//! The witnesses, by a counting global allocator (live bytes and bytes
//! allocated) over stores of 200 and 800 rows, each taking 150 more rows with
//! a seat reading after each:
//! - the bytes one admitted row leaves in the kept state do not grow with the
//!   store, and are small (`marginal_retained`);
//! - the bytes one seat reading allocates after a change do not grow with the
//!   store (`marginal_allocated`);
//! - the seat lane built no whole-store scan, and read the same rows and made
//!   the same directory reads in both stores (`scans_built`,
//!   `scan_rows_visited`, `index_reads`);
//! - at most two generations are kept.
//!
//! One test in its own binary: the allocator and the counters are the
//! process's.
#![cfg(feature = "sqlite")]

use ciris_persist::ask::counters;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::person_keys;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

struct Counting;

static ALLOCATED: AtomicU64 = AtomicU64::new(0);
/// Bytes allocated and not yet freed.
static LIVE: AtomicI64 = AtomicI64::new(0);

// SAFETY: forwards every call to the system allocator unchanged; it only
// adds the size of each allocation to a counter.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(layout.size() as i64, Ordering::Relaxed);
        // SAFETY: the caller's contract is passed through to System.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as i64, Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size as u64, Ordering::Relaxed);
        LIVE.fetch_add(new_size as i64 - layout.size() as i64, Ordering::Relaxed);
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

/// What one store of `n` rows costs the kept state when it takes `ADMITTED`
/// more rows, each followed by a seat reading.
struct Measured {
    /// Rows in the store when the readings began.
    rows: u64,
    /// Live bytes the readings left, in all.
    retained: i64,
    /// Bytes the last reading allocated.
    last_reading: u64,
    /// Rows looked at, and directory reads made, by one reading.
    reading: (u64, u64),
    /// Whole-store scans the readings built.
    scans_built: u64,
}

const ADMITTED: u64 = 150;

async fn measure(n: u64) -> Measured {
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
    // The seat reading: the person's keys, over the kept state.
    person_keys(d, &a).await.expect("a first seat reading");
    let before = counters();
    let live_a = LIVE.load(Ordering::Relaxed);
    let mut last_reading = 0;
    for i in 0..ADMITTED {
        put(d, &row(&a, 1_000_000 + n + i)).await;
        let start = ALLOCATED.load(Ordering::Relaxed);
        person_keys(d, &a).await.expect("a seat reading");
        last_reading = ALLOCATED.load(Ordering::Relaxed) - start;
    }
    let live_b = LIVE.load(Ordering::Relaxed);
    let mid = counters();
    // One more reading with no change: what a reading looks at.
    person_keys(d, &a).await.expect("a seat reading");
    let after = counters();
    Measured {
        rows: n,
        retained: live_b - live_a,
        last_reading,
        reading: (
            after.scan_rows_visited - mid.scan_rows_visited,
            after.index_reads - mid.index_reads,
        ),
        scans_built: after.scans_built - before.scans_built,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_kept_state_does_not_grow_with_the_store() {
    // The CEG store keeps pages of its index in Rust's memory, up to 8 MB, and SQLite keeps its pages in C, where this
    // test does not look. With a small cache what is counted here is what Persist itself keeps, on both.
    #[cfg(feature = "ceg-under-test")]
    std::env::set_var("CIRIS_CEG_INDEX_CACHE", "65536");
    // One small store first, so that what the process allocates once (the
    // runtime's, sqlite's statement caches, the first generation) is not
    // charged to the 200-row store.
    measure(50).await;
    let mut seen = Vec::new();
    for n in [200u64, 800] {
        let m = measure(n).await;
        println!(
            "KEPT MEMORY {} rows: {} admitted rows left {} live bytes, last reading allocated {} \
             bytes, a reading looked at {} rows with {} index reads, {} whole scans built",
            m.rows, ADMITTED, m.retained, m.last_reading, m.reading.0, m.reading.1, m.scans_built
        );
        seen.push(m);
    }
    let c = counters();
    println!(
        "KEPT MEMORY gauges: scan rows {}, generations kept {}, row cache {} rows / {} bytes, \
         head cache {} rows / {} bytes",
        c.scan_rows,
        c.scan_generations_kept,
        c.row_cache_rows,
        c.row_cache_bytes,
        c.head_cache_rows,
        c.head_cache_bytes
    );
    assert!(
        c.scan_generations_kept <= 3,
        "at most two generations are kept: {}",
        c.scan_generations_kept
    );
    // The seat lane builds no whole-store scan, and holds none.
    for m in &seen {
        assert_eq!(
            m.scans_built, 0,
            "{} rows: the seat lane built a scan",
            m.rows
        );
    }
    assert_eq!(c.scan_rows, 0, "no scan is held: {} rows", c.scan_rows);
    // What the admitted rows leave in the kept state. The deep copy held
    // about 1.9 KB a row per generation, and the shared scan about 250 bytes
    // of map spine, each growing with the store. Here it is one name per
    // changed row in a record bounded at 4,096, and the same whatever the
    // store holds: the two stores differ by the noise of the process (a
    // statement cache, a buffer), not by 600 rows.
    let per_row = |m: &Measured| m.retained / i64::try_from(ADMITTED).expect("count");
    for m in &seen {
        assert!(
            per_row(m) < 512,
            "{} rows: one admitted row leaves {} bytes in the kept state",
            m.rows,
            per_row(m)
        );
    }
    let (small, large) = (&seen[0], &seen[1]);
    let grown = large.retained - small.retained;
    println!("KEPT MEMORY marginal retained: {grown} bytes in all, 600 more rows held");
    // 600 rows at the shared scan's spine alone would be 150 KB; at the deep
    // copy, over a megabyte.
    assert!(
        grown.abs() <= 16 << 10,
        "the bytes the admitted rows leave grew by {grown} with the store"
    );
    // A reading after a change allocates the same in both stores.
    let more = large.last_reading.abs_diff(small.last_reading);
    println!("KEPT MEMORY marginal allocated: {more} bytes more per reading, 600 more rows held");
    assert!(
        more <= 4096,
        "a reading allocates {more} bytes more in a store of 800 rows than of 200"
    );
    // The cost of a reading: the same rows looked at, the same reads.
    assert_eq!(
        small.reading, large.reading,
        "a reading's cost grows with the store"
    );
}
