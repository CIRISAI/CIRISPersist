//! v62.5.0 — **what the hot reads did**, counted per process, so a host can
//! export numbers (Server's OTLP endpoint) and a witness can count a cost
//! without a profile. Cumulative since the process started; nothing here
//! decides anything.

use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) static GENERATIONS_SEEN: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_BUILT: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static LINEAGE_READS: AtomicU64 = AtomicU64::new(0);
pub(crate) static LINEAGE_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static CONTEXTS_BUILT: AtomicU64 = AtomicU64::new(0);
pub(crate) static CONTEXTS_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static STANDINGS_READ: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEAT_GATHERS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// The counts, read together (each is exact; the set is not one instant).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Store generations the scan memo has met: a token it did not hold when
    /// a scan was asked for. The denominator of "scans built per store
    /// change" (a change nobody asked a scan after is not seen).
    pub generations_seen: u64,
    /// Whole-store scans built ([`crate::ask::rows::Scan`]): every held
    /// statement read and decoded. With a store that keeps a generation,
    /// at most one per store change.
    pub scans_built: u64,
    /// Scan asks answered by a scan already built for the store's generation.
    pub scans_shared: u64,
    /// Runs of Verify's bundle lineage reader (every bundle signature
    /// verified).
    pub lineage_reads: u64,
    /// Lineage asks answered by a reading already made of the same input.
    pub lineage_shared: u64,
    /// Audience contexts built (`AudienceContext::load`: the bundle facts).
    pub contexts_built: u64,
    /// Context loads answered by the context of the store's generation.
    pub contexts_shared: u64,
    /// Peer standings read (a peer's owner, person, keys and nodes): once
    /// per peer per built context.
    pub standings_read: u64,
    /// Seat-lane gathers (`ask::seats`: one per owner, person or roster
    /// reading). Each asks for a scan; with a shared scan it is in-memory
    /// work over it plus the rows it loads.
    pub seat_gathers: u64,
}

/// The counts so far in this process.
#[must_use]
pub fn counters() -> Counters {
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    Counters {
        generations_seen: get(&GENERATIONS_SEEN),
        scans_built: get(&SCANS_BUILT),
        scans_shared: get(&SCANS_SHARED),
        lineage_reads: get(&LINEAGE_READS),
        lineage_shared: get(&LINEAGE_SHARED),
        contexts_built: get(&CONTEXTS_BUILT),
        contexts_shared: get(&CONTEXTS_SHARED),
        standings_read: get(&STANDINGS_READ),
        seat_gathers: get(&SEAT_GATHERS),
    }
}
