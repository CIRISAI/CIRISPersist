//! v62.5.0 — **what the hot reads did**, counted per process, so a host can
//! export numbers (Server's OTLP endpoint) and a witness can count a cost
//! without a profile. Cumulative since the process started; nothing here
//! decides anything.

use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) static GENERATIONS_SEEN: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_BUILT: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_ADVANCED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCAN_ROWS_REFOLDED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_UNSHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static KEY_LANE_UNSETTLED: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROUTE_FEED_LANE_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_REREAD_UNVOUCHED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCANS_REREAD_MANY: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROWS_READ: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROWS_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static LINEAGE_READS: AtomicU64 = AtomicU64::new(0);
pub(crate) static LINEAGE_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static CONTEXTS_BUILT: AtomicU64 = AtomicU64::new(0);
pub(crate) static CONTEXTS_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static STANDINGS_READ: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEAT_GATHERS: AtomicU64 = AtomicU64::new(0);
/// v63.9.0 — seat readings answered from a kept one (`seats::kept_sets`), not gathered.
pub(crate) static SEAT_SETS_SHARED: AtomicU64 = AtomicU64::new(0);
/// Changes that ended every kept seat reading (`rows::change_of`): a row that is not held any
/// more or is no row; too many rows at once; too much behind them.
pub(crate) static SEAT_ENDS_GONE: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEAT_ENDS_MANY: AtomicU64 = AtomicU64::new(0);
pub(crate) static SEAT_ENDS_FAR: AtomicU64 = AtomicU64::new(0);
/// v63.6.0 (CIRISServer#1121) — sets of rows concluded in full, and those
/// answered from a conclusion kept for the same rows.
pub(crate) static SETS_CONCLUDED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SETS_CONCLUDED_SHARED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCAN_ROWS_VISITED: AtomicU64 = AtomicU64::new(0);
/// v62.8.0 — occurrence verdicts walked (not answered from the kept state).
pub(crate) static OCCURRENCE_VERDICTS: AtomicU64 = AtomicU64::new(0);

/// v62.8.0 — voice proofs run, and asks answered from the memo.
pub(crate) static PROOFS_RUN: AtomicU64 = AtomicU64::new(0);
pub(crate) static PROOF_MEMO_HITS: AtomicU64 = AtomicU64::new(0);
/// v62.8.0 — voice proofs that answered unproven (a held statement that is
/// not yet, or is not, a voice of its `iss`).
pub(crate) static PROOFS_UNPROVEN: AtomicU64 = AtomicU64::new(0);

/// v62.8.0 — statements held while the row that proves their signer was not
/// yet held: those the bounded queue let go (oldest first), and those whose
/// after-admission steps ran again when the proof landed.
pub(crate) static AWAITING_PROOF_DROPPED: AtomicU64 = AtomicU64::new(0);
pub(crate) static AWAITING_PROOF_RERUN: AtomicU64 = AtomicU64::new(0);
/// v63.1.0 — late-list retries run: a list row that arrived and left its
/// device in its person's list made the rows of that key conclude again.
pub(crate) static LATE_LIST_RETRIES: AtomicU64 = AtomicU64::new(0);
/// v63.1.0 — late-list rows whose list could not be judged yet (it waits on
/// a missing row, or the read failed); nothing asks again for those rows.
pub(crate) static LATE_LIST_UNJUDGED: AtomicU64 = AtomicU64::new(0);
/// v63.1.0 — held content grants that could not be projected into the
/// at-rest grant table, for whatever reason (a wrap algorithm the table does
/// not take, a store failure): held, not usable until projected.
pub(crate) static CONTENT_GRANTS_UNPROJECTED: AtomicU64 = AtomicU64::new(0);

/// v62.6.1 (CIRISPersist#1330) — gauges: what is held now, not a count.
pub(crate) static SCAN_ROWS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCAN_GENERATIONS_KEPT: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROW_CACHE_BYTES: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROW_CACHE_ROWS: AtomicU64 = AtomicU64::new(0);
pub(crate) static ROW_CACHE_EVICTED: AtomicU64 = AtomicU64::new(0);

/// v62.7.0 (CIRISPersist#1330) — the head cache's gauges and the reads that
/// went to the store's indexes.
pub(crate) static HEAD_CACHE_BYTES: AtomicU64 = AtomicU64::new(0);
pub(crate) static HEAD_CACHE_ROWS: AtomicU64 = AtomicU64::new(0);
pub(crate) static HEAD_CACHE_EVICTED: AtomicU64 = AtomicU64::new(0);
pub(crate) static INDEX_READS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn set(c: &AtomicU64, n: usize) {
    c.store(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

pub(crate) fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn add(c: &AtomicU64, n: usize) {
    c.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// The counts, read together (each is exact; the set is not one instant).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// v62.6.1 (gauge) — rows in the most recently kept scan.
    pub scan_rows: u64,
    /// v62.6.1 (gauge) — scan generations kept (at most 2).
    pub scan_generations_kept: u64,
    /// v62.6.1 (gauge) — the estimated bytes the row cache last written
    /// holds (its budget is 64 MiB).
    pub row_cache_bytes: u64,
    /// v62.6.1 (gauge) — the rows that cache holds.
    pub row_cache_rows: u64,
    /// v62.6.1 — rows the row cache let go, least recently used first, to
    /// stay within its budget.
    pub row_cache_evicted: u64,
    /// v62.7.0 (gauge) — the estimated bytes the head cache last written
    /// holds (its budget is 16 MiB).
    pub head_cache_bytes: u64,
    /// v62.7.0 (gauge) — the heads that cache holds.
    pub head_cache_rows: u64,
    /// v62.7.0 — heads that cache let go, least recently used first.
    pub head_cache_evicted: u64,
    /// v62.7.0 — reads of the store's own indexes made for the seat and
    /// audience lookups (`rows::heads`, `rows::select`): each one directory
    /// call, whatever the store holds.
    pub index_reads: u64,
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
    /// v62.5.1 — scans made by advancing a kept one over the rows that
    /// changed (`Scan::advanced`), not by reading the whole store.
    pub scans_advanced: u64,
    /// v62.5.1 — rows read again by those advances, in all.
    pub scan_rows_refolded: u64,
    /// v62.5.1 — whole-store scans asked through `Scan::shared` of a
    /// directory that keeps no generation (each one built, none shared). A
    /// caller of `Scan::of` itself is in `scans_built` alone.
    pub scans_unshared: u64,
    /// v62.7.0 (#1330) — key lanes whose store generation was still moving
    /// after the third run; the last run's answer was returned (no whole
    /// scan, no refusal).
    pub key_lane_unsettled: u64,
    /// v62.8.0 — key lanes the route-change feed did not re-examine because
    /// the lane read answered a bound (best effort: the page goes on).
    pub route_feed_lane_skipped: u64,
    /// v62.5.1 — whole scans read although a kept scan was there, because
    /// the store's change log could not vouch for it: the log no longer
    /// reached back, the kept scan was another store's, or a copy diverged.
    pub scans_reread_unvouched: u64,
    /// v62.5.1 — whole scans read although a kept scan was there, because
    /// more rows had changed than an advance takes (64, or a quarter of the
    /// scan). A whole scan in neither count is a first read (a boot).
    pub scans_reread_many: u64,
    /// v62.5.1 — rows `load_row` read from the directory (its voices
    /// fetched, hashed, decoded and presented).
    pub rows_read: u64,
    /// v62.5.1 — rows `load_row` answered from the kept state of a read
    /// door (`ask::rows::held`), with no directory read.
    pub rows_shared: u64,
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
    /// v63.9.0 — seat readings answered from one kept while no row came that could change
    /// it: no gather was made. With [`Self::seat_gathers`], how many were asked for.
    pub seat_sets_shared: u64,
    /// Changes that ended every kept seat reading, for a row that was erased or is a signed
    /// object.
    pub seat_ends_gone: u64,
    /// The same, for more rows at once than are looked at.
    pub seat_ends_many: u64,
    /// The same, for more rows behind the changed ones than are looked at.
    pub seat_ends_far: u64,
    /// Sets of rows concluded in full (the Kernel's seven steps).
    pub sets_concluded: u64,
    /// Sets answered from a conclusion kept for exactly the same rows.
    pub sets_concluded_shared: u64,
    /// v62.6.0 — rows the kept scan's lookups (`naming`, `descendants`,
    /// `over`, `of_family`, `key_lane`) looked at, in all. Each looks only at
    /// the rows it needs through the scan's indexes, so over one lookup this
    /// does not grow with the number of rows the store holds.
    pub scan_rows_visited: u64,
    /// v62.8.0 — the standing walks made to judge an occurrence that cites
    /// its build. One per occurrence while the kept state holds the verdict;
    /// a second seat lookup of the same key adds none.
    pub occurrence_verdicts: u64,
    /// v62.8.0 — voice proofs run (`ask::voice_gate`): a held statement
    /// judged a voice or not.
    pub proofs_run: u64,
    /// v62.8.0 — voice asks answered from the memo, no proof run.
    pub proof_memo_hits: u64,
    /// v62.8.0 — voice proofs that answered unproven.
    pub proofs_unproven: u64,
    /// v62.8.0 — statements the awaiting-proof queue let go, oldest first,
    /// to stay within its bounds (1024 statements, 32 MiB).
    pub awaiting_proof_dropped: u64,
    /// v62.8.0 — statements whose after-admission steps ran again because
    /// the row that proves their signer landed after them.
    pub awaiting_proof_rerun: u64,
    /// v63.1.0 — late-list retries run (a list row that really completed a
    /// device's place in its person's list).
    pub late_list_retries: u64,
    /// v63.1.0 — late-list rows whose list could not be judged yet.
    pub late_list_unjudged: u64,
    /// v63.1.0 — held content grants that could not be projected, for
    /// whatever reason.
    pub content_grants_unprojected: u64,
}

/// The counts so far in this process.
#[must_use]
pub fn counters() -> Counters {
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    Counters {
        scan_rows: get(&SCAN_ROWS),
        scan_generations_kept: get(&SCAN_GENERATIONS_KEPT),
        row_cache_bytes: get(&ROW_CACHE_BYTES),
        row_cache_rows: get(&ROW_CACHE_ROWS),
        row_cache_evicted: get(&ROW_CACHE_EVICTED),
        head_cache_bytes: get(&HEAD_CACHE_BYTES),
        head_cache_rows: get(&HEAD_CACHE_ROWS),
        head_cache_evicted: get(&HEAD_CACHE_EVICTED),
        index_reads: get(&INDEX_READS),
        generations_seen: get(&GENERATIONS_SEEN),
        scans_built: get(&SCANS_BUILT),
        scans_shared: get(&SCANS_SHARED),
        scans_advanced: get(&SCANS_ADVANCED),
        scan_rows_refolded: get(&SCAN_ROWS_REFOLDED),
        scans_unshared: get(&SCANS_UNSHARED),
        key_lane_unsettled: get(&KEY_LANE_UNSETTLED),
        route_feed_lane_skipped: get(&ROUTE_FEED_LANE_SKIPPED),
        scans_reread_unvouched: get(&SCANS_REREAD_UNVOUCHED),
        scans_reread_many: get(&SCANS_REREAD_MANY),
        rows_read: get(&ROWS_READ),
        rows_shared: get(&ROWS_SHARED),
        lineage_reads: get(&LINEAGE_READS),
        lineage_shared: get(&LINEAGE_SHARED),
        contexts_built: get(&CONTEXTS_BUILT),
        contexts_shared: get(&CONTEXTS_SHARED),
        standings_read: get(&STANDINGS_READ),
        seat_gathers: get(&SEAT_GATHERS),
        seat_sets_shared: get(&SEAT_SETS_SHARED),
        seat_ends_gone: get(&SEAT_ENDS_GONE),
        seat_ends_many: get(&SEAT_ENDS_MANY),
        seat_ends_far: get(&SEAT_ENDS_FAR),
        sets_concluded: get(&SETS_CONCLUDED),
        sets_concluded_shared: get(&SETS_CONCLUDED_SHARED),
        scan_rows_visited: get(&SCAN_ROWS_VISITED),
        occurrence_verdicts: get(&OCCURRENCE_VERDICTS),
        proofs_run: get(&PROOFS_RUN),
        proof_memo_hits: get(&PROOF_MEMO_HITS),
        proofs_unproven: get(&PROOFS_UNPROVEN),
        awaiting_proof_dropped: get(&AWAITING_PROOF_DROPPED),
        awaiting_proof_rerun: get(&AWAITING_PROOF_RERUN),
        late_list_retries: get(&LATE_LIST_RETRIES),
        late_list_unjudged: get(&LATE_LIST_UNJUDGED),
        content_grants_unprojected: get(&CONTENT_GRANTS_UNPROJECTED),
    }
}
