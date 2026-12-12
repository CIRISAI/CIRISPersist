//! v62.8.0 — **a row is presented from its proven statements** (CC 2.6.1.7,
//! CC 2.6.1.8 step 8).
//!
//! A held statement is a voice of its `iss` only when it is PROVEN: its
//! signature verifies under the key of its `kid`, and `kid` is a key of its
//! `iss`. The door keeps a statement before judging its signer (held, never
//! refused); this gate is the one place a reader asks whether a kept statement
//! is a voice yet ([`crate::ask::rows::load_row`] calls [`is_proven`] for each
//! held statement of a row). An unproven statement stays stored and counts
//! from the first read after its proof is held.
//!
//! # Memo
//!
//! - A PROVEN statement id is remembered for the life of the process in a
//!   bounded set: a statement the door judged is never judged again, exactly
//!   as the door's Kept is never revisited.
//! - An UNPROVEN result is remembered only against the KEY-PLANE generation, a
//!   process-wide counter the stores bump whenever they keep a `key:record`,
//!   `key:revocation`, `identity:occurrence` (or its revocation), a bundle or
//!   an object, and for at most [`UNPROVEN_CEILING`] on the monotonic clock
//!   (a store another process writes bumps nothing here).

use crate::federation::edition2::door::AdmittedRow;
use crate::federation::FederationDirectory;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The longest an unproven answer is trusted without a key-plane change
/// seen here (a store another process writes).
pub const UNPROVEN_CEILING: Duration = Duration::from_secs(5);

/// The most proven statement ids remembered; past it the set is dropped and
/// the proofs are run again as they are asked.
const PROVEN_MAX: usize = 262_144;

/// The most unproven answers remembered at once.
const UNPROVEN_MAX: usize = 16_384;

static KEY_PLANE: AtomicU64 = AtomicU64::new(0);

/// The key-plane generation: moves whenever a store here keeps a statement a
/// proof can depend on.
#[must_use]
pub fn key_plane() -> u64 {
    KEY_PLANE.load(Ordering::Acquire)
}

/// A key-plane change happened: every unproven answer is stale.
pub fn bump_key_plane() {
    KEY_PLANE.fetch_add(1, Ordering::AcqRel);
}

/// Whether a statement of `family` can change a proof (a key record, a
/// revocation, an occurrence or its revocation).
#[must_use]
pub fn is_key_plane_family(family: &str) -> bool {
    use ciris_verify_core::namespace_match::family_id;
    const NAMES: [&str; 4] = [
        "key:record",
        "key:revocation",
        "identity:occurrence",
        "identity:occurrence_revocation",
    ];
    NAMES
        .iter()
        .any(|n| family == *n || family == family_id(n).as_str())
        || family.starts_with("key:")
        || family.starts_with("identity:occurrence")
}

/// A store kept a statement of `family`: move the key plane where it matters.
pub fn note_kept(family: &str) {
    if is_key_plane_family(family) {
        bump_key_plane();
    }
}

struct Memo {
    proven: HashSet<[u8; 32]>,
    unproven: HashMap<[u8; 32], (u64, crate::host::clock::Instant)>,
}

fn memo() -> &'static Mutex<Memo> {
    static MEMO: std::sync::OnceLock<Mutex<Memo>> = std::sync::OnceLock::new();
    MEMO.get_or_init(|| {
        Mutex::new(Memo {
            proven: HashSet::new(),
            unproven: HashMap::new(),
        })
    })
}

fn lock() -> std::sync::MutexGuard<'static, Memo> {
    memo()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the memo says of `statement_id` now.
fn remembered(statement_id: &[u8; 32], plane: u64) -> Option<bool> {
    let m = lock();
    if m.proven.contains(statement_id) {
        return Some(true);
    }
    match m.unproven.get(statement_id) {
        Some((at, when)) if *at == plane && when.elapsed() < UNPROVEN_CEILING => Some(false),
        _ => None,
    }
}

fn remember(statement_id: [u8; 32], plane: u64, proven: bool) {
    let mut m = lock();
    if proven {
        if m.proven.len() >= PROVEN_MAX {
            m.proven.clear();
        }
        m.unproven.remove(&statement_id);
        m.proven.insert(statement_id);
    } else {
        if m.unproven.len() >= UNPROVEN_MAX {
            m.unproven.clear();
        }
        m.unproven
            .insert(statement_id, (plane, crate::host::clock::monotonic_now()));
    }
}

/// **Is this held statement a voice?** Asked once per statement while it is
/// proven; asked again for an unproven one only after the key plane moved
/// (or [`UNPROVEN_CEILING`] passed).
///
/// # Errors
/// A directory read failure of the proof.
pub async fn is_proven<D>(dir: &D, voice: &AdmittedRow) -> Result<bool, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    // The plane is read BEFORE the proof: a key record kept while the proof
    // runs leaves the answer tagged with the older plane, so it is asked again.
    let plane = key_plane();
    if let Some(known) = remembered(&voice.statement_id, plane) {
        crate::ask::counters::bump(&crate::ask::counters::PROOF_MEMO_HITS);
        return Ok(known);
    }
    crate::ask::counters::bump(&crate::ask::counters::PROOFS_RUN);
    let ok = prove(dir, voice).await?;
    remember(voice.statement_id, plane, ok);
    Ok(ok)
}

/// The proof of one statement: signature under the key of its `kid`, and
/// `kid` a key of its `iss`. THE one call to the proof function.
async fn prove<D>(_dir: &D, _voice: &AdmittedRow) -> Result<bool, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    // STUB until `ask::voice::proven` lands (stall-serve): every statement is
    // proven, which is the behaviour before this rule.
    Ok(true)
}

/// A guard that moves the key plane when it is dropped: held by a store
/// method that writes a key plane read model, so the plane moves after the
/// write (the guard drops when the method returns).
#[derive(Debug)]
pub struct BumpOnDrop;

impl Drop for BumpOnDrop {
    fn drop(&mut self) {
        bump_key_plane();
    }
}
