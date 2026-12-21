//! **Rows waiting on a voice a person may give** (CIRISServer#1050): every
//! held row short of its count, or waiting on a named voice, where one of the
//! keys asked about may give a further voice.
//!
//! This read presents rows and decides nothing. The voices a root grant holds
//! are the Kernel's (`Root::grant_voices`, through
//! [`root::grant_in_force`]); the holders in force are the root lane's
//! ([`accord_root::holders_in_force`]); the count a trust root asks for is the
//! one the door counts a later bundle against
//! ([`genesis::root_count_needed`]); the strict majority a lifecycle row asks
//! for is the one every accord gate counts ([`crate::federation::admission::accord_threshold`]).
//! A root grant short of its voices is read by the Kernel
//! (`grant_count_short`); every other kind is a row the fold holds short of
//! its count. A row whose state cannot be read (a grant over no bundle in
//! force, for one) is left out: nothing is said of who may voice it.

use crate::ask::root::{self, ReaderAcks};
use crate::ask::seats::AskError;
use crate::ask::{accord_root, rows};
use crate::federation::edition2::fold::{self, reason};
use crate::federation::edition2::genesis;
use crate::federation::edition2::halt::FAMILY_LIFECYCLE;
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::{names_of, single, RowId};
use crate::federation::FederationDirectory;
use crate::present::root::{DELEGATES_TO, GRANT_DIMENSION, GRANT_FAMILY};
use crate::present::Key;
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What a pending row is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingKind {
    /// A root grant (`trust:confers:v1`) counted by the accord's holders.
    RootGrant {
        /// The one duty word of the grant's scope.
        scope: String,
        /// The grant's `projects`; empty when the row states none.
        projects: Vec<String>,
    },
    /// A lifecycle row of the accord's halt.
    AccordLifecycle {
        /// `confirmed` or `active` (a resumption).
        kind: String,
        /// The halt it names (`refs.target`).
        halt: Option<RowId>,
    },
    /// An owner binding: the bound node and its owner both voice it.
    OwnerBinding {
        /// The bound node (the row's `sub`).
        subject: Key,
        /// The owner (the row's `author`).
        owner: Key,
    },
    /// A later trust-root bundle held short of its count.
    SuccessorBundle {
        /// Its `version`.
        version: u64,
    },
    /// Any other held row short of its count. [`pending_for`] never lists one:
    /// the crate names no one who may voice it.
    Other,
}

/// One held row waiting on a voice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingVoice {
    /// The row (a bundle's object id for a successor bundle).
    pub row: RowId,
    /// The row's family.
    pub family: String,
    /// What it is.
    pub kind: PendingKind,
    /// The keys whose voices the row holds.
    pub voices_held: Vec<Key>,
    /// How many distinct voices its count asks for.
    pub voices_needed: usize,
    /// Every key that may still give a voice (the holders, or the bound node
    /// and the owner, that have not).
    pub who_may_voice: Vec<Key>,
}

/// **The held rows waiting on a voice that any of `keys` may give**, read at
/// the anchor of the lineage. A row is listed when it is short of its count
/// (or waits on a named voice) and a key of `keys` is among those who may
/// still voice it; each row names the voices it holds, how many its count
/// asks for, and everyone who may still voice it. Ordered by row id.
///
/// # Errors
/// [`AskError`]: a failed read, or holders that cannot be read.
pub async fn pending_for<D>(dir: &D, keys: &BTreeSet<Key>) -> Result<Vec<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    pending_for_at(dir, None, keys).await
}

/// [`pending_for`] with the holders and grants read for `reader` (a node's
/// acknowledgements).
///
/// # Errors
/// As [`pending_for`].
pub async fn pending_for_at<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    keys: &BTreeSet<Key>,
) -> Result<Vec<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // Every held row short of its count, paged.
    let mut short: Vec<fold::HeldReason> = Vec::new();
    let mut after: Option<RowId> = None;
    loop {
        let page = fold::held_rows_listed(dir, after.as_ref(), 1000).await?;
        let n = page.len();
        after = page.last().map(|h| h.row_id);
        short.extend(page.into_iter().filter(|h| {
            h.reason == reason::COUNT_SHORT
                || h.reason == crate::federation::malformed_row::GENESIS_BUNDLE_COUNT_UNMET
        }));
        if n < 1000 {
            break;
        }
    }
    let holders: Vec<Key> = accord_root::holders_in_force(dir, reader)
        .await
        .map_err(|_| AskError::Undecided {
            what: "the accord holders in force cannot be read",
        })?
        .into_iter()
        .map(|h| h.identity_ref)
        .collect();
    let successors: BTreeMap<RowId, genesis::HeldSuccessor> = genesis::held_successors(dir)
        .await?
        .into_iter()
        .map(|h| (h.object, h))
        .collect();
    let seats = holders.len();
    let mut out = Vec::new();
    // A root grant short of its voices is not held in the fold: the Kernel
    // reads it short (`grant_count_short`), so every held grant is asked.
    let seen: BTreeSet<RowId> = short.iter().map(|h| h.row_id).collect();
    for id in rows::rows_by_family(dir, GRANT_FAMILY).await? {
        if !seen.contains(&id) {
            if let Some(p) = of_grant(dir, reader, &id, &holders, seats).await? {
                if p.who_may_voice.iter().any(|k| keys.contains(k)) {
                    out.push(p);
                }
            }
        }
    }
    for h in short {
        let pending = if h.reason == reason::COUNT_SHORT {
            of_short_row(dir, reader, &h, &holders, seats).await?
        } else {
            successors.get(&h.row_id).map(|s| {
                let held: BTreeSet<&Key> = s.voices_held.iter().collect();
                PendingVoice {
                    row: s.object,
                    family: h.family.clone(),
                    kind: PendingKind::SuccessorBundle { version: s.version },
                    voices_held: s.voices_held.clone(),
                    voices_needed: s.voices_needed,
                    who_may_voice: holders
                        .iter()
                        .filter(|k| !held.contains(k))
                        .cloned()
                        .collect(),
                }
            })
        };
        if let Some(p) = pending {
            if p.who_may_voice.iter().any(|k| keys.contains(k)) {
                out.push(p);
            }
        }
    }
    out.sort_by_key(|p| p.row);
    out.dedup_by_key(|p| p.row);
    Ok(out)
}

/// The identity references that signed the held statements of `row`.
async fn signers<D>(dir: &D, row: &RowId) -> Result<BTreeSet<Key>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(row)
        .await?
        .iter()
        .filter_map(|b| statement_parts(b))
        .filter_map(|(p, _)| {
            p.get_int(15)
                .and_then(|c| c.get_int(1))
                .and_then(Value::as_text)
                .map(str::to_owned)
        })
        .collect())
}

fn minus(all: &[Key], held: &BTreeSet<Key>) -> Vec<Key> {
    all.iter().filter(|k| !held.contains(*k)).cloned().collect()
}

/// The reason the Kernel gives a root grant short of its voices.
const GRANT_COUNT_SHORT: &str = "grant_count_short";

/// A root grant the Kernel reads short of its count.
async fn of_grant<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    row: &RowId,
    holders: &[Key],
    seats: usize,
) -> Result<Option<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Ok(g) = root::grant_in_force(dir, reader, row).await else {
        return Ok(None);
    };
    if g.in_force != Err(GRANT_COUNT_SHORT) {
        return Ok(None);
    }
    let held: BTreeSet<Key> = g.voices;
    Ok(Some(PendingVoice {
        row: *row,
        family: GRANT_FAMILY.to_owned(),
        kind: PendingKind::RootGrant {
            scope: g.duty,
            projects: g.projects,
        },
        who_may_voice: minus(holders, &held),
        voices_held: held.into_iter().collect(),
        voices_needed: genesis::root_count_needed(holders.iter().map(String::as_str), seats),
    }))
}

/// A held `count_short` row, classified from its first statement.
async fn of_short_row<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    h: &fold::HeldReason,
    holders: &[Key],
    seats: usize,
) -> Result<Option<PendingVoice>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(bytes) = dir.edition2_voices(&h.row_id).await?.into_iter().next() else {
        return Ok(None);
    };
    let Some((protected, payload)) = statement_parts(&bytes) else {
        return Ok(None);
    };
    let text = |v: &Value, k: &str| v.get_text(k).and_then(Value::as_text).map(str::to_owned);
    let family = protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let row_type = protected
        .get_int(-70001)
        .and_then(Value::as_text)
        .unwrap_or_default();
    let dimension = text(&payload, "dimension").unwrap_or_default();
    if family == GRANT_FAMILY && dimension == GRANT_DIMENSION && row_type == DELEGATES_TO {
        return of_grant(dir, reader, &h.row_id, holders, seats).await;
    }
    if family == FAMILY_LIFECYCLE {
        let Some(kind) = dimension
            .strip_prefix("accord:lifecycle:")
            .and_then(|r| r.split(':').next())
            .filter(|k| matches!(*k, "confirmed" | "active"))
        else {
            return Ok(None);
        };
        let halt = names_of(&payload)
            .ok()
            .and_then(|n| single(&n, "target"))
            .map(|r| RowId(r.0));
        let held = signers(dir, &h.row_id).await?;
        return Ok(Some(PendingVoice {
            row: h.row_id,
            family,
            kind: PendingKind::AccordLifecycle {
                kind: kind.to_owned(),
                halt,
            },
            who_may_voice: minus(holders, &held),
            voices_held: held.into_iter().collect(),
            voices_needed: crate::federation::admission::accord_threshold(seats),
        }));
    }
    if crate::present::row::is_owner_binding(row_type, &family) {
        let sub = protected
            .get_int(15)
            .and_then(|c| c.get_int(2))
            .and_then(Value::as_text)
            .map(str::to_owned);
        let (Some(subject), Some(owner)) = (sub, text(&payload, "author")) else {
            return Ok(None);
        };
        let held = signers(dir, &h.row_id).await?;
        let who: Vec<Key> = [subject.clone(), owner.clone()]
            .into_iter()
            .filter(|k| !held.contains(k))
            .collect();
        return Ok(Some(PendingVoice {
            row: h.row_id,
            family,
            kind: PendingKind::OwnerBinding { subject, owner },
            voices_held: held.into_iter().collect(),
            voices_needed: 2,
            who_may_voice: who,
        }));
    }
    // Any other row is never listed (see `PendingKind::Other`).
    Ok(None)
}
