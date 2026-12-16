//! v63.1.0 -- **DOES THIS KEY STILL SPEAK FOR THE PERSON?** The one question
//! asked before a step that cannot be undone: does key `k`, on row `r`, speak
//! for person `p`, over everything this node holds now? ([`speaks_for`])
//!
//! `seat::statement_voice_at` reads a statement's voice over the row's OWN
//! past. This asks the Kernel's `seat::author_person_at`, which reads the same
//! voice and, beside it, every END of the key held here (a landed removal from
//! the person's list, a revocation): a row speaks for the person where each
//! end reaches it (the row is in the end's past, or the end names it under
//! `refs.trusted_through`, CC 3.3.6.4).
//!
//! Only [`Speaks::Yes`] acts. A row read as [`Speaks::No`] has no effect and is
//! left out of the reading. [`Speaks::NotYet`] waits on the row it names.
//!
//! WHO ASKS: a withdrawal ([`super::withdrawals`]), a key grant, a consent
//! grant, a setting, a contact, an owner binding, a file row, an in-room
//! binding. WHO DOES NOT: a takedown, a quarantine, a release or a verdict
//! (`seat::act_in_force`); the revocation of a consent
//! (`seat::author_revoker_at`: it blocks after the key is gone); a vote on a
//! counted row (judged at the row's own past).
//!
//! THE SET READ: the row, its past, and the key lane of every key in it (lists,
//! removals, revocations), presented by the door every seat reading uses
//! ([`seats::presented_over_leaving_out`]).

use super::seats::{self, AskError, Presented};
use super::withdrawals::stand_in;
use crate::ask::rows;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::layers::Concluded;
use crate::present::k5::seat::{self, SeatLaw};
use crate::present::seat::{PersistCut, SeatFacts};
use crate::present::{Key, PRow};
use std::collections::BTreeSet;

/// What [`speaks_for`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    /// The key speaks for the person on this row.
    Yes,
    /// It does not: an end of the key does not reach the row, the key is a key
    /// of two persons or of another one, or the reading is malformed. The row
    /// has no effect.
    No,
    /// It cannot be told yet.
    NotYet {
        /// The row that is not held; the row asked about itself where the
        /// person's list is not held to name the key.
        waits_on: RowId,
    },
}

/// **Does `key`, on `row`, speak for `person`,** as far as this node knows now?
/// `row` is held, or only offered (then its past is what it names). `standing`
/// are rows in the caller's hand that `row` may name and this node need not
/// hold (a withdrawal's target). An erased row stands in by its id and is not
/// missing.
///
/// # Errors
/// A read failure.
pub(crate) async fn speaks_for<D>(
    dir: &D,
    row: &PRow,
    key: &Key,
    person: &Key,
    standing: &[RowId],
) -> Result<Speaks, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut dropped: BTreeSet<RowId> = BTreeSet::new();
    let mut over_names = false;
    let read = loop {
        let over = if over_names {
            row.names
                .iter()
                .copied()
                .filter(|n| !dropped.contains(n))
                .collect()
        } else {
            vec![row.id]
        };
        let res = seats::presented_over_leaving_out(
            dir,
            over,
            vec![key.clone(), person.clone()],
            dropped.clone(),
        )
        .await;
        let Err(AskError::Waiting { lacks, .. }) = &res else {
            break res;
        };
        if !over_names && lacks.contains(&row.id) {
            over_names = true;
            continue;
        }
        if !stand_in(dir, row, lacks, standing, &mut dropped).await? {
            break res;
        }
        over_names = true;
    };
    match read {
        Ok(p) => Ok(answer(p, row, key, person)),
        Err(AskError::Waiting { lacks, .. }) => Ok(Speaks::NotYet {
            waits_on: lacks.first().copied().unwrap_or(row.id),
        }),
        Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => Ok(Speaks::No),
        Err(e) => Err(rows::Error::Directory(Box::new(
            crate::federation::Error::Backend(format!("whose key signed: {e}")),
        ))),
    }
}

/// [`speaks_for`] for several rows, each for the key and the person its
/// presenting statement states, in the order given.
///
/// # Errors
/// As [`speaks_for`].
pub(crate) async fn speak_for_authors<D>(
    dir: &D,
    rows: &[&PRow],
    standing: &[RowId],
) -> Result<Vec<Speaks>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(match r.voices.first() {
            Some(v) => speaks_for(dir, r, &v.key, &v.iss, standing).await?,
            None => Speaks::No,
        });
    }
    Ok(out)
}

/// The answer over the set presented. The seat law concludes a row of its own
/// families; a row it does not conclude (a file, a grant, a withdrawal of one)
/// is read as a plain row standing at the same place: who signed a row never
/// depends on what the row does.
fn answer(p: Presented, row: &PRow, key: &Key, person: &Key) -> Speaks {
    let p = if p.rows().iter().any(|r| r.id == row.id) {
        p
    } else {
        p.with_row(row.clone())
    };
    let law = p.law();
    let ask = |p: &Presented| {
        p.read(|sc, spec| {
            let at = sc.g.idx(&row.id).filter(|&at| sc.concluded(at))?;
            Some(kernel_answer(sc, at, law, spec, (key, person), row.id))
        })
    };
    ask(&p)
        .or_else(|| {
            ask(&p.mapped(|r| {
                if r.id == row.id {
                    r.seat = SeatFacts::default();
                }
            }))
        })
        .unwrap_or(Speaks::No)
}

/// The Kernel's `seat::author_person_at` read as the three answers. A key no
/// list in the row's past names speaks for itself there: where the person's
/// list held here has it live (`seat::person_keys`) it is the person's key, and
/// where no held list has it, that is not known yet.
fn kernel_answer(
    c: &Concluded<'_, PRow>,
    at: usize,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    (key, person): (&Key, &Key),
    row: RowId,
) -> Speaks {
    match seat::author_person_at(c, at, law, spec, key) {
        None => Speaks::No,
        Some(p) if p == *person => Speaks::Yes,
        Some(p) if p == *key => {
            if seat::person_keys(c, law, spec, person).contains(key) {
                Speaks::Yes
            } else {
                Speaks::NotYet { waits_on: row }
            }
        }
        Some(_) => Speaks::No,
    }
}
