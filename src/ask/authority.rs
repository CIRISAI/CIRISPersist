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
    /// of two persons or of another one, or the row itself is malformed (one
    /// wire row under several crate rows). The row has no effect.
    No,
    /// It cannot be told yet. An answer is never dropped for that: whoever asks
    /// waits.
    NotYet {
        /// The row that is not held or not decided; the row asked about itself
        /// where its own past names no list for the key.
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
    let keys = vec![key.clone(), person.clone()];
    let p = match presented(dir, row, keys.clone(), standing).await? {
        Ok(p) => p,
        Err(e) if seats::is_split(&e, &row.id) => return Ok(Speaks::No),
        Err(e) => {
            return Ok(Speaks::NotYet {
                waits_on: waits_on(e, row.id)?,
            })
        }
    };
    match answer(&p, row, key, person) {
        Some(Voice::Person) => return Ok(Speaks::Yes),
        Some(Voice::NoOne) => return Ok(Speaks::No),
        Some(Voice::Itself) => {}
        // The row did not conclude: no answer was given.
        None => return Ok(Speaks::NotYet { waits_on: row.id }),
    }
    // No list in the row's own past names the key. The lists held beside the
    // row are read: named by another person's only, the key is that person's.
    // Named by this person's, or by none, it is not told yet.
    let others: Vec<Key> = seats::identities_named(&p, key)
        .into_iter()
        .filter(|o| o != key && o != person)
        .collect();
    let not_yet = Speaks::NotYet { waits_on: row.id };
    if others.is_empty() {
        return Ok(not_yet);
    }
    let keys = keys.into_iter().chain(others.iter().cloned()).collect();
    let p = match presented(dir, row, keys, standing).await? {
        Ok(p) => p,
        Err(e) => {
            waits_on(e, row.id)?;
            return Ok(not_yet);
        }
    };
    let law = p.law();
    let of_another = p.read(|sc, spec| {
        others
            .iter()
            .any(|o| seat::person_keys(sc, law, spec, o).contains(key))
    });
    Ok(if of_another { Speaks::No } else { not_yet })
}

/// The row, its past and the key lane of `keys`, presented; the erased and the
/// standing rows it lacks left out ([`stand_in`]).
async fn presented<D>(
    dir: &D,
    row: &PRow,
    keys: Vec<Key>,
    standing: &[RowId],
) -> Result<Result<Presented, AskError>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut dropped: BTreeSet<RowId> = BTreeSet::new();
    let mut over_names = false;
    loop {
        let over = if over_names {
            row.names
                .iter()
                .copied()
                .filter(|n| !dropped.contains(n))
                .collect()
        } else {
            vec![row.id]
        };
        let res = seats::presented_over_leaving_out(dir, over, keys.clone(), dropped.clone()).await;
        let Err(AskError::Waiting { lacks, .. }) = &res else {
            return Ok(res);
        };
        if !over_names && lacks.contains(&row.id) {
            over_names = true;
            continue;
        }
        if !stand_in(dir, row, lacks, standing, &mut dropped).await? {
            return Ok(res);
        }
        over_names = true;
    }
}

/// The row a reading that gave no answer waits on: the first one lacking, or
/// the one that is not decided or cannot be presented; `asked` where it names
/// none.
///
/// # Errors
/// A failed read is an error, never a wait.
pub(super) fn waits_on(e: AskError, asked: RowId) -> Result<RowId, rows::Error> {
    match e {
        AskError::Waiting { lacks, .. } => Ok(lacks.first().copied().unwrap_or(asked)),
        AskError::UndecidedAt { row, .. } | AskError::Present { row, .. } => Ok(row),
        AskError::Undecided { .. } => Ok(asked),
        e => Err(rows::Error::Directory(Box::new(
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

/// Whose voice the Kernel says the key is on the row.
enum Voice {
    /// The person's the row is signed as.
    Person,
    /// The key's own: no list in the row's past names it.
    Itself,
    /// Another person's, or no one's.
    NoOne,
}

/// The answer over the set presented; `None` where the row did not conclude.
/// The seat law concludes a row of its own families; a row it does not conclude
/// (a file, a grant, a withdrawal of one) is read as a plain row standing at
/// the same place: who signed a row never depends on what the row does.
fn answer(p: &Presented, row: &PRow, key: &Key, person: &Key) -> Option<Voice> {
    let with_row;
    let p = if p.rows().iter().any(|r| r.id == row.id) {
        p
    } else {
        with_row = p.with_row(row.clone());
        &with_row
    };
    let law = p.law();
    let ask = |p: &Presented| {
        p.read(|sc, spec| {
            let at = sc.g.idx(&row.id).filter(|&at| sc.concluded(at))?;
            Some(kernel_answer(sc, at, law, spec, key, person))
        })
    };
    ask(p).or_else(|| {
        ask(&p.mapped(|r| {
            if r.id == row.id {
                r.seat = SeatFacts::default();
            }
        }))
    })
}

/// The Kernel's `seat::author_person_at`, read as whose voice it is.
fn kernel_answer(
    c: &Concluded<'_, PRow>,
    at: usize,
    law: &SeatLaw,
    spec: &PersistCut<'_>,
    key: &Key,
    person: &Key,
) -> Voice {
    match seat::author_person_at(c, at, law, spec, key) {
        Some(p) if p == *person => Voice::Person,
        Some(p) if p == *key => Voice::Itself,
        Some(_) | None => Voice::NoOne,
    }
}
