//! **What stands behind a row**, as every reading of a room takes it (v63.11.0): the rows that it
//! waits for, those that they wait for, and so on.
//!
//! That is less than all it names. A change of a list of devices does not wait for the rows that it
//! only trusts, nor a window step over one for those that it only cites ([`super::trusted_names`]);
//! an occurrence does not wait for the build that it names; an act on content waits for that row and
//! not for what it names ([`super::act_targets`]); and the withdrawal of a file not for a file that is
//! gone ([`super::dropped_rows`]).
//!
//! The rows are read as they are stored: what a row names is in its bytes, proven or not. So no
//! proof is asked here, and the proof of a statement can ask this.

use super::{
    act_targets, dropped_rows, fam, member, names_of, rows, trusted_names, AskError, RowSet,
};
use super::{P_OCCURRENCE, P_WINDOW, ROLE_CITES, ROLE_TARGET};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::PRow;
use std::collections::{BTreeMap, BTreeSet};

/// What [`behind`] found, with what it was asked to keep of each row.
pub(crate) struct Behind<T> {
    /// The rows that are held.
    pub(crate) rows: BTreeMap<RowId, T>,
    /// Those that this node dropped whole, of which it kept the set (CC 2.7.10).
    pub(crate) gone: BTreeMap<RowId, T>,
    /// Signed objects that are no rows, a bundle say. They are held, and nothing is behind them.
    pub(crate) objects: BTreeSet<RowId>,
    /// Those that are not held, or not as a row yet: what else is behind them is not known.
    pub(crate) lacks: BTreeSet<RowId>,
    /// Those that were gone through: all that is behind each of these is here too. The content that
    /// an act is about is not among them, where nothing else leads to it.
    whole: BTreeSet<RowId>,
}

impl<T> Default for Behind<T> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            gone: BTreeMap::new(),
            objects: BTreeSet::new(),
            lacks: BTreeSet::new(),
            whole: BTreeSet::new(),
        }
    }
}

impl<T> Behind<T> {
    /// Whether `id` is among them.
    pub(crate) fn has(&self, id: &RowId) -> bool {
        self.rows.contains_key(id)
            || self.gone.contains_key(id)
            || self.objects.contains(id)
            || self.lacks.contains(id)
    }

    /// The ids of those that are here.
    pub(crate) fn ids(&self) -> BTreeSet<RowId> {
        let rows = self.rows.keys().chain(self.gone.keys());
        rows.chain(&self.objects).copied().collect()
    }

    fn len(&self) -> usize {
        self.rows.len() + self.gone.len() + self.objects.len() + self.lacks.len()
    }
}

/// How far [`behind`] goes.
pub(crate) struct Walk<'a> {
    /// What is left out, with all that is behind it.
    pub(crate) less: &'a (dyn Fn(&RowId) -> bool + Sync),
    /// The most rows; more are no answer.
    pub(crate) most: usize,
    /// Whether to end at the first that is lacking.
    pub(crate) to_a_gap: bool,
}

impl Walk<'_> {
    /// All of them, up to `most`.
    pub(crate) fn all(most: usize) -> Self {
        Self {
            less: &|_| false,
            most,
            to_a_gap: false,
        }
    }
}

/// **`from` and every row behind them**, as far as `walk` goes, and of each what `keep` takes of it.
/// `None` where they are too many.
///
/// # Errors
/// Read failures.
pub(crate) async fn behind<D, T>(
    dir: &D,
    from: &[RowId],
    walk: &Walk<'_>,
    keep: impl Fn(&PRow) -> T,
) -> Result<Option<Behind<T>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Behind::default();
    // what an act is about is met without what it names, unless it is met for another reason too
    let mut next: Vec<(RowId, bool)> = from.iter().map(|i| (*i, false)).collect();
    while let Some((id, as_a_target)) = next.pop() {
        if out.whole.contains(&id) || (as_a_target && out.has(&id)) || (walk.less)(&id) {
            continue;
        }
        let row = match stored(dir, &id).await? {
            Stored::Row(r) => {
                out.rows.insert(id, keep(&r));
                Some(r)
            }
            Stored::Object => {
                out.objects.insert(id);
                None
            }
            Stored::NoRowYet => {
                out.lacks.insert(id);
                None
            }
            Stored::Not => match crate::ask::takedown::stub_row(dir, &id).await? {
                Some(r) => {
                    out.gone.insert(id, keep(&r));
                    Some(Box::new(r))
                }
                None => {
                    out.lacks.insert(id);
                    None
                }
            },
        };
        if out.len() > walk.most {
            return Ok(None);
        }
        if walk.to_a_gap && !out.lacks.is_empty() {
            return Ok(Some(out));
        }
        let row = match row {
            Some(r) if as_a_target && act_targets::is_content(&r) => continue,
            Some(r) => r,
            None => {
                out.whole.insert(id);
                continue;
            }
        };
        out.whole.insert(id);
        let on = act_targets::targets(&row);
        let waits = waits_for(dir, &row).await?;
        next.extend(waits.into_iter().map(|n| (n, on.contains(&n))));
    }
    Ok(Some(out))
}

/// A row id as it is held.
enum Stored {
    /// The row, from its bytes.
    Row(Box<PRow>),
    /// A signed object that is no row.
    Object,
    /// Some statement of it, and not what makes it a row (its author's).
    NoRowYet,
    /// Nothing.
    Not,
}

async fn stored<D>(dir: &D, id: &RowId) -> Result<Stored, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let held = dir.edition2_voices(id).await;
    let held = held.map_err(|e| AskError::Directory(Box::new(e)))?;
    let voices: Vec<_> = (held.iter())
        .filter_map(|st| rows::decode_statement(st).ok())
        .collect();
    if voices.is_empty() {
        return Ok(if held.is_empty() {
            Stored::Not
        } else {
            Stored::Object
        });
    }
    let when = vec![None; voices.len()];
    let row = PRow::from_voices_as_stored(&voices, &when);
    Ok(row.map_or(Stored::NoRowYet, |r| Stored::Row(Box::new(r))))
}

/// Whether nothing is here of the row `id` that a reading could go on from.
async fn is_lacking<D>(dir: &D, id: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match stored(dir, id).await? {
        Stored::Row(_) | Stored::Object => false,
        Stored::NoRowYet => true,
        Stored::Not => crate::ask::takedown::stub_row(dir, id).await?.is_none(),
    })
}

/// The rows that `r` waits for.
async fn waits_for<D>(dir: &D, r: &PRow) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    // what a step over a list only cites is told from what it is a step over
    let mut over = RowSet::default();
    if fam(r, P_WINDOW) {
        for t in names_of(r, &[ROLE_TARGET]) {
            if let Stored::Row(opener) = stored(dir, &t).await? {
                over.rows.insert(t, *opener);
            }
        }
    }
    let mut out: Vec<RowId> = (r.names.iter().copied())
        .filter(|n| trusted_names::must_be_held(&over, r, n))
        .collect();
    if let Some(file) = dropped_rows::droppable_target(r) {
        if matches!(stored(dir, &file).await?, Stored::Not) {
            out.retain(|n| *n != file);
        }
    }
    if fam(r, P_OCCURRENCE) {
        // the build that it names: one it cites that is here, or else the one that is not
        let (mut build, mut not_here) = (None, Vec::new());
        for n in &out {
            let only_cited = r.refs.iter().all(|m| m.row != *n || m.role == ROLE_CITES);
            match stored(dir, n).await? {
                Stored::Row(b) if only_cited && rows::is_build_family(&b.family) => {
                    build = Some(*n);
                }
                Stored::Not if only_cited => not_here.push(*n),
                _ => {}
            }
        }
        let names_one = member(r, "build_manifest_hash").is_some();
        if let (None, true, [one]) = (build, names_one, &not_here[..]) {
            build = Some(*one);
        }
        out.retain(|n| Some(*n) != build);
    }
    Ok(out)
}

/// Whether all that is [`behind`] `names` is held. Not where more than `most` rows are behind them.
///
/// Of a room's head it is asked with each message. So each row of which it is so is remembered, and
/// of one of which it is not, a row that is lacking: as long as that one does not come it stays so.
///
/// # Errors
/// Read failures.
pub(crate) async fn all_behind_is_held<D>(
    dir: &D,
    names: &[RowId],
    most: usize,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let state = rows::proof_state(dir).await;
    let state = state.as_deref();
    let known = |id: &RowId| state.is_some_and(|k| k.knows_past_of(id));
    for name in names.iter().filter(|n| !known(n)) {
        if let Some(gap) = state.and_then(|k| k.gap_behind(name)) {
            if is_lacking(dir, &gap).await? {
                return Ok(false);
            }
        }
        let walk = Walk {
            less: &known,
            most,
            to_a_gap: true,
        };
        let Some(found) = behind(dir, std::slice::from_ref(name), &walk, |_| ()).await? else {
            return Ok(false);
        };
        if let Some(gap) = found.lacks.first() {
            if let Some(k) = state {
                k.note_gap(name, gap);
            }
            return Ok(false);
        }
        if let Some(k) = state {
            k.note_past_of(found.whole);
        }
    }
    Ok(true)
}
