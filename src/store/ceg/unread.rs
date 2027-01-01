//! **What a call that deletes could not read** (`design/ceg-store/STEP2.md`, "A deletion and a statement that cannot be read"). To every reader a damaged
//! statement counts as missing. For a delete that is the wrong way round: it can rest on "no row says otherwise", and a missing row deletes too much; or the row
//! that was to go is passed over, and nobody hears that its bytes stay.
//!
//! So a call that deletes is made within [`CegBackend::deleting`], and each damaged statement that it met is noted.
//! - The end of a purge ([`Unread::keeps_from_deleting`]): what was met while the act was judged holds the first delete back. The judging begins when the
//!   header is read, and ends when the tombstones are, as for the record of the asking (`ASKED` in `erase.rs`).
//! - The cut of what is withdrawn ([`CegBackend::cutting`]): what was met since the cut was thought of holds each of its deletes back. The withdrawal may
//!   be of a key that was evicted, and the eviction is what cannot be read.
//! - Any other door says in its answer what it did not read ([`CegBackend::deleting`] gives it).
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use ceg_store::store::Text;
use ceg_store::types::Id;

use ceg_store::Error as StoreError;

use super::held::Statements;
use super::{spaces, CegBackend, CegStore, Failed};
use crate::federation::edition2::names::RowId;
use crate::federation::Error;

/// How the answer of an erasure begins that could not read every row ([`crate::Engine::delete_traces_for_agent_id_hash`]).
pub const ERASED_BUT_FOR_DAMAGED: &str = "ceg: erased, but for what damaged rows had";

#[derive(Debug, Default)]
struct Met {
    /// The damaged statements, in the order in which they were met. One can be there more than once.
    all: Vec<Id>,
    /// How many of them there were when the header of each act was read first, or when the act was asked for the last time. Judging one act reads the
    /// headers of others too, and its own more than once.
    since: BTreeMap<Id, usize>,
}

/// What one call met.
#[derive(Clone, Debug, Default)]
pub(super) struct Unread {
    met: Arc<Mutex<Met>>,
    /// This call cuts what a withdrawal names ([`CegBackend::cutting`]): the withdrawal, and the rows it withdraws.
    cuts: Option<Arc<BTreeSet<RowId>>>,
}

tokio::task_local! {
    static CALL: Unread;
}

thread_local! {
    /// The same on the thread that does the work of one read.
    static WORK: RefCell<Option<Unread>> = const { RefCell::new(None) };
}

/// The call that this task is in, if it deletes.
pub(super) fn call() -> Option<Unread> {
    CALL.try_with(Clone::clone).ok()
}

/// Do `work` on this thread for that call.
pub(super) fn within<T>(call: Option<Unread>, work: impl FnOnce() -> T) -> T {
    /// Takes the call away again, also where the work panics.
    struct Ends;
    impl Drop for Ends {
        fn drop(&mut self) {
            WORK.set(None);
        }
    }
    if call.is_none() {
        return work();
    }
    WORK.set(call);
    let _ends = Ends;
    work()
}

/// What is read here is about the damage itself, and no answer rests on it.
fn aside<T>(look: impl FnOnce() -> T) -> T {
    let call = WORK.take();
    let looked = look();
    WORK.set(call);
    looked
}

/// This held statement is damaged and was passed over.
pub(super) fn met(statement: Id) {
    WORK.with_borrow(|call| {
        if let Some(call) = call {
            call.met().all.push(statement);
        }
    });
}

impl Unread {
    fn met(&self) -> std::sync::MutexGuard<'_, Met> {
        self.met.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The header of this act is read: what comes is about it.
    pub(super) fn begins(&self, act: Id) {
        let mut met = self.met();
        let now = met.all.len();
        met.since.entry(act).or_insert(now);
    }

    /// An error if a statement that may bear on this act could not be read since it began, or since this was asked the last time.
    ///
    /// Not for each of them: a list is of the whole store, and a ruling on something else says nothing here. The index still knows what a damaged
    /// row was a ruling on.
    pub(super) fn keeps_from_deleting(
        &self,
        s: &Statements,
        act: &Id,
    ) -> Result<(), Failed<Error>> {
        let unread = {
            let mut met = self.met();
            let now = met.all.len();
            let since = met.since.insert(*act, now).unwrap_or(0);
            met.all[since..].iter().copied().collect::<BTreeSet<Id>>()
        };
        if unread.is_empty() {
            return Ok(());
        }
        let unread: Vec<Id> = unread.into_iter().collect();
        let mut may_say: Vec<RowId> = vec![];
        for damaged in aside(|| s.damaged(&unread))? {
            let of_another = damaged.family.as_deref().is_some_and(is_a_ruling)
                && !s
                    .naming_as(&RowId(*act), "target")?
                    .contains(&RowId(damaged.row));
            // of which nobody knows what it was about, and the host has seen it
            let is_let_go = damaged.family.is_none() && is_seen(s.store, &damaged.statement)?;
            if !of_another && !is_let_go {
                may_say.push(RowId(damaged.row));
            }
        }
        if may_say.is_empty() {
            return Ok(());
        }
        s.store.absence().deletion_waits(A_PURGE);
        Err(held_back(act, &may_say, DAMAGED).into())
    }
}

/// A ruling names the act that it is about as its target.
fn is_a_ruling(family: &str) -> bool {
    family == ciris_verify_core::namespace_match::family_id("reconsideration:{grounds}")
}

/// Can this damaged row say something of whether the withdrawal counts, or of what it withdraws? One of the seat law can: the key may have been evicted. So can one
/// that names the withdrawal or its target, and one of which nobody knows what it was about. A withdrawal of something else cannot, and one that is damaged would
/// stop every cut.
fn bears_on_a_cut(
    s: &Statements,
    damaged: &super::DamagedStatement,
    about: &BTreeSet<RowId>,
) -> Result<bool, StoreError> {
    let Some(family) = damaged.family.as_deref() else {
        return Ok(!is_seen(s.store, &damaged.statement)?);
    };
    let of_a_seat = crate::ask::seats::is_seat_family(family)
        || family == crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP;
    let row = RowId(damaged.row);
    let mut bears = of_a_seat || about.contains(&row);
    for named in about {
        bears = bears
            || s.store
                .namers(&named.0, usize::MAX)?
                .iter()
                .any(|h| h.row == row.0);
    }
    Ok(bears)
}

/// Bytes are about to be deleted, or the note that they are is about to be written. An error if a cut is under way that met a damaged row.
pub(super) fn a_cut_may_go_on<E: super::BackendError>(
    s: &Statements,
    call: Option<&Unread>,
) -> Result<(), Failed<E>> {
    let Some((call, about)) = call.and_then(|call| Some((call, call.cuts.as_ref()?))) else {
        return Ok(());
    };
    if let Some(of_no_list) = unseen_loss(s)? {
        s.store.absence().deletion_waits(A_CUT);
        let first = of_no_list.first().map(RowId::hex).unwrap_or_default();
        let n = of_no_list.len();
        return Err(Failed::Own(Box::new(E::backend(format!(
            "ceg: nothing is cut: {LOST} ({n} damaged, the first is the row {first})"
        )))));
    }
    let met: BTreeSet<Id> = call.met().all.iter().copied().collect();
    if met.is_empty() {
        return Ok(());
    }
    let met: Vec<Id> = met.into_iter().collect();
    let mut damaged = vec![];
    for it in aside(|| s.damaged(&met))? {
        if bears_on_a_cut(s, &it, about)? {
            damaged.push(it);
        }
    }
    let Some(first) = damaged.first() else {
        return Ok(());
    };
    s.store.absence().deletion_waits(A_CUT);
    Err(Failed::Own(Box::new(E::backend(format!(
        "ceg: nothing is cut: {DAMAGED} ({} in all, the first is the row {})",
        damaged.len(),
        hex::encode(first.row)
    )))))
}

/// **Statements were lost and nobody knows which, or one is damaged and nobody knows what it was about**, for the index was made again since. It may have
/// ended this act, and it is in no list, so the first delete waits until the host has said that it has seen this
/// ([`CegBackend::lost_statements_were_looked_at`]). What is found later is new.
pub(super) fn no_loss_is_unseen(s: &Statements, act: &Id) -> Result<(), Failed<Error>> {
    let Some(of_no_list) = unseen_loss(s)? else {
        return Ok(());
    };
    s.store.absence().deletion_waits(A_PURGE);
    Err(held_back(act, &of_no_list, LOST).into())
}

/// The rows of which nobody knows what they were about, and that the host has not seen. `None`: nothing was lost that it has not seen.
fn unseen_loss(s: &Statements) -> Result<Option<Vec<RowId>>, StoreError> {
    let mut of_no_list = vec![];
    for (statement, row) in of_no_family(s)? {
        // one that was offered again since is whole
        let whole = |v: ceg_store::store::Voice| !matches!(v.text, Text::Damaged);
        if !s.store.statement(&statement)?.is_none_or(whole) && !is_seen(s.store, &statement)? {
            of_no_list.push(RowId(row));
        }
    }
    let all_seen = losses_counted(s.store) <= losses_seen(s.store)?;
    Ok((!all_seen || !of_no_list.is_empty()).then_some(of_no_list))
}

/// So many losses of statements are counted by now, as the news tells them: at the open, and wherever the index was made again since.
fn losses_counted(store: &CegStore) -> usize {
    let since = store.index_news().into_iter().map(|n| n.counts.statements);
    since.fold(store.absence().statements_counted(), usize::max)
}

/// The damaged statements of no known family, each with its row. To find the family takes a walk over the whole index, and each delete asks this: so it is
/// looked for again only when one more was met or the index broke.
fn of_no_family(s: &Statements) -> Result<Vec<(Id, Id)>, StoreError> {
    let absence = s.store.absence();
    let known = absence.damaged_statements();
    if known.is_empty() {
        return Ok(vec![]);
    }
    let now = (known, s.store.index_news().len());
    if let Some(found) = absence.of_no_family(&now) {
        return Ok(found);
    }
    let damaged = aside(|| s.damaged(&now.0))?.into_iter();
    let found: Vec<(Id, Id)> = damaged
        .filter(|d| d.family.is_none())
        .map(|d| (d.statement, d.row))
        .collect();
    absence.are_of_no_family(now, found.clone());
    Ok(found)
}

fn seen_key(statement: &Id) -> Vec<u8> {
    [LOSSES_SEEN, statement].concat()
}

fn is_seen(store: &CegStore, statement: &Id) -> Result<bool, StoreError> {
    let key = seen_key(statement);
    let first = store.facts(spaces::DEVICE, &key, 1)?;
    Ok(first.first() == Some(&key))
}

/// So many losses of statements the host has seen. A note that is damaged says nothing, so all count as not seen.
fn losses_seen(store: &CegStore) -> Result<usize, StoreError> {
    let seen = match store.fact(spaces::DEVICE, LOSSES_SEEN) {
        Err(StoreError::Damaged { .. }) => None,
        seen => seen?,
    };
    let seen = seen.and_then(|b| <[u8; 8]>::try_from(b).ok());
    Ok(seen.map_or(0, |b| usize::try_from(u64::from_be_bytes(b)).unwrap_or(0)))
}

/// In the space of this device's settings: how many losses of statements the host has seen. And with a statement's id behind it, without a value: that it
/// has seen that this one is damaged.
const LOSSES_SEEN: &[u8] = b"losses of statements seen";

/// What waits, in [`super::News::waiting`].
const A_PURGE: &str =
    "the end of a purge: a row that could speak against it is damaged, or statements are lost";
const A_CUT: &str =
    "the cut of what is withdrawn: a row that could say that the withdrawal does not count is damaged, or statements are lost";
pub(super) const A_LAPSE: &str =
    "the lapse of a row that waits for more voices: one of its voices is damaged";
const DAMAGED: &str = "a held statement that may bear on this act is damaged and cannot be read; a peer that has it mends it";
const LOST: &str = "statements are lost, or damaged and nobody knows what they were about: one of them may bear on this act. Ask peers for what they have, and say that the \
                    loss was seen: Engine::lost_statements_were_looked_at";

/// As where a row is held that cannot be presented yet: it can be asked again, and nothing more is deleted meanwhile.
fn held_back(act: &Id, rows: &[RowId], reason: &str) -> Error {
    Error::PurgeRefused {
        token: crate::ask::takedown::token::WAITING,
        body: serde_json::json!({
            "notice_id": hex::encode(act),
            "lacks": [],
            "damaged": rows.iter().map(RowId::hex).collect::<Vec<_>>(),
            "reason": reason,
            "retryable": true,
        }),
    }
}

impl Statements<'_> {
    /// Is a voice of this row damaged? One that was put again since is not.
    pub(super) fn has_a_damaged_voice(&self, row: &RowId) -> Result<bool, StoreError> {
        let (mut damaged, mut whole) = (BTreeSet::new(), BTreeSet::new());
        for voice in self.store.row(&row.0)? {
            match voice.text {
                Text::Damaged => _ = damaged.insert(voice.held.statement),
                Text::Whole(_) => _ = whole.insert(voice.held.statement),
                Text::Erased => {}
            }
        }
        Ok(!damaged.is_subset(&whole))
    }

    /// **Whoever keeps a reading in memory reads these rows again**: a reading that was made while a row was damaged says that there is no such row, and
    /// would be believed without asking the store (`crate::ask::seats::KeptSets`). For who judges whether something is to be deleted.
    pub(super) fn damaged_rows_are_read_again(&self) -> Result<(), StoreError> {
        let known = self.store.absence().damaged_statements();
        let mut rows = BTreeSet::new();
        for id in &known {
            rows.extend(self.store.held(id)?.map(|h| RowId(h.row)));
        }
        if !rows.is_empty() {
            self.moved(rows);
        }
        Ok(())
    }
}

impl CegBackend {
    /// The host has seen so many losses of statements (`News::losses`), and that these are damaged, and does not wait for more to come back: a purge may
    /// end again. More losses than there are count as all. `false`: all of that was said before.
    pub(crate) async fn lost_statements_were_looked_at(
        &self,
        losses: usize,
        damaged: &[Id],
    ) -> Result<bool, Error> {
        let damaged = damaged.to_vec();
        self.statements("lost_statements_were_looked_at", move |s| {
            let _lock = s.lock();
            let mut new: Vec<(Vec<u8>, Vec<u8>)> = vec![];
            let now = losses.min(losses_counted(s.store));
            if now > losses_seen(s.store)? {
                new.push((LOSSES_SEEN.to_vec(), (now as u64).to_be_bytes().to_vec()));
            }
            for statement in &damaged {
                if !is_seen(s.store, statement)? {
                    new.push((seen_key(statement), vec![]));
                }
            }
            let changes: Vec<_> = (new.iter())
                .map(|(key, value)| ceg_store::log::Change {
                    space: spaces::DEVICE,
                    key,
                    value: Some(value),
                })
                .collect();
            if !changes.is_empty() {
                s.store.change(&changes)?;
            }
            Ok(!changes.is_empty())
        })
        .await
    }

    /// `cut` carries out what a withdrawal asks for. As [`Self::deleting`], and nothing is deleted once it has met a row that it could not read.
    ///
    /// `about`: the withdrawal, and the rows it withdraws.
    pub(crate) async fn cutting<T>(
        &self,
        about: BTreeSet<RowId>,
        cut: impl std::future::Future<Output = T>,
    ) -> T {
        if let Err(e) = self.damaged_rows_are_read_again().await {
            tracing::warn!(error = %e, "ceg: what is damaged could not be looked up before a cut");
        }
        // a cut within a cut is about what both are about
        let mut about = about;
        if let Some(outer) = call().and_then(|call| call.cuts) {
            about.extend(outer.iter().copied());
        }
        let unread = Unread {
            cuts: Some(Arc::new(about)),
            ..Unread::default()
        };
        let done = CALL.scope(unread.clone(), cut).await;
        // the sweep that this cut is a part of says it too
        if let Some(sweep) = call() {
            sweep.met().all.extend(unread.met().all.iter());
        }
        done
    }

    async fn damaged_rows_are_read_again(&self) -> Result<(), Error> {
        self.statements("cutting", |s| Ok(s.damaged_rows_are_read_again()?))
            .await
    }

    /// `call` deletes. With its answer: the held rows that it could not read, as far as they are damaged still. Without those of which nobody knows what
    /// they were about and that the host has seen.
    pub(crate) async fn deleting<T>(
        &self,
        call: impl std::future::Future<Output = T>,
    ) -> (T, Result<Vec<RowId>, Error>) {
        let unread = Unread::default();
        let done = CALL.scope(unread.clone(), call).await;
        let all: BTreeSet<Id> = unread.met().all.iter().copied().collect();
        let all: Vec<Id> = all.into_iter().collect();
        if all.is_empty() {
            return (done, Ok(vec![]));
        }
        let rows = self.statements("deleting", move |s| {
            let mut rows = vec![];
            for damaged in s.damaged(&all)? {
                if damaged.family.is_some() || !is_seen(s.store, &damaged.statement)? {
                    rows.push(RowId(damaged.row));
                }
            }
            Ok(rows)
        });
        (done, rows.await)
    }
}
