//! **What a call that deletes could not read** (`design/ceg-store/STEP2.md`, "A deletion and a statement that cannot be read"). To every reader a damaged
//! statement counts as missing. For a delete that is the wrong way round: it can rest on "no row says otherwise", and a missing row deletes too much; or the row
//! that was to go is passed over, and nobody hears that its bytes stay. SQLite gives an error in both cases.
//!
//! So a call that deletes is made within [`CegBackend::deleting`], and each damaged statement that it met is noted.
//! - The end of a purge ([`Unread::keeps_from_deleting`]): what was met while the act was judged holds the first delete back. The judging begins when the
//!   header is read, and ends when the tombstones are, as for the record of the asking (`ASKED` in `erase.rs`).
//! - Any other door says in its answer what it did not read ([`CegBackend::deleting`] gives it).
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use ceg_store::types::Id;

use ceg_store::Error as StoreError;

use super::held::Statements;
use super::CegBackend;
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
pub(super) struct Unread(Arc<Mutex<Met>>);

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
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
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
    ) -> Result<(), super::Failed<Error>> {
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
        for damaged in s.damaged(&unread)? {
            let of_another = damaged.family.as_deref().is_some_and(is_a_ruling)
                && !s
                    .naming_as(&RowId(*act), "target")?
                    .contains(&RowId(damaged.row));
            if !of_another {
                may_say.push(RowId(damaged.row));
            }
        }
        if may_say.is_empty() {
            return Ok(());
        }
        Err(held_back(act, &may_say).into())
    }
}

/// A ruling names the act that it is about as its target.
fn is_a_ruling(family: &str) -> bool {
    family == ciris_verify_core::namespace_match::family_id("reconsideration:{grounds}")
}

/// As where a row is held that cannot be presented yet: it can be asked again, and nothing more is deleted meanwhile.
fn held_back(act: &Id, rows: &[RowId]) -> Error {
    Error::PurgeRefused {
        token: crate::ask::takedown::token::WAITING,
        body: serde_json::json!({
            "notice_id": hex::encode(act),
            "lacks": [],
            "damaged": rows.iter().map(RowId::hex).collect::<Vec<_>>(),
            "reason": "a held statement that may bear on this act is damaged and cannot be read; a peer that has it mends it",
            "retryable": true,
        }),
    }
}

impl Statements<'_> {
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
    /// `call` deletes. With its answer: the held rows that it could not read, as far as they are damaged still.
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
            let damaged = s.damaged(&all)?.into_iter();
            Ok(damaged.map(|d| RowId(d.row)).collect())
        });
        (done, rows.await)
    }
}
