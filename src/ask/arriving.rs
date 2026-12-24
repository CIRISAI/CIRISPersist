//! v63.5.0 (CC 2.6.1.10) — **the disclosure sets that are arriving now.**
//!
//! A statement that presents a disclosure set is held first, and its set is
//! kept a moment later (keeping asks the row's audience, which reads the held
//! row). A peer served in between was sent the row bare, or with part of its
//! set, and passed it on so: "not yet" looked like "nobody here has it".
//!
//! Each door marks such a row BEFORE the statement is held and lets go once
//! the set was kept, or could not be. A serving read that finds the mark waits
//! for it, then reads again. The mark is memory only: it is about work running
//! in this process, and it ends when that work ends, on every path (it is let
//! go on drop).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::federation::edition2::names::RowId;

/// How long a serving read waits for a set that is arriving. Then the answer
/// is a wait ([`super::disclosures::DisclosureError::Arriving`]), never the
/// bare statement.
pub(crate) const WAIT: Duration = Duration::from_secs(10);

/// The rows whose sets are arriving, shared by the clones of one engine.
#[derive(Default)]
pub(crate) struct Arriving {
    rows: Mutex<BTreeMap<RowId, u32>>,
    /// Moves at every mark set and every mark let go: a read that saw it
    /// stand still overlapped neither.
    epoch: AtomicU64,
    ended: tokio::sync::Notify,
    /// A witness's pause between holding a statement and its steps.
    #[cfg(test)]
    pub(crate) pause_ms: AtomicU64,
}

/// One arriving set; let go on drop.
pub(crate) struct Mark {
    of: Arc<Arriving>,
    row: RowId,
}

/// The row of `statement` when it presents a disclosure set.
pub(crate) fn row_with_set(statement: &[u8]) -> Option<RowId> {
    let (_, set) = crate::federation::erasable::split(statement)?;
    if set.is_empty() {
        return None;
    }
    RowId::of_statement(statement)
}

impl Arriving {
    /// Mark the row of `statement`, when it presents a set.
    pub(crate) fn mark(self: &Arc<Self>, statement: &[u8]) -> Option<Mark> {
        row_with_set(statement).map(|row| self.mark_row(row))
    }

    /// Mark `row`.
    pub(crate) fn mark_row(self: &Arc<Self>, row: RowId) -> Mark {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        *rows.entry(row).or_insert(0) += 1;
        self.epoch.fetch_add(1, Ordering::SeqCst);
        Mark {
            of: Arc::clone(self),
            row,
        }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    pub(crate) fn holds(&self, row: &RowId) -> bool {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(row)
    }

    /// Wait until no set of `row` is arriving, at most `limit`. `false` when
    /// one still is.
    pub(crate) async fn settled(&self, row: &RowId, limit: Duration) -> bool {
        if !self.holds(row) {
            return true;
        }
        crate::host::rt::timeout(limit, async {
            loop {
                let ended = self.ended.notified();
                tokio::pin!(ended);
                // Registered before the look, so an end in between wakes it.
                ended.as_mut().enable();
                if !self.holds(row) {
                    return;
                }
                ended.await;
            }
        })
        .await
        .is_ok()
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        {
            let mut rows = self.of.rows.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(n) = rows.get_mut(&self.row) {
                *n -= 1;
                if *n == 0 {
                    rows.remove(&self.row);
                }
            }
            self.of.epoch.fetch_add(1, Ordering::SeqCst);
        }
        self.of.ended.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_row_is_settled_once_every_mark_of_it_is_let_go() {
        let a = Arc::new(Arriving::default());
        let (row, other) = (RowId([1; 32]), RowId([2; 32]));
        let short = Duration::from_millis(30);
        assert!(a.settled(&row, short).await, "nothing arrives");
        let first = a.mark_row(row);
        let second = a.mark_row(row);
        let before = a.epoch();
        assert!(!a.settled(&row, short).await, "two arrive");
        assert!(a.settled(&other, short).await, "another row does not wait");
        drop(first);
        assert!(!a.settled(&row, short).await, "one still arrives");
        let waiter = tokio::spawn({
            let a = Arc::clone(&a);
            async move { a.settled(&row, Duration::from_secs(20)).await }
        });
        tokio::time::sleep(short).await;
        drop(second);
        assert!(waiter.await.unwrap(), "the last end wakes the reader");
        assert!(!a.holds(&row));
        assert_eq!(a.epoch(), before + 2);
    }
}
