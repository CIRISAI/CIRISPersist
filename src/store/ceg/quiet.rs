//! **When the node has written and then left the store alone, the store is flushed.** What a call confirmed is safe without it. But the
//! store's own word of how far its logs go, by which an open tells a loss from a cut, is up to 32 commits behind, and the store has no clock
//! to bring it up by itself. So whoever has one does it: this backend.
//!
//! A write starts a thread, if none is waiting. It sleeps until nothing was written for [`QUIET`], flushes, and ends. So a node that is
//! left alone has no thread here, and a burst of work costs one flush. While a node writes without a pause no flush comes from here;
//! the store's own come every so many commits. At an orderly stop the store is flushed too (`Drop` of `OpenStore`).
//!
//! Not for a store that leaves nothing behind, nor on the simulated disk of a test, whose operations are counted.
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use super::OpenStore;

/// How long nothing was written before the flush. Long enough that the writes of one act of a person, a message with its bytes and
/// receipts, are one burst; short enough that a phone that is put away has done it while the program still runs. How long a phone
/// lets it run then was not measured.
pub(super) const QUIET: Duration = Duration::from_secs(2);

/// The name in [`super::News::unfinished`].
const FLUSH: &str = "the flush of a store that is left alone";

/// What the waiting thread does now.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Wait(Duration),
    Flush,
    /// Nothing is to be flushed: the thread ends, and the next write starts another.
    End,
}

#[derive(Debug, Default)]
struct State {
    /// The last write that no flush has covered.
    written: Option<Duration>,
    /// A thread waits.
    waits: bool,
    flushes: u64,
}

impl State {
    /// A write has returned. Is a thread to be started?
    fn wrote(&mut self, now: Duration) -> bool {
        self.written = Some(now);
        !std::mem::replace(&mut self.waits, true)
    }

    fn next(&mut self, now: Duration) -> Next {
        let Some(written) = self.written else {
            self.waits = false;
            return Next::End;
        };
        let left = (written + QUIET).saturating_sub(now);
        if left.is_zero() {
            // before the flush: a write beside it counts for the next one
            self.written = None;
            self.flushes += 1;
            return Next::Flush;
        }
        Next::Wait(left)
    }
}

/// Beside the store.
#[derive(Default)]
pub(super) struct Quiet {
    state: Arc<Mutex<State>>,
    /// Whom to flush. Not set where nobody is to.
    open: OnceLock<Weak<OpenStore>>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> Duration {
    crate::host::clock::current().monotonic()
}

impl Quiet {
    /// From now on this store is flushed when it is left alone.
    pub(super) fn begin(&self, open: &Arc<OpenStore>) {
        _ = self.open.set(Arc::downgrade(open));
    }

    /// A write has returned, whatever it says.
    pub(super) fn wrote(&self) {
        let Some(open) = self.open.get() else { return };
        if !locked(&self.state).wrote(now()) {
            return;
        }
        let (state, open) = (Arc::clone(&self.state), Weak::clone(open));
        let thread = std::thread::Builder::new().name("ceg-quiet".to_owned());
        if let Err(e) = thread.spawn(move || wait(&state, &open)) {
            // nothing confirmed is at stake, and the next write tries again
            locked(&self.state).waits = false;
            tracing::warn!(error = %e, "ceg: no thread for the flush of a store that is left alone");
        }
    }

    /// How often it was flushed here.
    #[cfg(any(test, feature = "ceg-under-test"))]
    pub(super) fn flushes(&self) -> u64 {
        locked(&self.state).flushes
    }
}

fn wait(state: &Mutex<State>, open: &Weak<OpenStore>) {
    loop {
        let next = locked(state).next(now());
        match next {
            Next::Wait(left) => std::thread::sleep(left),
            Next::Flush => {
                // gone: it was flushed at its end
                let Some(open) = open.upgrade() else { return };
                let done = open.store.flush();
                if let Err(e) = &done {
                    tracing::warn!(error = %e, "ceg: the store was not flushed when it was left alone");
                }
                let failed = done.err().map(|e| e.to_string());
                let left = u64::from(failed.is_some());
                open.store.absence().unfinished(FLUSH, left, failed);
            }
            Next::End => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clock is the test's: `writes` in milliseconds, in order. When a flush came, and how many threads there were.
    fn run(writes: &[u64], until: u64) -> (Vec<u64>, usize) {
        let (mut state, mut threads, mut flushes) = (State::default(), 0, vec![]);
        // when the thread wakes
        let mut wakes = None;
        for ms in 0..until {
            if writes.contains(&ms) && state.wrote(Duration::from_millis(ms)) {
                threads += 1;
                wakes = Some(ms);
            }
            while wakes == Some(ms) {
                match state.next(Duration::from_millis(ms)) {
                    Next::Wait(left) => wakes = Some(ms + u64::try_from(left.as_millis()).unwrap()),
                    Next::Flush => flushes.push(ms),
                    Next::End => wakes = None,
                }
            }
        }
        (flushes, threads)
    }

    #[test]
    fn one_flush_when_the_store_is_left_alone() {
        let quiet = u64::try_from(QUIET.as_millis()).unwrap();
        assert_eq!(run(&[], 20_000), (vec![], 0), "nothing was written");
        assert_eq!(run(&[10], 20_000), (vec![10 + quiet], 1));
        assert_eq!(run(&[10, 20, 900], 20_000), (vec![900 + quiet], 1));
        let two = run(&[10, 9000], 20_000);
        assert_eq!(two, (vec![10 + quiet, 9000 + quiet], 2));
    }

    /// Written without a pause: none until it ends. And with pauses of any length never two within the time.
    #[test]
    fn never_more_often_than_the_time_allows() {
        let quiet = u64::try_from(QUIET.as_millis()).unwrap();
        let without_a_pause: Vec<u64> = (0..10_000).step_by(100).collect();
        assert_eq!(run(&without_a_pause, 20_000).0, [9900 + quiet]);
        for pause in [quiet - 1, quiet, quiet + 1, quiet + 700] {
            let writes: Vec<u64> = (0..30_000)
                .step_by(usize::try_from(pause).unwrap())
                .collect();
            let (flushes, _) = run(&writes, 40_000);
            assert!(!flushes.is_empty());
            let near = flushes.windows(2).any(|w| w[1] - w[0] < quiet);
            assert!(!near, "{pause}: {flushes:?}");
        }
    }

    /// Through the store, by the real clock: written, left alone, flushed, and then no thread and no flush more.
    #[tokio::test]
    async fn a_store_that_is_left_alone_is_flushed() {
        use crate::store::ceg::{spaces, CegBackend};
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let quiet = |ceg: &CegBackend| {
            let q = ceg.open.store.quiet();
            let waits = locked(&q.state).waits;
            (q.flushes(), waits)
        };
        let put = ceg.store("test", |store| {
            Ok(store.change(&[ceg_store::log::Change {
                space: spaces::DEVICE,
                key: b"a",
                value: Some(b"1"),
            }])?)
        });
        let put: Result<(), crate::store::Error> = put.await;
        put.unwrap();
        assert_eq!(quiet(&ceg), (0, true));
        let index = || std::fs::read(folder.path().join("index")).unwrap();
        let before = index();
        for _ in 0..100 {
            if !quiet(&ceg).1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(quiet(&ceg), (1, false));
        assert!(index() != before, "the store wrote it down");
        assert!(ceg.news().unfinished.is_empty());
        // one that leaves nothing behind has no thread
        let ceg = CegBackend::open_in_memory().await.unwrap();
        ceg.load_or_init_content_master().await.unwrap();
        assert_eq!(quiet(&ceg), (0, false));
    }
}
