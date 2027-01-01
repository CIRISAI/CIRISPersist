//! **When the node has written and then left the store alone, the store notes how far its logs go.** What a call confirmed is safe without
//! it. But that note, by which an open tells a loss from a cut, is up to 32 commits behind, and the store has no clock to bring it up by
//! itself. So whoever has one does it: this backend ([`ceg_store::store::Store::note_the_end`]).
//!
//! A write starts a thread, if none is waiting. It sleeps until nothing was written for [`QUIET`], has it noted, and ends. So a node that
//! is left alone has no thread here, and a burst of work costs one note: two syncs of one small file. The index is left alone; it is flushed
//! by the store itself every so many commits, and at an orderly stop (`Drop` of `OpenStore`). What waits for a write
//! ([`super::later`]) is written first.
//!
//! Not for a store that leaves nothing behind, nor on the simulated disk of a test, whose operations are counted.
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use super::OpenStore;

/// How long nothing was written before the note. Long enough that the writes of one act of a person, a message with its bytes and
/// receipts, are one burst; short enough that a phone that is put away has done it while the program still runs. How long a phone
/// lets it run then was not measured.
pub(super) const QUIET: Duration = Duration::from_secs(2);

/// The name in [`super::News::unfinished`].
const NOTE: &str = "the note of how far the logs go, of a store that is left alone";

/// What the waiting thread does now.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Wait(Duration),
    Note,
    /// Nothing is to be noted: the thread ends, and the next write starts another.
    End,
}

#[derive(Debug, Default)]
struct State {
    /// The last write that no note has covered.
    written: Option<Duration>,
    /// A thread waits.
    waits: bool,
    notes: u64,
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
            // before the note: a write beside it counts for the next one
            self.written = None;
            self.notes += 1;
            return Next::Note;
        }
        Next::Wait(left)
    }
}

/// Beside the store.
#[derive(Default)]
pub(super) struct Quiet {
    state: Arc<Mutex<State>>,
    /// Whose. Not set where nobody is to.
    open: OnceLock<Weak<OpenStore>>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> Duration {
    crate::host::clock::current().monotonic()
}

impl Quiet {
    /// From now on this is done for this store.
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
            tracing::warn!(error = %e, "ceg: no thread for a store that is left alone");
        }
    }

    /// How often it was noted here.
    #[cfg(any(test, feature = "ceg-under-test"))]
    pub(super) fn notes(&self) -> u64 {
        locked(&self.state).notes
    }
}

fn wait(state: &Mutex<State>, open: &Weak<OpenStore>) {
    loop {
        let next = locked(state).next(now());
        match next {
            Next::Wait(left) => std::thread::sleep(left),
            Next::Note => {
                // gone: it was flushed at its end
                let Some(open) = open.upgrade() else { return };
                let done = open.store.note_the_end();
                if let Err(e) = &done {
                    tracing::warn!(error = %e, "ceg: how far the logs go was not noted when the store was left alone");
                }
                let failed = done.err().map(|e| e.to_string());
                let left = u64::from(failed.is_some());
                open.store.absence().unfinished(NOTE, left, failed);
            }
            Next::End => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clock is the test's: `writes` in milliseconds, in order. When a note came, and how many threads there were.
    fn run(writes: &[u64], until: u64) -> (Vec<u64>, usize) {
        let (mut state, mut threads, mut notes) = (State::default(), 0, vec![]);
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
                    Next::Note => notes.push(ms),
                    Next::End => wakes = None,
                }
            }
        }
        (notes, threads)
    }

    #[test]
    fn one_note_when_the_store_is_left_alone() {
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
            let (notes, _) = run(&writes, 40_000);
            assert!(!notes.is_empty());
            let near = notes.windows(2).any(|w| w[1] - w[0] < quiet);
            assert!(!near, "{pause}: {notes:?}");
        }
    }

    /// Through the store, by the real clock: written, left alone, noted, and then no thread and no note more.
    #[tokio::test]
    async fn a_store_that_is_left_alone_has_it_noted() {
        use crate::store::ceg::{spaces, CegBackend};
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let quiet = |ceg: &CegBackend| {
            let q = ceg.open.store.quiet();
            let waits = locked(&q.state).waits;
            (q.notes(), waits)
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
        let read = |file| std::fs::read(folder.path().join(file)).unwrap();
        let before = (read("index"), read("confirmed"));
        for _ in 0..100 {
            if !quiet(&ceg).1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(quiet(&ceg), (1, false));
        assert!(read("confirmed") != before.1, "the store wrote it down");
        assert!(read("index") == before.0, "and nothing else");
        assert!(ceg.news().unfinished.is_empty());
        // one that leaves nothing behind has no thread
        let ceg = CegBackend::open_in_memory().await.unwrap();
        ceg.load_or_init_content_master().await.unwrap();
        assert_eq!(quiet(&ceg), (0, false));
    }
}
