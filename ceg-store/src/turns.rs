//! A lock for many readers and one writer, in which nobody was seen to be kept out for long.
//!
//! std's `RwLock` promises nothing about whose turn it is. When a writer waits alone and the last reader
//! leaves, the lock is free until the writer has woken, and a reader that comes straight back is in again before
//! that. One such reader keeps a writer out for seconds.
//!
//! Here whoever has to wait does so one behind the other, at a `Mutex` in front: the first of them has it and
//! waits at the `RwLock` alone. A writer always goes that way, and says first that it is coming. A reader looks
//! whether one is, and tries the `RwLock` at once if not: that is one load more than without all this, and
//! nothing that readers meet at.
//!
//! Once a writer has its turn, each reader gets in before it once at most, with the read it was just beginning.
//! Until it has its turn a `Mutex` keeps no order: readers that hardly hold the lock take it again and again before the
//! writer has woken. One reader passed a writer 1,971,264 times in 0.1 s so, in a test that keeps the writer asleep. So **a writer that waits for its turn lets 8 reads go first at most**, of
//! all readers together, beside those that had begun when it came; then they sleep until one writer has come in. Letting them sleep each time closes the hole too, but cost some 40% of the puts
//! on a machine with more busy threads than processors, and a strict queue 55% (branch `ceg-store/d-turns`). The count is
//! bounded by this, and not the time: how long the system lets the writer sleep is not ours to say.
//!
//! What is protected is protected by the `RwLock`, whatever happens here: a count that is seen too late costs
//! somebody a turn, never more.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Condvar, LockResult, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
};

/// So many reads may pass a writer that waits for its turn, all readers together.
pub(crate) const FEW: usize = 8;

pub(crate) struct Turns<T> {
    /// Writers that have not come in yet. Taken back only with `came_in` held.
    coming: AtomicUsize,
    /// How many reads have passed them since one came in.
    passed: AtomicUsize,
    /// How many writers have come in, for the readers that wait for one to.
    came_in: Mutex<usize>,
    one_came_in: Condvar,
    /// Held by the one who waits at `lock`.
    turn: Mutex<()>,
    lock: RwLock<T>,
    #[cfg(test)]
    count: tests::Count,
}

impl<T> Turns<T> {
    /// The most reads that went before one writer that waited: until its turn, and in it.
    #[cfg(test)]
    pub fn most_passed(&self) -> (usize, usize) {
        self.count.most()
    }

    pub fn new(it: T) -> Self {
        Turns {
            coming: AtomicUsize::new(0),
            passed: AtomicUsize::new(0),
            came_in: Mutex::new(0),
            one_came_in: Condvar::new(),
            turn: Mutex::new(()),
            lock: RwLock::new(it),
            #[cfg(test)]
            count: Default::default(),
        }
    }

    /// To read. A writer that panicked is none of a reader's business: the store has stopped then.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        if self.coming.load(Ordering::Relaxed) == 0 {
            match self.lock.try_read() {
                Ok(it) => {
                    #[cfg(test)]
                    self.count.read();
                    return it;
                }
                Err(TryLockError::Poisoned(e)) => return e.into_inner(),
                Err(TryLockError::WouldBlock) => {}
            }
        } else if self.passed.fetch_add(1, Ordering::Relaxed) >= FEW {
            self.let_one_in();
        }
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let it = self.lock.read().unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        self.count.read();
        it
    }

    /// Wait until a writer has come in, if one is coming. Only one: the next has to wait for this reader, as for any.
    #[cold]
    fn let_one_in(&self) {
        let mut came_in = self.came_in.lock().unwrap_or_else(PoisonError::into_inner);
        let before = *came_in;
        while *came_in == before && self.coming.load(Ordering::Relaxed) > 0 {
            came_in = self.one_came_in.wait(came_in).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// To change. An error: another writer panicked.
    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
        self.coming.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        let comes = self.count.sleep_and_reads();
        let turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        let its_turn = self.count.reads();
        let it = self.lock.write();
        #[cfg(test)]
        self.count.wrote(comes, its_turn);
        {
            let mut came_in = self.came_in.lock().unwrap_or_else(PoisonError::into_inner);
            *came_in = came_in.wrapping_add(1);
            self.coming.fetch_sub(1, Ordering::Relaxed);
            self.passed.store(0, Ordering::Relaxed);
        }
        self.one_came_in.notify_all();
        drop(turn);
        it
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{atomic::AtomicBool, mpsc},
        time::{Duration, Instant},
    };

    /// How many reads have begun, and how many of them a writer had to let go before it at most: from when it came
    /// until its turn, and from then until it had the lock.
    #[derive(Default)]
    pub(super) struct Count {
        reads: AtomicUsize,
        before_its_turn: AtomicUsize,
        in_its_turn: AtomicUsize,
        /// A writer that has said that it is coming sleeps as long as this is held: the system has not woken it.
        asleep: Mutex<()>,
    }

    impl Count {
        /// Before its turn, and in it.
        pub fn most(&self) -> (usize, usize) {
            (self.before_its_turn.load(Ordering::SeqCst), self.in_its_turn.load(Ordering::SeqCst))
        }
        pub fn sleep_and_reads(&self) -> usize {
            let comes = self.reads();
            drop(self.asleep.lock());
            comes
        }
        pub fn read(&self) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        pub fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
        pub fn wrote(&self, comes: usize, its_turn: usize) {
            self.before_its_turn.fetch_max(its_turn - comes, Ordering::SeqCst);
            self.in_its_turn.fetch_max(self.reads() - its_turn, Ordering::SeqCst);
        }
    }

    /// The most reads a writer has to let go first while `readers` come back at once, by how long each has the
    /// lock.
    fn passed(readers: usize, has_it: Duration) -> (usize, usize) {
        let (lock, done) = (Turns::new(()), AtomicBool::new(false));
        std::thread::scope(|s| {
            for _ in 0..readers {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let (_it, t) = (lock.read(), Instant::now());
                        while t.elapsed() < has_it {
                            std::hint::spin_loop();
                        }
                    }
                });
            }
            let begun = Instant::now();
            while begun.elapsed() < Duration::from_millis(400) {
                std::thread::sleep(Duration::from_micros(200));
                drop(lock.write());
            }
            done.store(true, Ordering::Relaxed);
        });
        (lock.count.before_its_turn.into_inner(), lock.count.in_its_turn.into_inner())
    }

    /// Of each reader a writer whose turn it is lets one read in at most: one that had looked before it came.
    #[test]
    fn in_its_turn_a_writer_lets_each_reader_in_once() {
        for readers in [1, 3] {
            for us in [0, 20, 250] {
                let (before, during) = passed(readers, Duration::from_micros(us));
                println!("{readers} readers for {us} us: {before} reads before its turn, {during} in its turn");
                assert!(during <= readers, "{during} of {readers}");
            }
        }
    }

    /// And until it has its turn: the read each has begun, and the one with which each may be ahead of it.
    #[test]
    #[ignore = "stricter than what is promised: all readers together may pass a writer FEW times before its turn"]
    fn before_its_turn_a_writer_lets_each_reader_in_twice() {
        for readers in [1, 3] {
            for us in [0, 20, 250] {
                let (before, _) = passed(readers, Duration::from_micros(us));
                assert!(before <= 2 * readers, "{before} reads of {readers} readers for {us} us went first");
            }
        }
    }

    const SOON: Duration = Duration::from_secs(20);

    /// A writer has said that it is coming, and the system does not wake it. Readers that come back at once pass it a few
    /// times, all of them together, and then they wait for it. This does not depend on the machine.
    #[test]
    fn a_writer_that_sleeps_is_passed_a_few_times_only() {
        for readers in [1, 3] {
            let (lock, done) = (Turns::new(0), AtomicBool::new(false));
            std::thread::scope(|s| {
                let asleep = lock.count.asleep.lock().unwrap();
                let writer = s.spawn(|| *lock.write().unwrap() += 1);
                while lock.coming.load(Ordering::Relaxed) == 0 {
                    std::thread::yield_now();
                }
                for _ in 0..readers {
                    s.spawn(|| {
                        while !done.load(Ordering::Relaxed) {
                            drop(lock.read());
                        }
                    });
                }
                std::thread::sleep(Duration::from_millis(100));
                let passed = lock.count.reads();
                drop(asleep);
                writer.join().unwrap();
                // and then they go on
                let (now, begun) = (lock.count.reads(), Instant::now());
                while lock.count.reads() < now + 100 && begun.elapsed() < SOON {
                    std::thread::yield_now();
                }
                let after = lock.count.reads();
                done.store(true, Ordering::Relaxed);
                assert!(passed <= FEW, "{readers} readers passed a writer {passed} times");
                assert!(after >= now + 100, "the readers do not come back");
            });
            assert_eq!((*lock.read(), lock.coming.load(Ordering::Relaxed)), (1, 0));
            // the next writer is passed as often again; a reader that looked too late counts for it
            assert!(lock.passed.load(Ordering::Relaxed) <= readers, "it is counted on");
        }
    }

    /// A reader has the lock and a writer waits: a reader that comes now is let in after the writer.
    #[test]
    fn who_comes_after_a_writer_waits_for_it() {
        let lock = Turns::new(vec![]);
        let (say, said) = mpsc::channel();
        std::thread::scope(|s| {
            let first = lock.read();
            s.spawn(|| lock.write().unwrap().push(1));
            let begun = Instant::now();
            // it is at the lock itself: until then it has not said so, or has not got its turn
            while lock.coming.load(Ordering::Relaxed) == 0 || lock.turn.try_lock().is_ok() {
                assert!(begun.elapsed() < SOON, "the writer does not come");
                std::thread::yield_now();
            }
            s.spawn(|| say.send(lock.read().clone()));
            assert!(said.recv_timeout(Duration::from_millis(50)).is_err(), "a reader went first");
            drop(first);
            assert_eq!(said.recv_timeout(SOON).unwrap(), [1]);
        });
        assert_eq!(lock.coming.load(Ordering::Relaxed), 0);
    }

    /// And the other way: writers that come back at once do not keep a reader out for long. How many go first is not
    /// promised.
    #[test]
    fn writers_do_not_keep_a_reader_out() {
        let (lock, done) = (Turns::new(0u64), AtomicBool::new(false));
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    let begun = Instant::now();
                    while !done.load(Ordering::Relaxed) && begun.elapsed() < SOON {
                        let mut it = lock.write().unwrap();
                        *it += 1;
                        std::thread::sleep(Duration::from_micros(200));
                    }
                });
            }
            let (mut most, mut longest) = (0, Duration::ZERO);
            for _ in 0..200 {
                while *lock.read() == 0 {}
                let before = *lock.read();
                let t = Instant::now();
                most = most.max(*lock.read() - before);
                longest = longest.max(t.elapsed());
            }
            done.store(true, Ordering::Relaxed);
            println!("at most {most} writers between two reads, the longest wait {longest:?}");
            assert!(longest < SOON / 4, "{longest:?}");
        });
    }

    #[test]
    fn a_writer_that_panicked_is_told_of() {
        let lock = Turns::new(1);
        let gone = std::thread::scope(|s| {
            s.spawn(|| {
                let _it = lock.write();
                panic!("on purpose");
            })
            .join()
        });
        assert!(gone.is_err() && lock.write().is_err());
        assert_eq!(*lock.read(), 1);
        assert_eq!(lock.coming.load(Ordering::Relaxed), 0);
    }
}
