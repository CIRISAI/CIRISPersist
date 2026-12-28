//! A lock for many readers and one writer, in which nobody is overtaken for long.
//!
//! std's `RwLock` promises nothing about whose turn it is. When a writer waits alone and the last reader
//! leaves, the lock is free until the writer has woken, and a reader that comes straight back is in again before
//! that. One such reader keeps a writer out for seconds.
//!
//! Here whoever has to wait does so one behind the other, at a `Mutex` in front: the first of them has it and
//! waits at the `RwLock` alone. A writer always goes that way, and says first that it is coming. A reader looks
//! whether one is, and tries the `RwLock` at once if not: that is one load more than without all this, and
//! nothing that readers meet at. So a writer lets in the readers that are there already, and of each other one
//! at most the read it was just beginning.
//!
//! What is protected is protected by the `RwLock`, whatever happens here: a count that is seen too late costs
//! somebody a turn, never more.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Condvar, LockResult, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
};

pub(crate) struct Turns<T> {
    /// Writers that have not come in yet. Taken back only with `came_in` held.
    coming: AtomicUsize,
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
    pub fn new(it: T) -> Self {
        Turns {
            coming: AtomicUsize::new(0),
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
        }
        self.let_one_in();
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let it = self.lock.read().unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        self.count.read();
        it
    }

    /// If a writer is coming, wait until one has come in. Only one: the next has to wait for this reader.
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
        let comes = self.count.reads();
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
    }

    impl Count {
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
    fn before_its_turn_a_writer_lets_each_reader_in_twice() {
        for readers in [1, 3] {
            for us in [0, 20, 250] {
                let (before, _) = passed(readers, Duration::from_micros(us));
                assert!(before <= 2 * readers, "{before} reads of {readers} readers for {us} us went first");
            }
        }
    }

    const SOON: Duration = Duration::from_secs(20);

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

    /// And the other way: writers that come back at once do not keep a reader out.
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
            let mut most = 0;
            for _ in 0..200 {
                while *lock.read() == 0 {}
                let before = *lock.read();
                most = most.max(*lock.read() - before);
            }
            done.store(true, Ordering::Relaxed);
            println!("at most {most} writers between two reads");
            assert!(most < 100, "{most}");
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
