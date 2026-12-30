//! What a chain's writer and its readers have in common: the open segments and where the confirmed part
//! ends. A read takes nothing that is held during a sync.
use super::{
    chain::{Header, Kind, HEADER},
    record::{self, Body, Head, Seal},
    scan::Scanner,
};
use crate::{
    files::{File, Files},
    turns::Turns,
    types::At,
    Error, Result,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLockReadGuard, RwLockWriteGuard};

/// So many files are kept open.
const OPEN: usize = 32;

/// An open segment.
pub(super) struct Segment<F> {
    pub number: u32,
    pub file: F,
    pub name: String,
    /// When it was opened. It may have grown since.
    pub size: u32,
    /// `None`: both copies are damaged, or it was never finished.
    pub header: Option<Header>,
}

/// Which segments there are, and how much of the last one is confirmed.
#[derive(Clone, Copy)]
pub(super) struct Ends {
    pub first: u32,
    pub last: u32,
    pub len: u32,
}

pub(super) struct Shared<F: Files> {
    pub files: Arc<F>,
    pub kind: Kind,
    pub salt: u64,
    ends: Mutex<Ends>,
    /// Of a segment with two files the one that does not count: segment, generation. The new one while it is
    /// written, the old one while it goes.
    copy: Mutex<Option<(u32, u32)>>,
    /// The longest unused first.
    open: Mutex<Vec<Arc<Segment<F::File>>>>,
    /// Held to read by everyone who reads a record, and to write while one is overwritten or a segment
    /// changes its file. Never during a sync.
    gate: Turns<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name of a segment's file.
pub(super) fn name(kind: Kind, segment: u32, generation: u32) -> String {
    match (kind, generation % 2) {
        (Kind::Statements, 0) => format!("log-{segment:08}"),
        (Kind::Statements, _) => format!("log-{segment:08}-b"),
        (Kind::Own, _) => format!("own-{segment:08}"),
    }
}

/// Open a segment, or `None` if there is none, or one that was never finished. `copy` is opened only if there
/// is no other file: it may be on its way out, and not every system deletes a file somebody has open.
pub(super) fn find<F: Files>(
    files: &F,
    kind: Kind,
    segment: u32,
    copy: Option<(u32, u32)>,
) -> Result<Option<Segment<F::File>>> {
    let copy = copy.filter(|c| c.0 == segment).map(|c| name(kind, segment, c.1));
    let mut names: Vec<_> = (0..if kind == Kind::Statements { 2 } else { 1 }).map(|g| name(kind, segment, g)).collect();
    if names.first() == copy.as_ref() {
        // two at the most: a sort of these would be 4 KB in every program
        names.reverse();
    }
    let mut best: Option<Segment<F::File>> = None;
    for name in names {
        if best.is_some() && copy.as_ref() == Some(&name) {
            break;
        }
        let Some(file) = files.open(&name, false)? else { continue };
        let size = u32::try_from(file.size()?).unwrap_or(u32::MAX);
        let header = Header::read(&file)?.filter(|h| h.kind == kind && h.segment == segment);
        if header.is_none() && size <= HEADER {
            continue;
        }
        let of = |s: &Segment<F::File>| s.header.map(|h| h.generation);
        let s = Segment { number: segment, file, name, size, header };
        if best.as_ref().is_none_or(|b| of(b) < of(&s)) {
            best = Some(s);
        }
    }
    Ok(best)
}

impl<F: Files> Shared<F> {
    pub fn new(files: Arc<F>, kind: Kind, salt: u64, ends: Ends, copy: Option<(u32, u32)>) -> Self {
        let (ends, copy, open, gate) = (Mutex::new(ends), Mutex::new(copy), Mutex::default(), Turns::new(()));
        Shared { files, kind, salt, ends, copy, open, gate }
    }

    pub fn seal(&self, segment: u32) -> Seal {
        Seal { salt: self.salt, segment }
    }

    pub fn ends(&self) -> Ends {
        *lock(&self.ends)
    }

    /// Everything before this is confirmed: readers may have it.
    pub fn publish(&self, ends: Ends) {
        *lock(&self.ends) = ends;
    }

    /// A segment of the chain. One that should be there and is not is damage.
    pub fn segment(&self, n: u32) -> Result<Arc<Segment<F::File>>> {
        let copy = *lock(&self.copy);
        let mut open = lock(&self.open);
        if let Some(i) = open.iter().position(|s| s.number == n) {
            let s = open.remove(i);
            open.push(s);
        } else {
            let s = find(&*self.files, self.kind, n, copy)?;
            let s = s.ok_or_else(|| Error::Damaged { file: name(self.kind, n, 0), at: 0 })?;
            if open.len() >= OPEN {
                open.remove(0);
            }
            open.push(Arc::new(s));
        }
        open.last().cloned().ok_or(Error::Stopped)
    }

    pub fn close(&self, n: u32) {
        lock(&self.open).retain(|s| s.number != n);
    }

    /// Nobody reads a record while this is held. Hold it short, and never during a sync.
    pub fn alone(&self) -> RwLockWriteGuard<'_, ()> {
        self.gate.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn reading(&self) -> RwLockReadGuard<'_, ()> {
        self.gate.read()
    }

    /// Say which file of a segment does not count, or that there is only one. No reader has a
    /// file of that segment open after this.
    pub fn set_copy(&self, segment: u32, copy: Option<u32>) {
        let _alone = self.alone();
        *lock(&self.copy) = copy.map(|generation| (segment, generation));
        self.close(segment);
    }

    /// The segments before `first` are gone. No reader has one of them open after this.
    pub fn set_first(&self, first: u32) {
        let _alone = self.alone();
        lock(&self.ends).first = first;
        lock(&self.open).retain(|s| s.number >= first);
    }

    /// The end of what counts in a segment.
    pub fn end_of(&self, s: &Segment<F::File>) -> Result<u32> {
        let ends = self.ends();
        if s.number == ends.last {
            return Ok(ends.len);
        }
        Ok(u32::try_from(s.file.size()?).unwrap_or(u32::MAX))
    }

    /// Read one record and check it. Only what is confirmed is found.
    pub fn read(&self, at: At) -> Result<(Head, Body)> {
        for _ in 0..2 {
            let Some(b) = self.bytes(at)? else { break };
            // checked with the gate open: this can be long, and somebody may wait to overwrite something
            let Some(h) = record::decode(self.seal(at.segment), at.offset, &b).filter(|h| h.at == at) else { continue };
            match h.body(b.get(h.head_len as usize..).unwrap_or_default()) {
                Body::Damaged => {}
                body => return Ok((h, body)),
            }
        }
        Err(self.damaged(at))
    }

    /// Whether more is there of a record that was overwritten than what is kept of it.
    pub fn is_left(&self, h: &Head) -> Result<bool> {
        let b = self.bytes(h.at)?;
        Ok(b.is_none_or(|b| h.left(b.get(h.head_len as usize..).unwrap_or_default()).is_some()))
    }

    /// The bytes at a place, all from before an overwriting or all from after it. `None`: no confirmed record
    /// can be there.
    fn bytes(&self, at: At) -> Result<Option<Vec<u8>>> {
        let _reading = self.reading();
        let ends = self.ends();
        if at.segment < ends.first || at.segment > ends.last {
            return Ok(None);
        }
        let s = self.segment(at.segment)?;
        if u64::from(at.offset) + u64::from(at.len) > self.end_of(&s)?.into() {
            return Ok(None);
        }
        let mut b = vec![0; at.len as usize];
        let n = s.file.read_at(&mut b, at.offset.into())?;
        b.truncate(n);
        Ok(Some(b))
    }

    /// The error for a record that is not what the index says.
    pub fn damaged(&self, at: At) -> Error {
        let _reading = self.reading();
        let ends = self.ends();
        // a segment that was given up is not opened again, not even to learn its name: it is being deleted
        let there = (ends.first..=ends.last).contains(&at.segment);
        let s = there.then(|| self.segment(at.segment).ok()).flatten();
        let file = s.map_or_else(|| name(self.kind, at.segment, 0), |s| s.name.clone());
        Error::Damaged { file, at: at.offset.into() }
    }

    /// The log is closed. Whoever still has this reads nothing any more and has no file open.
    pub fn shut(&self) {
        let _alone = self.alone();
        *lock(&self.ends) = Ends { first: 1, last: 0, len: 0 };
        lock(&self.open).clear();
    }

    /// Everything in a segment.
    pub fn scan<'s>(&self, s: &'s Segment<F::File>, from: u32) -> Result<Scanner<'s, F::File>> {
        Ok(Scanner::new(&s.file, self.seal(s.number), from, self.end_of(s)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{log::Change, sim::SimFiles};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    /// The first open of all is killed after each step, the next process confirms a fact, and the power goes. The
    /// fact is there, so the file it is in had a safe name.
    #[test]
    fn a_first_open_that_was_killed() {
        let files = SimFiles::new();
        let open = |f: &SimFiles, m| {
            let (log, _) = crate::log::Log::open(Arc::new(f.clone()), Default::default(), Default::default())?;
            let mut at = m;
            log.walk(Default::default(), &NoRule, &mut |c| {
                at =
                    c.facts.iter().fold(at, |at, f| if let crate::index::Fact::Put(.., p) = f { Some(*p) } else { at });
                Ok(())
            })?;
            Ok::<_, Error>((log, at))
        };
        open(&files, None).unwrap();
        let steps = files.record();
        for after in 0..=steps.len() {
            let files = steps.killed(after);
            let (mut log, _) = open(&files, None).unwrap();
            log.change(&[Change { space: 1, key: b"a", value: Some(b"b") }], &|_, _| Ok(None)).unwrap();
            let record = files.record();
            for variant in 0..8 {
                let disk = record.disk(record.len(), variant, &mut crate::sim::Rng(variant));
                let (log, at) = open(&SimFiles::from_disk(disk, false), None).unwrap();
                assert_eq!(log.fact(at.unwrap(), 1, b"a").unwrap(), b"b", "after {after}, disk {variant}");
            }
        }
    }

    /// A process is killed while it makes a segment, the next one confirms a row in it, and the power goes. The note
    /// says which segment is the newest: when that one is lost it is told of.
    #[test]
    fn a_new_segment_that_was_killed_is_noted() {
        let settings = crate::log::Settings { statements: 2048, ..Default::default() };
        let open = |f: &SimFiles| crate::log::Log::open(Arc::new(f.clone()), settings, Default::default());
        let put = |log: &mut crate::log::Log<SimFiles>, i: u8| {
            let put = crate::types::Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[i; 700] };
            log.put(&[put], &NoRule).unwrap().entries[0].at.segment
        };
        let files = SimFiles::new();
        let mut log = open(&files).unwrap().0;
        assert_eq!(put(&mut log, 1), 1);
        let from = files.record().len();
        assert_eq!(put(&mut log, 2), 2);
        drop(log);
        let steps = files.record();
        for after in from..=steps.len() {
            let files = steps.killed(after);
            let segment = put(&mut open(&files).unwrap().0, 3);
            let record = files.record();
            for variant in 0..12 {
                let mut disk = record.disk(record.len(), variant, &mut crate::sim::Rng(variant));
                let name = format!("log-{segment:08}");
                disk.0.remove(&name).unwrap();
                let log = open(&SimFiles::from_disk(disk, false)).unwrap().0;
                let damage = log.walk(Default::default(), &NoRule, &mut |_| Ok(())).unwrap();
                assert!(damage.iter().any(|d| d.file == name), "after {after}, disk {variant}: {damage:?}");
            }
        }
    }

    /// A tidying is killed after each step, or one of its syncs fails, and a bit is wrong behind the segment, so nobody
    /// can say whether the log has the word that it is done. The next open takes the new file, and the power goes. The
    /// segment is there.
    #[test]
    fn a_tidying_that_was_killed_with_damage_behind_it() {
        let settings = crate::log::Settings { statements: 4096, ..Default::default() };
        let open = |f: &SimFiles| crate::log::Log::open(Arc::new(f.clone()), settings, Default::default());
        let made = || {
            let files = SimFiles::new();
            let mut log = open(&files).unwrap().0;
            let mut at = vec![];
            for i in 0..12u8 {
                let put = crate::types::Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &[i; 700] };
                at.push(log.put(&[put], &NoRule).unwrap().entries[0].at);
            }
            log.erase(&[0; 32], &at[..1], &NoRule).unwrap();
            // so that the erasure is not the last commit, for which the open writes to the new file
            log.put(&[crate::types::Put { statement: [99; 32], row: [99; 32], first_held: 1, bytes: b"x" }], &NoRule)
                .unwrap();
            let (from, behind) = (files.record().len(), at[6]);
            assert!(behind.segment > 1 && behind.segment < log.covers().0.segment);
            (files, log, from, behind)
        };
        let (files, mut log, from, behind) = made();
        log.tidy(1, log.covers().0).unwrap().unwrap();
        drop(log);
        let steps = files.record();
        let killed = (from..=steps.len()).map(|after| (steps.killed(after), after));
        // where no sync comes any more nothing fails
        let failed = (from..steps.len()).filter_map(|at| {
            let (files, mut log, ..) = made();
            files.fail_at(at as u64, crate::sim::Fault::Sync);
            // the process ends at the error, and nothing is given up
            let covers = log.covers().0;
            let done = log.begin_tidy(1, covers).and_then(|mut t| {
                while t.step()? {}
                log.finish_tidy(&mut t).map(drop)
            });
            drop(log);
            files.heal();
            done.is_err().then_some((files, at))
        });
        for (files, after) in killed.chain(failed) {
            assert!(files.damage(&format!("log-{:08}", behind.segment), behind.offset.into(), 1));
            drop(open(&files).unwrap());
            let record = files.record();
            for variant in 0..12 {
                let disk = record.disk(record.len(), variant, &mut crate::sim::Rng(variant));
                let log = open(&SimFiles::from_disk(disk, false)).unwrap().0;
                let mut rows = 0;
                let damage = log
                    .walk(Default::default(), &NoRule, &mut |c| {
                        let sound = |e: &&crate::types::Entry| {
                            log.statement(e.at, &e.statement).is_ok_and(|s| s.bytes.is_some())
                        };
                        rows += c.entries.iter().filter(sound).count();
                        Ok(())
                    })
                    .unwrap();
                // the one bit, and nothing of the segment that was tidied
                let other = damage.iter().find(|d| d.file.starts_with("log-00000001"));
                assert!(other.is_none(), "after {after}, disk {variant}: {other:?}");
                assert!(rows >= 10, "after {after}, disk {variant}: {rows} rows");
            }
        }
    }

    /// Somebody reads one long record again and again and nothing between, and the log changes all the same: few reads go
    /// before one change that waits. That is counted at the lock. How long 1000 changes take says nothing of it: with 8 busy
    /// threads beside on 4 processors 200 to 360 came in 5 s, and not more than one read had gone before any of them.
    #[test]
    fn a_reader_that_comes_back_at_once_does_not_stop_the_log() {
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
        let settings = crate::log::Settings { facts: 8 << 20, ..Default::default() };
        let mut log = crate::log::Log::open(Arc::new(SimFiles::new()), settings, Default::default()).unwrap().0;
        let c =
            log.change(&[Change { space: 1, key: b"a", value: Some(&vec![1; 2 << 20]) }], &|_, _| Ok(None)).unwrap();
        let crate::index::Fact::Put(.., at) = c.facts[0] else { panic!() };
        let own = log.reader().own;
        let (done, reads) = (AtomicBool::new(false), AtomicUsize::new(0));
        let mut changes = 0;
        std::thread::scope(|s| {
            s.spawn(|| {
                // it ends by itself, so that a log that is kept out is told of
                let begun = std::time::Instant::now();
                while !done.load(Relaxed) && begun.elapsed() < LIMIT {
                    assert!(own.bytes(at).unwrap().is_some());
                    reads.fetch_add(1, Relaxed);
                }
            });
            while reads.load(Relaxed) == 0 {
                std::thread::yield_now();
            }
            let begun = std::time::Instant::now();
            while changes < 1000 && begun.elapsed() < LIMIT {
                // each one comes while a read is under way
                let before = reads.load(Relaxed);
                while reads.load(Relaxed) == before && begun.elapsed() < LIMIT {
                    std::thread::yield_now();
                }
                drop(own.alone());
                changes += 1;
            }
            println!(
                "{changes} changes in {:.1?} beside {reads:?} reads, {:?}",
                begun.elapsed(),
                own.gate.most_passed()
            );
            done.store(true, Relaxed);
        });
        let (before, during) = own.gate.most_passed();
        // the one read that had begun when the change came goes too
        assert!(
            changes > 0 && before <= crate::turns::FEW + 1 && during <= 1,
            "{before} and {during} beside {changes}"
        );
    }

    struct NoRule;
    impl crate::types::Rule for NoRule {
        fn version(&self) -> u64 {
            1
        }
        fn read(&self, _: &[u8]) -> crate::types::Reading {
            Default::default()
        }
    }

    /// A reader found a fact overwritten, and before it says so the fact's segment is given up.
    #[test]
    fn a_segment_that_was_given_up_stays_closed() {
        let files = Arc::new(SimFiles::new());
        let settings = crate::log::Settings { facts: 2048, ..Default::default() };
        let mut log = crate::log::Log::open(files, settings, Default::default()).unwrap().0;
        for i in 0..5 {
            log.change(&[Change { space: 1, key: &[i], value: Some(&[i; 900]) }], &|_, _| Ok(None)).unwrap();
        }
        let own = log.reader().own;
        own.set_first(3);
        for segment in 1..=5 {
            let e = own.damaged(At { segment, offset: 1024, len: 100 });
            assert!(matches!(e, Error::Damaged { file, .. } if file == format!("own-{segment:08}")));
        }
        let open: Vec<u32> = lock(&own.open).iter().map(|s| s.number).collect();
        assert!(open.contains(&4) && open.iter().all(|n| *n >= 3), "{open:?}");
        drop(log);
        assert!(lock(&own.open).is_empty());
    }

    #[test]
    fn noted_files_list_what_the_files_in_them_list() {
        let files = Noted(SimFiles::new(), Mutex::default());
        files.open("bytes/ab/one", true).unwrap().unwrap();
        assert_eq!(files.names("bytes/ab").unwrap(), Some(vec!["one".to_owned()]));
        assert_eq!(files.names("bytes").unwrap(), files.0.names("bytes").unwrap());
    }

    /// Files that remember which were opened.
    struct Noted(SimFiles, Mutex<Vec<String>>);

    impl Files for Noted {
        type File = <SimFiles as Files>::File;
        fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
            lock(&self.1).push(name.into());
            self.0.open(name, create)
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.delete(name)
        }
        fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
            self.0.names(folder)
        }
        fn free_space(&self) -> Result<Option<u64>> {
            self.0.free_space()
        }
        fn durability(&self) -> crate::files::Durability {
            self.0.durability()
        }
    }

    /// Of a segment with two files the one that does not count is not opened, for it may be on its way out.
    #[test]
    fn the_file_that_goes_is_not_opened() {
        let files = Noted(SimFiles::new(), Mutex::default());
        for generation in [2, 3] {
            let header =
                Header { kind: Kind::Statements, segment: 1, generation, previous_end: 0, salt: 1, next: 1, end: 0 };
            let f = files.0.open(&name(Kind::Statements, 1, generation), true).unwrap().unwrap();
            f.write_at(&header.encode(), 0).unwrap();
        }
        for (copy, counts) in [(2, 3), (3, 2)] {
            lock(&files.1).clear();
            let s = find(&files, Kind::Statements, 1, Some((1, copy))).unwrap().unwrap();
            assert_eq!(s.header.unwrap().generation, counts);
            assert_eq!(*lock(&files.1), [name(Kind::Statements, 1, counts)]);
        }
    }
}
