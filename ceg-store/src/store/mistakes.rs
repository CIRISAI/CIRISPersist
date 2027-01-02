//! Six mistakes a store like this one can have, each of which the tests must find. Never in a normal build.
//!
//! The log and the index know nothing of them. They are planted between the log and its files
//! ([`MistakenFiles`]) and in the order in which the store calls the two.
use super::{Store, Writer};
use crate::{
    files::{Durability, File, Files},
    index::{Commit, Index},
    types::{At, Id, Put, Rule},
    Error, Result,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What the store does wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mistake {
    /// The log's syncs do nothing.
    NoSync,
    /// The index is told of a commit, and flushed, before the log has synced it.
    IndexFirst,
    /// The log believes every record that looks like one, whatever its checksums say.
    NoChecksum,
    /// Statements put together are written one after the other.
    HalfACommit,
    /// An erased text is overwritten at once, and the log is not told that it was erased.
    ErasureWithoutRecord,
    /// The index is told of an erasure, and flushed, before the text is overwritten.
    IndexPastErasure,
}

impl Mistake {
    /// All of them.
    pub const ALL: [Mistake; 6] = [
        Mistake::NoSync,
        Mistake::IndexFirst,
        Mistake::NoChecksum,
        Mistake::HalfACommit,
        Mistake::ErasureWithoutRecord,
        Mistake::IndexPastErasure,
    ];
}

/// What is held back until [`MistakenFiles::let_go`].
#[derive(Clone, Copy, PartialEq)]
enum Hold {
    Nothing,
    Syncs,
    /// The first write over bytes that are there, and all that comes after it.
    Overwriting,
    Everything,
}

type Late = Box<dyn FnOnce() -> Result<()> + Send>;

struct Held {
    hold: Hold,
    late: Vec<Late>,
}

/// The files of the log, with a mistake between it and them.
///
/// The lock on `held` is never held over a write or a sync of the real file: one thread may have to wait in there
/// until another has written, and that one asks for this lock first.
pub struct MistakenFiles<F: Files> {
    files: Arc<F>,
    mistake: Option<Mistake>,
    held: Arc<Mutex<Held>>,
}

/// One of them.
pub struct MistakenFile<T: File> {
    file: Arc<T>,
    mistake: Option<Mistake>,
    held: Arc<Mutex<Held>>,
    segment: Option<u32>,
}

impl<F: Files> MistakenFiles<F> {
    pub(super) fn new(files: Arc<F>, mistake: Option<Mistake>) -> Self {
        let held = Arc::new(Mutex::new(Held { hold: Hold::Nothing, late: vec![] }));
        MistakenFiles { files, mistake, held }
    }

    fn hold(&self, hold: Hold) {
        lock(&self.held).hold = hold;
    }

    fn let_go(&self) -> Result<()> {
        let late = {
            let mut held = lock(&self.held);
            held.hold = Hold::Nothing;
            std::mem::take(&mut held.late)
        };
        late.into_iter().try_for_each(|op| op())
    }
}

fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<F: Files> Files for MistakenFiles<F> {
    type File = MistakenFile<F::File>;

    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        let segment = name.strip_prefix("log-").or(name.strip_prefix("own-")).and_then(|n| n.get(..8)?.parse().ok());
        let file = self.files.open(name, create)?;
        let of = |file| MistakenFile { file: Arc::new(file), mistake: self.mistake, held: self.held.clone(), segment };
        Ok(file.map(of))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> Durability {
        self.files.durability()
    }
}

impl<T: File> File for MistakenFile<T> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let (Some(Mistake::NoChecksum), Some(segment)) = (self.mistake, self.segment) else {
            return self.file.read_at(buf, at);
        };
        let mut all = vec![0; self.file.size()? as usize];
        let n = self.file.read_at(&mut all, 0)?;
        all.truncate(n);
        believe(&mut all, segment);
        let from = all.get(at as usize..).unwrap_or_default();
        let n = from.len().min(buf.len());
        buf[..n].copy_from_slice(&from[..n]);
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut held = lock(&self.held);
        if held.hold == Hold::Overwriting && at < self.file.size()? {
            held.hold = Hold::Everything;
        }
        if held.hold == Hold::Everything {
            let (file, buf) = (self.file.clone(), buf.to_vec());
            held.late.push(Box::new(move || file.write_at(&buf, at)));
            return Ok(());
        }
        drop(held);
        self.file.write_at(buf, at)
    }

    fn sync(&self) -> Result<()> {
        if self.mistake == Some(Mistake::NoSync) {
            return Ok(());
        }
        let mut held = lock(&self.held);
        if matches!(held.hold, Hold::Syncs | Hold::Everything) {
            let file = self.file.clone();
            held.late.push(Box::new(move || file.sync()));
            return Ok(());
        }
        drop(held);
        self.file.sync()
    }

    fn truncate(&self, len: u64) -> Result<()> {
        self.file.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.file.size()
    }
}

fn number(b: &[u8], at: usize) -> usize {
    b.get(at..at + 4).map_or(0, |b| b.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b)))
}

/// Give every record of a segment, as `log/mod.rs` writes it down, the checksums of what is there.
fn believe(all: &mut [u8], segment: u32) {
    let Some(salt) = all.get(24..32).map(<[u8]>::to_vec) else { return };
    let mut at = 1024;
    while at + 40 <= all.len() {
        let (len, head, body) = (number(all, at + 4), number(all, at + 8), number(all, at + 12));
        let sane = all[at] == 0xCE && head >= 40 && len >= head && body <= len - head && len <= all.len() - at;
        if !sane {
            at += 8;
            continue;
        }
        let r = &mut all[at..at + len];
        if r[24..40] == [0; 16] {
            let crc = crc32fast::hash(&r[head..head + body]);
            r[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        let mut c = crc32fast::Hasher::new();
        c.update(&salt);
        c.update(&segment.to_le_bytes());
        c.update(&(at as u32).to_le_bytes());
        c.update(&r[..20]);
        c.update(&r[40..head]);
        r[20..24].copy_from_slice(&c.finalize().to_le_bytes());
        at += len.next_multiple_of(8);
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Keep statements with the mistake that is planted; `None`: it is not one about this.
    pub(super) fn keep_wrongly(&self, w: &mut Writer<F>, new: &[Put]) -> Option<Result<()>> {
        match self.settings.mistake? {
            Mistake::HalfACommit => Some(new.iter().try_for_each(|p| {
                let commit = w.log.put(&[*p], &self.rule)?;
                self.tell(w, &commit)
            })),
            Mistake::IndexFirst => Some(self.index_before(w, Hold::Syncs, |log, rule| log.put(new, rule))),
            _ => None,
        }
    }

    /// The same for an erasure.
    pub(super) fn overwrite_wrongly(&self, w: &mut Writer<F>, row: &Id, places: &[At]) -> Option<Result<()>> {
        match self.settings.mistake? {
            Mistake::ErasureWithoutRecord => Some(self.zeros(places).and_then(|()| {
                let (covers, covers_facts) = w.log.covers();
                self.tell(w, &Commit { erased: vec![*row], covers, covers_facts, ..Commit::default() })
            })),
            Mistake::IndexPastErasure => {
                Some(self.index_before(w, Hold::Overwriting, |log, rule| log.erase(row, places, rule)))
            }
            _ => None,
        }
    }

    /// Change the log, but tell the index and flush it before what is held back is done.
    fn index_before(
        &self,
        w: &mut Writer<F>,
        hold: Hold,
        change: impl FnOnce(&mut crate::log::Log<super::LogFiles<F>>, &R) -> Result<Commit>,
    ) -> Result<()> {
        self.mistaken.hold(hold);
        let told = change(&mut w.log, &self.rule).and_then(|commit| {
            self.tell(w, &commit)?;
            self.flush_index(w)
        });
        self.mistaken.let_go().and(told)
    }

    /// Zeros over the bodies of these records.
    fn zeros(&self, places: &[At]) -> Result<()> {
        for at in places {
            for b in ["", "-b"] {
                let Some(file) = self.files.open(&format!("log-{:08}{b}", at.segment), false)? else { continue };
                if file.size()? < u64::from(at.offset) + u64::from(at.len) {
                    continue;
                }
                let mut r = vec![0; at.len as usize];
                file.read_at(&mut r, at.offset.into())?;
                let head = number(&r, 8);
                let body = r.len().checked_sub(head).ok_or(Error::Invalid("not a record"))?;
                file.write_at(&vec![0; body], u64::from(at.offset) + head as u64)?;
                file.sync()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimFiles;

    /// The store tells of files that no record names by asking through this.
    #[test]
    fn it_lists_what_the_files_in_it_list() {
        let inner = Arc::new(SimFiles::new());
        for name in ["index", "bytes/ab/one", "bytes/ab/two"] {
            inner.open(name, true).unwrap().unwrap();
        }
        let files = MistakenFiles::new(inner.clone(), None);
        for (folder, many) in [("", 2), ("bytes", 1), ("bytes/ab", 2), ("none", 0)] {
            let names = files.names(folder).unwrap();
            assert_eq!(names, inner.names(folder).unwrap());
            assert_eq!(names.unwrap().len(), many, "{folder}");
        }
    }
}
