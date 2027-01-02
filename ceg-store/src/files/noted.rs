//! Files that note where they are written to, while somebody copies them ([`crate::store::Copying`]).
//!
//! The note is made when the write is done, whatever came of it, and before whoever asked for it goes on. So who keeps the changes out and asks then has all of them,
//! and who asks while one is under way hears of it the next time.
use super::{Durability, File, Files};
use crate::Result;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

/// Places of a file, each from and to, in no order. The end may lie behind that of the file.
pub(crate) type Places = Vec<(u64, u64)>;
/// All of it.
pub(crate) const ALL: (u64, u64) = (0, u64::MAX);
/// More places of one file are noted as one.
const MOST: usize = 1 << 14;

/// What was written, by the name of the file. `None`: nobody asks.
#[derive(Clone, Default)]
pub(crate) struct Notes(Arc<Mutex<Option<HashMap<String, Places>>>>);

impl Notes {
    /// What was written since this was last asked. `None`: nothing was noted until now. `go_on`: note what comes from here on.
    pub fn take(&self, go_on: bool) -> Option<HashMap<String, Places>> {
        let next = go_on.then(HashMap::new);
        std::mem::replace(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner), next)
    }

    fn add(&self, name: &str, from: u64, to: u64) {
        let mut notes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(notes) = &mut *notes else { return };
        if !notes.contains_key(name) {
            notes.insert(name.to_owned(), vec![]);
        }
        let Some(places) = notes.get_mut(name) else { return };
        match places.last_mut() {
            // as a log and a piece are written
            Some(last) if (last.0..=last.1).contains(&from) => last.1 = last.1.max(to),
            _ => places.push((from, to)),
        }
        if places.len() > MOST {
            let all = places.iter().fold((from, to), |all, p| (all.0.min(p.0), all.1.max(p.1)));
            *places = vec![all];
        }
    }
}

/// The files, and what is noted of them.
pub(crate) struct Noted<F> {
    pub files: Arc<F>,
    pub notes: Notes,
}

impl<F> Noted<F> {
    pub fn new(files: Arc<F>) -> Self {
        Noted { files, notes: Notes::default() }
    }
}

/// One of them.
pub(crate) struct NotedFile<T> {
    file: T,
    name: String,
    notes: Notes,
}

impl<F: Files> Files for Noted<F> {
    type File = NotedFile<F::File>;

    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        let file = self.files.open(name, create)?;
        Ok(file.map(|file| NotedFile { file, name: name.to_owned(), notes: self.notes.clone() }))
    }
    fn delete(&self, name: &str) -> Result<()> {
        let done = self.files.delete(name);
        // one that gets this name later is another file
        self.notes.add(name, ALL.0, ALL.1);
        done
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

impl<T: File> File for NotedFile<T> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.file.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        // a write behind the end fills what is between with zeros, in a copy of it too
        let done = self.file.write_at(buf, at);
        self.notes.add(&self.name, at, at.saturating_add(buf.len() as u64));
        done
    }
    fn sync(&self) -> Result<()> {
        self.file.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        let done = self.file.truncate(len);
        self.notes.add(&self.name, len, ALL.1);
        done
    }
    fn size(&self) -> Result<u64> {
        self.file.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimFiles;

    #[test]
    fn what_is_done_to_a_file_is_noted() {
        let files = Noted::new(Arc::new(SimFiles::new()));
        let f = files.open("a", true).unwrap().unwrap();
        f.write_at(&[1; 10], 0).unwrap();
        assert!(files.notes.take(true).is_none(), "nobody had asked");
        let of = |go_on| files.notes.take(go_on).unwrap().remove("a").unwrap_or_default();
        f.write_at(&[2; 10], 10).unwrap();
        f.write_at(&[3; 10], 20).unwrap();
        f.write_at(&[4; 2], 5).unwrap();
        assert_eq!(of(true), [(10, 30), (5, 7)], "one behind the other is one");
        assert_eq!(of(true), [], "asked again");
        f.truncate(8).unwrap();
        assert_eq!(of(true), [(8, u64::MAX)]);
        files.delete("a").unwrap();
        assert_eq!(of(true), [ALL]);
        let f = files.open("a", true).unwrap().unwrap();
        for n in 0..=MOST as u64 {
            f.write_at(&[5], n * 2 + 1).unwrap();
        }
        assert_eq!(of(false), [(1, 2 * MOST as u64 + 2)], "too many are one");
        f.write_at(&[6], 0).unwrap();
        assert!(files.notes.take(false).is_none(), "nobody asks any more");
    }
}
