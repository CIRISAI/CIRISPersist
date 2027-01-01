//! The store's files, for reading only: what is written to them stays in memory. For whoever looks at a store that must not change: the tool
//! `ceg-store`, and the check of a copy.
//!
//! The log cuts off an unfinished end and finishes erasures when it opens, and redb writes to its file. They do
//! that here as they would on the disk, and nothing reaches it. Bytes that are written as they are already are no
//! change, so [`Look::changes`] is exactly what the next open of the store would do to the files.
use super::{check_name, Durability, File, Files};
use crate::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

const PAGE: usize = 4096;

/// What is different from the disk in one file.
#[derive(Default)]
struct State {
    /// Its length on the disk; `None`: it is not there.
    on_disk: Option<u64>,
    deleted: bool,
    len: u64,
    /// So much of the file on the disk still counts.
    seen: u64,
    pages: BTreeMap<u64, Vec<u8>>,
}

/// What the next open would do to a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// It is not there, and would be.
    Made,
    /// It would go.
    Removed,
    /// Cut to its first `to` bytes.
    Cut {
        /// So long it would be.
        to: u64,
        /// So long it is.
        from: u64,
    },
    /// Bytes from here on are written over, or written behind its end.
    Written {
        /// The first one.
        at: u64,
    },
}

/// The files of a folder. Clones share what was written.
#[derive(Clone)]
pub struct Look {
    root: PathBuf,
    files: Arc<Mutex<BTreeMap<String, Arc<Mutex<State>>>>>,
}

/// One open file of a [`Look`].
pub struct LookFile {
    base: Option<fs::File>,
    state: Arc<Mutex<State>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read until `buf` is full or the file ends.
pub fn read_file(file: &fs::File, buf: &mut [u8], at: u64) -> io::Result<usize> {
    #[cfg(unix)]
    let read = |b: &mut [u8], at| std::os::unix::fs::FileExt::read_at(file, b, at);
    #[cfg(windows)]
    let read = |b: &mut [u8], at| std::os::windows::fs::FileExt::seek_read(file, b, at);
    let mut n = 0;
    while n < buf.len() {
        match read(&mut buf[n..], at + n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

impl Look {
    /// The files of this folder, as they are.
    pub fn new(root: &Path) -> Self {
        Look { root: root.to_owned(), files: Arc::default() }
    }

    /// Its folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// A file as it lies on the disk.
    pub fn on_disk(&self, name: &str) -> io::Result<Option<fs::File>> {
        match fs::File::open(self.root.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            f => f.map(Some),
        }
    }

    /// Whether something deleted this file here.
    pub fn is_deleted(&self, name: &str) -> bool {
        locked(&self.files).get(name).is_some_and(|s| locked(s).deleted)
    }

    /// What was done to the files here, and would be to those on the disk.
    pub fn changes(&self) -> Result<Vec<(String, Change)>> {
        let mut all = vec![];
        for (name, state) in locked(&self.files).iter() {
            let s = locked(state);
            let mut add = |c| all.push((name.clone(), c));
            match s.on_disk {
                None if s.deleted => {}
                None => add(Change::Made),
                Some(_) if s.deleted => add(Change::Removed),
                Some(from) => {
                    if s.seen < from {
                        add(Change::Cut { to: s.seen, from });
                    }
                    let first = s.pages.keys().next().map(|p| p * PAGE as u64);
                    if let Some(at) = first.or((s.len > s.seen).then_some(s.seen)) {
                        let file = LookFile { base: self.on_disk(name)?, state: state.clone() };
                        add(Change::Written { at: file.first_changed(&s, at)? });
                    }
                }
            }
        }
        Ok(all)
    }
}

impl Files for Look {
    type File = LookFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<LookFile>> {
        check_name(name)?;
        let base = self.on_disk(name)?;
        let mut files = locked(&self.files);
        if !files.contains_key(name) {
            let on_disk = base.as_ref().map(|f| f.metadata().map(|m| m.len())).transpose()?;
            if on_disk.is_none() && !create {
                return Ok(None);
            }
            let len = on_disk.unwrap_or(0);
            files.insert(name.into(), Arc::new(Mutex::new(State { on_disk, len, seen: len, ..State::default() })));
        }
        let state = files.entry(name.into()).or_default().clone();
        {
            let mut s = locked(&state);
            if s.deleted && !create {
                return Ok(None);
            }
            s.deleted = false;
        }
        Ok(Some(LookFile { base, state }))
    }

    fn delete(&self, name: &str) -> Result<()> {
        if let Some(f) = self.open(name, false)? {
            let mut s = locked(&f.state);
            let on_disk = s.on_disk;
            *s = State { on_disk, deleted: true, ..State::default() };
        }
        Ok(())
    }

    /// What is on the disk, with what was made and deleted here.
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        if !folder.is_empty() {
            check_name(folder)?;
        }
        let full = |name: &str| if folder.is_empty() { name.to_owned() } else { format!("{folder}/{name}") };
        let mut names = BTreeSet::new();
        match fs::read_dir(self.root.join(folder)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            entries => {
                for entry in entries? {
                    let name = entry?.file_name().into_string();
                    names.extend(name.ok().filter(|name| check_name(&full(name)).is_ok()));
                }
            }
        }
        for (name, state) in locked(&self.files).iter() {
            let rest = if folder.is_empty() { Some(&**name) } else { name.strip_prefix(&full("")) };
            let Some(rest) = rest else { continue };
            let (first, deleted) = (rest.split('/').next().unwrap_or(rest), locked(state).deleted);
            if !deleted {
                names.insert(first.to_owned());
            } else if first == rest {
                names.remove(first);
            }
        }
        Ok(Some(names.into_iter().collect()))
    }

    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl LookFile {
    fn read(&self, s: &State, buf: &mut [u8], at: u64) -> Result<usize> {
        let n = usize::try_from(s.len.saturating_sub(at)).unwrap_or(usize::MAX).min(buf.len());
        let buf = buf.get_mut(..n).unwrap_or_default();
        let from_disk = usize::try_from(s.seen.saturating_sub(at)).unwrap_or(usize::MAX).min(n);
        let (old, new) = buf.split_at_mut(from_disk);
        let got = match &self.base {
            Some(f) => read_file(f, old, at)?,
            None => 0,
        };
        old.get_mut(got..).unwrap_or_default().fill(0);
        new.fill(0);
        if n > 0 && !s.pages.is_empty() {
            let size = PAGE as u64;
            for (p, page) in s.pages.range(at / size..=(at + n as u64 - 1) / size) {
                let start = p * size;
                let (from, to) = (start.max(at), (start + size).min(at + n as u64));
                buf[(from - at) as usize..(to - at) as usize]
                    .copy_from_slice(&page[(from - start) as usize..(to - start) as usize]);
            }
        }
        Ok(n)
    }

    /// The first byte from `at` on that is not what the disk has.
    fn first_changed(&self, s: &State, at: u64) -> Result<u64> {
        let (mut now, mut disk) = (vec![0; PAGE], vec![0; PAGE]);
        let n = self.read(s, &mut now, at)?;
        let was = match &self.base {
            Some(f) => read_file(f, &mut disk, at)?.min(s.seen.saturating_sub(at) as usize),
            None => 0,
        };
        let same = now.iter().zip(&disk).take(n.min(was)).take_while(|(a, b)| a == b).count();
        Ok(at + same as u64)
    }
}

impl File for LookFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.read(&locked(&self.state), buf, at)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let mut s = locked(&self.state);
        let end = at.checked_add(buf.len() as u64).ok_or(Error::Invalid("a write past every file"))?;
        s.len = s.len.max(end);
        let (mut at, mut buf) = (at, buf);
        while !buf.is_empty() {
            let (p, from) = (at / PAGE as u64, (at % PAGE as u64) as usize);
            let (now, rest) = buf.split_at(buf.len().min(PAGE - from));
            let mut page = vec![0; PAGE];
            self.read(&s, &mut page, p * PAGE as u64)?;
            let old = &mut page[from..from + now.len()];
            if old != now {
                old.copy_from_slice(now);
                s.pages.insert(p, page);
            }
            at += now.len() as u64;
            buf = rest;
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn truncate(&self, len: u64) -> Result<()> {
        let mut s = locked(&self.state);
        s.len = len;
        s.seen = s.seen.min(len);
        s.pages.retain(|p, _| p * (PAGE as u64) < len);
        if let Some(page) = s.pages.get_mut(&(len / PAGE as u64)) {
            page[(len % PAGE as u64) as usize..].fill(0);
        }
        Ok(())
    }

    fn size(&self) -> Result<u64> {
        Ok(locked(&self.state).len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random reads, writes and cuts, compared with a plain `Vec`; the file on the disk stays as it was.
    #[test]
    fn it_is_a_file() {
        let dir = std::env::temp_dir().join(format!("ceg-tool-look-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut x = 7u64;
        let mut below = |n: u64| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (x >> 33) % n
        };
        for round in 0..40 {
            let disk: Vec<u8> = (0..below(20_000)).map(|_| below(256) as u8).collect();
            fs::write(dir.join("a"), &disk).unwrap();
            let look = Look::new(&dir);
            let file = look.open("a", false).unwrap().unwrap();
            let mut model = disk.clone();
            for _ in 0..200 {
                let (at, len) = (below(25_000) as usize, below(9_000) as usize);
                match below(5) {
                    0 => {
                        file.truncate(at as u64).unwrap();
                        model.resize(at, 0);
                    }
                    1 | 2 => {
                        let b: Vec<u8> = (0..len).map(|_| below(256) as u8).collect();
                        file.write_at(&b, at as u64).unwrap();
                        if len > 0 {
                            model.resize(model.len().max(at + len), 0);
                            model[at..at + len].copy_from_slice(&b);
                        }
                    }
                    _ => {}
                }
                let mut b = vec![1; len];
                let n = file.read_at(&mut b, at as u64).unwrap();
                let to = model.len().min(at + len);
                assert_eq!(b[..n], *model.get(at..to).unwrap_or_default(), "round {round}");
                assert!(file.size().unwrap() as usize >= model.len());
            }
            assert_eq!(fs::read(dir.join("a")).unwrap(), disk);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn it_says_what_changed() {
        let dir = std::env::temp_dir().join(format!("ceg-tool-changes-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let disk = vec![5; 10_000];
        for name in ["same", "cut", "over", "gone", "longer", "again"] {
            fs::write(dir.join(name), &disk).unwrap();
        }
        let look = Look::new(&dir);
        let open = |name| look.open(name, false).unwrap().unwrap();
        open("same").write_at(&disk[..6000], 100).unwrap();
        open("cut").truncate(9_000).unwrap();
        open("over").write_at(&[5, 5, 6], 5_000).unwrap();
        open("longer").write_at(&[5, 5, 5], 9_999).unwrap();
        look.delete("gone").unwrap();
        look.delete("never").unwrap();
        assert!(look.open("gone", false).unwrap().is_none());
        assert!(look.open("never", false).unwrap().is_none());
        look.delete("again").unwrap();
        assert_eq!(look.open("again", true).unwrap().unwrap().size().unwrap(), 0);
        look.open("new", true).unwrap().unwrap();
        let is = |name: &str, c| (name.to_owned(), c);
        let expected = [
            is("again", Change::Cut { to: 0, from: 10_000 }),
            is("cut", Change::Cut { to: 9_000, from: 10_000 }),
            is("gone", Change::Removed),
            is("longer", Change::Written { at: 10_000 }),
            is("new", Change::Made),
            is("over", Change::Written { at: 5_002 }),
        ];
        assert_eq!(look.changes().unwrap(), expected);
        assert!(!dir.join("new").exists() && dir.join("gone").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// It lists what the system's files list, and then what was made and deleted here.
    #[test]
    fn it_lists_the_disk_with_what_changed() {
        let dir = std::env::temp_dir().join(format!("ceg-tool-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let disk = crate::files::SystemFiles::new(&dir).unwrap();
        for name in ["index", "bytes/ab/one", "bytes/ab/two", "bytes/cd/one"] {
            disk.open(name, true).unwrap().unwrap();
        }
        fs::write(dir.join("bytes/ab/None of ours"), "x").unwrap();
        let sorted = |files: &dyn Fn(&str) -> Result<Option<Vec<String>>>, folder: &str| {
            let mut names = files(folder).unwrap().unwrap();
            names.sort();
            names
        };
        let look = Look::new(&dir);
        let names = |folder| sorted(&|f| look.names(f), folder);
        for (folder, many) in [("", 2), ("bytes", 2), ("bytes/ab", 2), ("none", 0)] {
            assert_eq!(names(folder), sorted(&|f| disk.names(f), folder), "{folder}");
            assert_eq!(names(folder).len(), many, "{folder}");
        }
        assert!(matches!(look.names(".."), Err(Error::Invalid(_))));
        look.delete("bytes/ab/one").unwrap();
        look.open("bytes/ab/three", true).unwrap().unwrap();
        look.open("bytes/ef/one", true).unwrap().unwrap();
        look.open("bytes/ab/two", false).unwrap().unwrap();
        assert_eq!(names("bytes/ab"), ["three", "two"]);
        assert_eq!(names("bytes"), ["ab", "cd", "ef"]);
        assert_eq!(names("bytes/ef"), ["one"]);
        // another folder that only begins alike
        assert!(names("bytes/a").is_empty());
        assert_eq!(sorted(&|f| disk.names(f), "bytes/ab"), ["one", "two"], "nothing reached the disk");
        fs::remove_dir_all(&dir).unwrap();
    }
}
