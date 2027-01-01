//! A disk in memory that can lose its power and fail, and the harness that tries a store on it.
//!
//! [`SimFiles`] is a [`Files`] that records every operation in order. From the record [`Record::disk`] makes
//! what a power cut can leave after each one. [`harness`] runs a store through all of them.
//!
//! # What a power cut leaves
//!
//! - A sync makes the earlier writes and truncates of its file safe. Every later one is there, missing, or
//!   torn: only a write's first part arrived (and the file grew to its end, or only as far), or any of its
//!   512-byte sectors by itself, or all of them but one, the others being what was there before, or zeros.
//! - A new file's entry is one operation and making it safe is the next, as [`Files::open`] promises it
//!   before it returns. Between the two a cut leaves the file there or not, whatever was synced in it.
//! - A deleted file may be back until the next entry in its folder is made safe: [`Files::delete`] promises
//!   no more. [`SimFiles::deletes_are_safe`] is the disk where a delete is safe when it returns.
//! - After a failed sync what was waiting for it may never arrive, and **a later sync that succeeds does not
//!   bring it back**, as on Linux. The running process still reads it.
//!
//! Not modelled: a drive that lies about a sync, a sector torn in itself, and the entries of folders in
//! folders (a file's entry is safe with its own folder's; `files/system.rs` tests the chain above it).
use crate::{
    files::{can_be_in, check_folder, check_name, Durability, File, Files},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

pub mod harness;
mod replay;
pub use replay::{Record, Replay, Rng};

/// No file of the simulator is larger: a wild offset is a full disk, not all of the memory.
const LARGEST: u64 = 1 << 30;

/// What is on a disk: names and contents. Copies share what is the same in them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Disk(pub BTreeMap<String, Arc<Vec<u8>>>);

/// What goes wrong at a chosen operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The disk is full from here on, until [`SimFiles::set_free`]: half of what this write adds still fits.
    /// Writing over what is there still works.
    Full,
    /// A write stops half way with an error. The next one works.
    ShortWrite,
    /// A sync fails: of the file, or of its new entry in the folder.
    Sync,
}

/// What an operation was. A file is known by a number, so that a name used again is another file.
#[derive(Clone, Debug)]
pub(crate) enum Op {
    Make {
        name: Arc<str>,
        file: usize,
    },
    Delete {
        name: Arc<str>,
    },
    SyncFolder {
        folder: Arc<str>,
    },
    Write {
        file: usize,
        at: usize,
        bytes: Arc<[u8]>,
    },
    Truncate {
        file: usize,
        len: usize,
    },
    Sync {
        file: usize,
    },
    SyncFailed {
        file: usize,
    },
    /// It failed and changed nothing.
    Nothing,
}

#[derive(Default)]
struct State {
    names: BTreeMap<Arc<str>, usize>,
    contents: Vec<Arc<Vec<u8>>>,
    ops: Vec<Op>,
    recording: bool,
    /// Operations so far, recorded or not, and reads that gave something.
    count: u64,
    reads: u64,
    free: Option<u64>,
    faults: Vec<(u64, Fault)>,
    flips: Vec<(u64, u64)>,
    /// Faults that came, and flipped bits that were read.
    struck: u64,
    /// Bytes with a bit flipped on the disk that nobody has read yet: file and place.
    unread: Vec<(usize, usize)>,
    /// Folders with an entry that is not safe: its sync failed, or the process was killed before it. With
    /// `by_file` the files whose sync failed when they were made.
    failed: BTreeSet<Arc<str>>,
    deletes_safe: bool,
    entries_unsafe: bool,
    best_effort: bool,
    by_file: bool,
    /// With `by_file`: the files that were there and were opened with `create`.
    relied_on: BTreeSet<usize>,
}

/// The simulated disk. A clone is the same disk.
#[derive(Clone, Default)]
pub struct SimFiles {
    start: Arc<Disk>,
    state: Arc<Mutex<State>>,
}

/// An open file of the simulated disk.
pub struct SimFile {
    files: SimFiles,
    file: usize,
}

fn folder_of(name: &str) -> &str {
    name.rfind('/').map_or("", |i| &name[..i])
}

fn failed(what: &str) -> Error {
    Error::Io(io::Error::other(format!("simulated: {what}")))
}

/// Write into an image, which grows with zeros if it must.
pub(crate) fn put(image: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    let to = at + bytes.len();
    if image.len() < to {
        image.resize(to, 0);
    }
    image[at..to].copy_from_slice(bytes);
}

impl State {
    fn record(&mut self, op: Op) {
        self.count += 1;
        if self.recording {
            self.ops.push(op);
        }
    }

    /// Is a fault of this kind due? It waits for the first operation it can happen to.
    fn due(&mut self, fault: Fault) -> bool {
        let i = self.faults.iter().position(|f| f.0 <= self.count && f.1 == fault);
        let is = i.map(|i| self.faults.remove(i)).is_some();
        self.struck += u64::from(is);
        is
    }

    /// Take room for `more` bytes; how many there is room for.
    fn room(&mut self, more: u64) -> u64 {
        if more > 0 && self.due(Fault::Full) {
            self.free = Some(more / 2);
        }
        let Some(free) = &mut self.free else { return more };
        let got = more.min(*free);
        *free -= got;
        got
    }

    fn give_back(&mut self, bytes: u64) {
        if let Some(free) = &mut self.free {
            *free += bytes;
        }
    }

    /// Sync a file for its name.
    fn sync_name(&mut self, name: &str, file: usize) -> Result<()> {
        if self.entries_unsafe {
            return Ok(());
        }
        if self.due(Fault::Sync) {
            self.record(Op::SyncFailed { file });
            self.failed.insert(name.into());
            return Err(failed("the sync of a new file failed"));
        }
        self.record(Op::Sync { file });
        self.failed.remove(name);
        Ok(())
    }

    fn sync_folder(&mut self, folder: &str) -> Result<()> {
        if self.entries_unsafe {
            return Ok(());
        }
        if self.due(Fault::Sync) {
            self.record(Op::Nothing);
            self.failed.insert(folder.into());
            return Err(failed("the sync of a folder failed"));
        }
        self.record(Op::SyncFolder { folder: folder.into() });
        self.failed.remove(folder);
        Ok(())
    }
}

impl SimFiles {
    /// An empty disk that records.
    pub fn new() -> Self {
        Self::from_disk(Disk::default(), true)
    }

    /// A disk as a power cut left it: everything on it is safe. With `recording`, it can be cut again.
    pub fn from_disk(disk: Disk, recording: bool) -> Self {
        let mut s = State { recording, ..Default::default() };
        for (name, content) in &disk.0 {
            s.names.insert(name.as_str().into(), s.contents.len());
            s.contents.push(content.clone());
        }
        SimFiles { start: Arc::new(disk), state: Arc::new(Mutex::new(s)) }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make this happen at operation `at` (as [`SimFiles::operations`] counts), or at the first one after it
    /// that it can happen to.
    pub fn fail_at(&self, at: u64, fault: Fault) {
        self.state().faults.push((at, fault));
    }

    /// Flip one bit in what read number `read` gives (as [`SimFiles::reads`] counts). The disk stays as it is.
    pub fn flip_in_read(&self, read: u64, bit: u64) {
        self.state().flips.push((read, bit));
    }

    /// Flip one bit on the disk itself. False: there is no such byte.
    pub fn damage(&self, name: &str, at: u64, bit: u8) -> bool {
        let mut s = self.state();
        let Some(&file) = s.names.get(name) else { return false };
        let content = Arc::make_mut(&mut s.contents[file]);
        let Some(b) = content.get_mut(at as usize) else { return false };
        let was = *b;
        *b ^= 1 << (bit % 8);
        let is = *b != was;
        if is {
            s.unread.push((file, at as usize));
        }
        true
    }

    /// How many bytes are free. `None`: no end to it.
    pub fn set_free(&self, bytes: Option<u64>) {
        self.state().free = bytes;
    }

    /// How many faults came to an operation, and how many flipped bits were read, whether the read flipped them or the disk had them so.
    /// A fault that was asked for and never came is none, and neither is a bit on the disk that no read came to.
    pub fn struck(&self) -> u64 {
        self.state().struck
    }

    /// Take back every fault, and the full disk.
    pub fn heal(&self) {
        let mut s = self.state();
        (s.free, s.faults, s.flips) = (None, vec![], vec![]);
    }

    /// A disk where a delete is safe when it returns, as [`crate::files::SystemFiles`] does it on Unix.
    pub fn deletes_are_safe(self) -> Self {
        self.state().deletes_safe = true;
        self
    }

    /// A host that cannot sync a folder, as [`crate::files::SystemFiles`] takes Windows to be: a name is safe when
    /// its file was synced. A file is synced when it is made, and one that was there when it is first opened with
    /// `create`; without, it is given as it is ([`Files`]). A deleted file may always be back.
    pub fn names_by_file(self) -> Self {
        self.state().by_file = true;
        self
    }

    /// A disk that breaks the promise of [`Files::open`]: no new file's entry is ever made safe.
    pub fn entries_are_not_safe(self) -> Self {
        self.state().entries_unsafe = true;
        self
    }

    /// A volume that says of itself that it keeps no sync ([`Durability::BestEffort`]). What it does is as before.
    pub fn says_best_effort(self) -> Self {
        self.state().best_effort = true;
        self
    }

    /// Operations so far. Reads are not among them.
    pub fn operations(&self) -> u64 {
        self.state().count
    }

    /// The file that each of these operations was done to, as [`SimFiles::operations`] counts them. For a disk
    /// that records; a folder's sync and what failed are left out.
    pub fn touched(&self, operations: std::ops::Range<u64>) -> Vec<(u64, String)> {
        let s = self.state();
        let mut names: Vec<&str> = self.start.0.keys().map(String::as_str).collect();
        let mut touched = vec![];
        for (n, op) in (0..operations.end).zip(&s.ops) {
            let name = match op {
                Op::Make { name, .. } => {
                    names.push(name);
                    Some(&**name)
                }
                Op::Delete { name } => Some(&**name),
                Op::Write { file, .. } | Op::Truncate { file, .. } | Op::Sync { file } | Op::SyncFailed { file } => {
                    names.get(*file).copied()
                }
                Op::SyncFolder { .. } | Op::Nothing => None,
            };
            touched.extend(name.filter(|_| operations.contains(&n)).map(|name| (n, name.to_owned())));
        }
        touched
    }

    /// Reads so far that gave at least one byte.
    pub fn reads(&self) -> u64 {
        self.state().reads
    }

    /// What was done so far, to cut the power in.
    pub fn record(&self) -> Record {
        let s = self.state();
        Record { start: self.start.clone(), ops: s.ops.clone(), by_file: s.by_file }
    }

    /// What a process reads now, safe or not: what is left when the process dies and the system does not.
    pub fn disk(&self) -> Disk {
        let s = self.state();
        Disk(s.names.iter().map(|(n, f)| (n.to_string(), s.contents[*f].clone())).collect())
    }
}

impl Record {
    /// The disk as the next process finds it when this one is killed after `after` operations: all that was
    /// written can be read, and what was not synced can still be lost.
    ///
    /// A new file's entry that is not safe yet is made safe when somebody opens a file in its folder, as
    /// [`crate::files::SystemFiles`] syncs each folder at the first file that a process opens in it.
    pub fn killed(&self, after: usize) -> SimFiles {
        let files = SimFiles::from_disk((*self.start).clone(), true);
        let mut s = files.state();
        s.by_file = self.by_file;
        for op in &self.ops[..after] {
            match op {
                Op::Make { name, file } => {
                    debug_assert_eq!(*file, s.contents.len());
                    s.contents.push(Default::default());
                    s.names.insert(name.clone(), *file);
                }
                Op::Delete { name } => _ = s.names.remove(name),
                Op::Write { file, at, bytes } => put(Arc::make_mut(&mut s.contents[*file]), *at, bytes),
                Op::Truncate { file, len } => Arc::make_mut(&mut s.contents[*file]).resize(*len, 0),
                Op::SyncFolder { .. } | Op::Sync { .. } | Op::SyncFailed { .. } | Op::Nothing => {}
            }
            match op {
                Op::Make { name, .. } if !self.by_file => _ = s.failed.insert(folder_of(name).into()),
                Op::SyncFolder { folder } => _ = s.failed.remove(folder),
                _ => {}
            }
            s.record(op.clone());
        }
        drop(s);
        files
    }
}

impl Files for SimFiles {
    type File = SimFile;

    fn open(&self, name: &str, create: bool) -> Result<Option<SimFile>> {
        check_name(name)?;
        let mut s = self.state();
        let folder = folder_of(name);
        let file = match s.names.get(name) {
            Some(file) => {
                let file = *file;
                if s.by_file {
                    if s.failed.contains(name) || create && !s.relied_on.contains(&file) {
                        s.sync_name(name, file)?;
                    }
                    if create {
                        s.relied_on.insert(file);
                    }
                } else if s.failed.contains(folder) {
                    s.sync_folder(folder)?;
                }
                file
            }
            None if !create => return Ok(None),
            None => {
                // a name is a file or a folder
                let under = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'));
                if s.names.keys().any(|n| under(n, name) || under(name, n)) {
                    return Err(failed("a file and a folder of one name"));
                }
                if s.due(Fault::Full) {
                    s.free = Some(0);
                }
                if s.free == Some(0) {
                    s.record(Op::Nothing);
                    return Err(Error::Full);
                }
                let file = s.contents.len();
                s.contents.push(Default::default());
                s.names.insert(name.into(), file);
                s.record(Op::Make { name: name.into(), file });
                match s.by_file {
                    true => s.sync_name(name, file)?,
                    false => s.sync_folder(folder)?,
                }
                file
            }
        };
        Ok(Some(SimFile { files: self.clone(), file }))
    }

    fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let mut s = self.state();
        let Some(file) = s.names.remove(name) else { return Ok(()) };
        let len = s.contents[file].len() as u64;
        s.give_back(len);
        s.record(Op::Delete { name: name.into() });
        match s.deletes_safe && !s.by_file {
            true => s.sync_folder(folder_of(name)),
            false => Ok(()),
        }
    }

    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        check_folder(folder)?;
        let s = self.state();
        if s.names.contains_key(folder) {
            return Err(failed("a file was asked for the names in it"));
        }
        let within = |name: &Arc<str>| {
            let rest = if folder.is_empty() { name } else { name.strip_prefix(folder)?.strip_prefix('/')? };
            let name = rest.split('/').next()?;
            can_be_in(folder, name).then(|| name.to_owned())
        };
        let names: BTreeSet<String> = s.names.keys().filter_map(within).collect();
        Ok(Some(names.into_iter().collect()))
    }

    fn free_space(&self) -> Result<Option<u64>> {
        Ok(self.state().free)
    }

    fn durability(&self) -> Durability {
        if self.state().best_effort {
            return Durability::BestEffort;
        }
        Durability::Synced
    }
}

impl File for SimFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut s = self.files.state();
        let content = s.contents[self.file].clone();
        let from = content.len().min(usize::try_from(at).unwrap_or(usize::MAX));
        let n = buf.len().min(content.len() - from);
        buf[..n].copy_from_slice(&content[from..from + n]);
        if n > 0 {
            let read = s.reads;
            let bits: Vec<u64> = s.flips.iter().filter(|f| f.0 == read).map(|f| f.1).collect();
            for bit in bits {
                let bit = (bit % (n as u64 * 8)) as usize;
                buf[bit / 8] ^= 1 << (bit % 8);
                s.struck += 1;
            }
            s.reads += 1;
            if !s.unread.is_empty() {
                let file = self.file;
                let before = s.unread.len();
                s.unread.retain(|(f, at)| *f != file || !(from..from + n).contains(at));
                s.struck += (before - s.unread.len()) as u64;
            }
        }
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut s = self.files.state();
        let end = at.saturating_add(buf.len() as u64);
        if end > LARGEST {
            s.record(Op::Nothing);
            return Err(Error::Full);
        }
        let len = s.contents[self.file].len() as u64;
        let more = end.saturating_sub(len);
        let short = s.due(Fault::ShortWrite);
        let room = s.room(more);
        let (arrives, done) = match (room < more, short) {
            // what fits: up to the last byte there is room for
            (true, _) => ((len + room).saturating_sub(at) as usize, Err(Error::Full)),
            (_, true) => (buf.len() / 2, Err(failed("a short write"))),
            _ => (buf.len(), Ok(())),
        };
        // what was taken and not used is free again
        s.give_back(room - (at + arrives as u64).saturating_sub(len).min(room));
        if arrives == 0 {
            s.record(Op::Nothing);
            return done;
        }
        let (file, at) = (self.file, at as usize);
        put(Arc::make_mut(&mut s.contents[file]), at, &buf[..arrives]);
        let bytes = if s.recording { buf[..arrives].into() } else { Arc::from([]) };
        s.record(Op::Write { file, at, bytes });
        done
    }

    fn sync(&self) -> Result<()> {
        let mut s = self.files.state();
        if s.due(Fault::Sync) {
            s.record(Op::SyncFailed { file: self.file });
            return Err(failed("a sync failed"));
        }
        s.record(Op::Sync { file: self.file });
        Ok(())
    }

    fn truncate(&self, len: u64) -> Result<()> {
        let mut s = self.files.state();
        let old = s.contents[self.file].len() as u64;
        let more = len.saturating_sub(old);
        if len > LARGEST || s.room(more) < more {
            s.record(Op::Nothing);
            return Err(Error::Full);
        }
        s.give_back(old.saturating_sub(len));
        let (file, len) = (self.file, len as usize);
        Arc::make_mut(&mut s.contents[file]).resize(len, 0);
        s.record(Op::Truncate { file, len });
        Ok(())
    }

    fn size(&self) -> Result<u64> {
        Ok(self.files.state().contents[self.file].len() as u64)
    }
}
