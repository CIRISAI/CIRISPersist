//! A copy of a store that runs, and how it becomes a store again.
//!
//! # Making one
//!
//! Three steps, and only the second one keeps anybody waiting:
//!
//! 1. [`Store::begin_copy`]: the files of large pieces, while the store goes on. Each is written once and never changed, so nothing is held for them but
//!    the piece itself. What came meanwhile is taken in some more rounds. All of it is made safe.
//! 2. [`Copying::take_logs`]: every change and every tidying waits. The index is flushed, and the logs, the notes, the index and the last pieces are copied.
//!    So they are all of one moment: **the copy has what was confirmed when this step had the store, and nothing else.** What was erased before is in none of its
//!    files. Nothing is synced here.
//! 3. [`Copying::finish`]: the pieces that were removed meanwhile go out of the copy again, all is made safe, and then the word is written that it is whole.
//!
//! Not in a copy: `lock`; `reserve`, which an open makes; `closed`, which says something of the other folder; and the files of pieces that are not finished.
//! What lies in the store's folder and is none of its files is left out and told of ([`Copied::left_out`]).
//!
//! A store that has stopped can be copied too, and one with damage: what cannot be believed there cannot in the copy either, and an open of it finds the same. **A file that
//! the disk does not give** ends the copy with the disk's error.
//!
//! # What says that it is whole
//!
//! - `copying` is the first file in the folder, and goes last. While it is there and `copied` is not, this is no copy.
//! - `copied` is written once all else is safe: when it was made, how much is in it, and each file with its length, with a checksum. All of that is there twice. It is text, so a person can read it.
//!
//! The lengths are compared when a copy is put back, and not the bytes: those have their own checksums, in the logs and in the index, and `check_copy` reads them all.
//!
//! # Putting it back
//!
//! The folder takes the place of the store's. [`Store::open`] finds `copied`, compares the list with the folder, writes `from-a-copy` (when it was made, and when it was put back), and only then
//! takes `copied` away. Nothing else in the folder is touched before that. So an open that is killed leaves it to the next one, which does the same again. From then on every open says it: [`Opening::from_a_copy`](super::Opening).
//! `Error::CopyNotWhole`: a file is missing, has another length, or is none of the copy's, as when a copy was put into a folder that had an older store in it.
//!
//! **Who wants a copy all the same of which a file is lost for good** takes the file `copied` away by hand. Then the folder is a store like any other, its open tells of the damage, and nothing says that it came from a copy.
//!
//! # What a copy is not
//!
//! **No erasure reaches it.** What is erased, deleted or replaced in the store after a copy was made stays in the copy, whoever promised that it is gone. Who keeps copies has to let them go in time.
use super::{lost, Store};
use crate::{
    files::{of_a_store, File, Files},
    index::{Index, Walk},
    log::{self, LOOSE},
    types::{Id, Rule},
    Error, Result,
};
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Write,
    sync::{MutexGuard, PoisonError},
};

/// It is being made.
const MAKING: &str = "copying";
/// It is whole.
pub(super) const COPIED: &str = "copied";
/// This store was a copy.
const FROM: &str = "from-a-copy";
/// What only this file writes.
pub(crate) const NOTES: [&str; 3] = [MAKING, COPIED, FROM];
/// The store's files that no copy has. The last is that of a move from an older store.
const NOT_TAKEN: [&str; 6] = ["reserve", "closed", MAKING, COPIED, FROM, "copy"];

/// So `copied` begins. The last byte is the format's number.
const MAGIC: &str = "cegcopy1\n";
/// And so its last line.
const CRC: &str = "\ncrc ";
const FROM_MAGIC: [u8; 8] = *b"cegfromc";
const FROM_LEN: usize = 28;
/// The second place of what is there twice.
const SECOND: u64 = 512;

/// So much is copied at once, where the system does not do it.
const CHUNK: usize = 1 << 20;
/// So many pieces are asked for at once.
const PAGE: usize = 1024;
/// So often it looks for pieces that came meanwhile, as long as there are more than so many.
const ROUNDS: usize = 8;
const FEW: usize = 8;
/// So much stays free on the volume of the copy. It may be the store's own, which goes on.
const SPARE: u64 = 16 << 20;

/// Where a store came from that was put back from a copy. Both are the caller's numbers ([`Copying::take_logs`], [`super::Settings::now`]). If the file that has them is damaged, both are 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FromACopy {
    /// When the copy was made.
    pub made: u64,
    /// When it was put back: the first open.
    pub put_back: u64,
}

/// What a copy says of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    /// When the changes were held: the state is that of this moment.
    pub made: u64,
    /// How many statements the index has, the erased ones and each copy of one among them. `None`: it was broken.
    pub statements: Option<u64>,
    /// How many facts, the records of pieces among them. `None`: the same.
    pub facts: Option<u64>,
    /// How many files it has, without its own word.
    pub files: u64,
    /// How many bytes are in them.
    pub bytes: u64,
    /// What lay in the store's folder and was not copied, for it is none of the store's files. `copied` does not have it.
    pub left_out: Vec<String>,
    /// Each file and its length, in order.
    pub(super) list: Vec<(String, u64)>,
}

/// Where a copy goes, and how a file gets there.
pub trait Target {
    /// Its files.
    type Files: Files;
    /// The files of the copy.
    fn files(&self) -> &Self::Files;
    /// Copy this file of the store as it is now, also over one that is there. It need not be safe. False: the store has none.
    fn take(&self, name: &str) -> Result<bool>;
    /// Make what was taken under these names safe, and the names too.
    fn settle(&self, names: &BTreeSet<String>) -> Result<()>;
}

/// From any files to any others, by reading and writing.
pub struct Through<'a, F, T> {
    /// The store's.
    pub from: &'a F,
    /// The copy's.
    pub to: &'a T,
}

impl<F: Files, T: Files> Target for Through<'_, F, T> {
    type Files = T;

    fn files(&self) -> &T {
        self.to
    }

    fn take(&self, name: &str) -> Result<bool> {
        let Some(from) = self.from.open(name, false)? else { return Ok(false) };
        let to = make(self.to, name)?;
        to.truncate(0)?;
        let (mut at, mut buf) = (0, vec![0; CHUNK]);
        loop {
            let n = from.read_at(&mut buf, at)?;
            to.write_at(buf.get(..n).unwrap_or_default(), at)?;
            at += n as u64;
            if n < buf.len() {
                return Ok(true);
            }
        }
    }

    fn settle(&self, names: &BTreeSet<String>) -> Result<()> {
        names.iter().try_for_each(|name| self.to.open(name, false)?.map_or(Ok(()), |f| f.sync()))
    }
}

/// From a folder of this system to another one, with the system's own copy of a file. Where the file system can, that shares the blocks and takes no time.
#[cfg(any(unix, windows))]
pub struct ToFolder {
    from: std::path::PathBuf,
    to: crate::files::SystemFiles,
}

#[cfg(any(unix, windows))]
impl ToFolder {
    /// A copy of the store in the folder `from` is to be made in `to`. That must not be there, or have no file in it, and not lie in the store's folder:
    /// `Error::Invalid`, and nothing was done. One that is made can be read by whom the store's can. From here on nobody else can make a copy there.
    pub fn new(from: &std::path::Path, to: &std::path::Path) -> Result<Self> {
        use std::{fs, io::ErrorKind};
        let (from, to) = (from.canonicalize()?, std::path::absolute(to)?);
        // what is not there has no name by the system yet, but some folder above it has
        let above = to.ancestors().find_map(|a| a.canonicalize().ok());
        if above.is_some_and(|a| a.starts_with(&from)) {
            return Err(Error::Invalid("a copy of a store into its own folder"));
        }
        let is_new = match fs::metadata(&to) {
            Ok(m) if !m.is_dir() => return Err(Error::Invalid("a copy into a file")),
            Ok(_) if has_a_file(&to)? => return Err(NOT_EMPTY),
            Ok(_) => false,
            Err(e) if e.kind() == ErrorKind::NotFound => true,
            Err(e) => return Err(e.into()),
        };
        let files = crate::files::SystemFiles::new(&to)?;
        if is_new && cfg!(unix) {
            fs::set_permissions(&to, fs::metadata(&from)?.permissions())?;
        }
        // of two that come at once one is told so
        match fs::OpenOptions::new().write(true).create_new(true).open(to.join(MAKING)) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(NOT_EMPTY),
            made => made.map(|_| ToFolder { from, to: files }).map_err(crate::files::as_ours),
        }
    }
}

const NOT_EMPTY: Error = Error::Invalid("a copy into a folder that has something in it");

#[cfg(any(unix, windows))]
fn has_a_file(folder: &std::path::Path) -> Result<bool> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() || has_a_file(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(any(unix, windows))]
impl Target for ToFolder {
    type Files = crate::files::SystemFiles;

    fn files(&self) -> &Self::Files {
        &self.to
    }

    fn take(&self, name: &str) -> Result<bool> {
        self.to.take_from(&self.from, name)
    }

    fn settle(&self, names: &BTreeSet<String>) -> Result<()> {
        self.to.settle(names)
    }
}

/// A copy that is being made. If this is dropped before [`Copying::finish`], what there is of it is removed again, as far as the disk lets it.
pub struct Copying<'a, F: Files, I, R, T: Target> {
    store: &'a Store<F, I, R>,
    to: &'a T,
    /// The pieces it has, and those of them that went since.
    have: HashSet<Id>,
    gone: Vec<Id>,
    all: BTreeSet<String>,
    /// What is not safe yet.
    new: BTreeSet<String>,
    /// Nobody tidies while this is there.
    tidying: Option<MutexGuard<'a, ()>>,
    said: Option<Copied>,
    done: bool,
}

impl<F: Files, I, R> Store<F, I, R> {
    pub(super) fn gone(&self) -> MutexGuard<'_, Option<HashSet<Id>>> {
        self.gone.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Begin a copy of this store: the module's own words (`store/copied.rs`) say what it is. This copies the pieces, and the store goes on meanwhile. When it returns
    /// nobody begins to tidy until [`Copying::take_logs`] is done, so call that next.
    ///
    /// `Error::Invalid`: there is something in that place, or another copy is being made. Nothing was done. `Error::Full`: there is not room for all of it, with 16 MB to spare. That is asked before
    /// each file is copied, as if the system could share no blocks.
    ///
    /// **No erasure reaches a copy.**
    pub fn begin_copy<'a, T: Target>(&'a self, to: &'a T) -> Result<Copying<'a, F, I, R, T>> {
        let (there, others) = of_a_store(to.files())?;
        let begun = there.iter().all(|n| n == MAKING) && size(to.files(), MAKING)?.unwrap_or(0) == 0;
        if !(begun && others.is_empty()) {
            return Err(NOT_EMPTY);
        }
        {
            let mut gone = self.gone();
            if gone.is_some() {
                drop(gone);
                _ = lost::take_away(to.files(), MAKING);
                return Err(Error::Invalid("a copy while another one is made"));
            }
            *gone = Some(HashSet::new());
        }
        let mut copying = Copying {
            store: self,
            to,
            have: HashSet::new(),
            gone: vec![],
            all: BTreeSet::new(),
            new: BTreeSet::new(),
            tidying: None,
            said: None,
            done: false,
        };
        copying.begin()?;
        Ok(copying)
    }

    /// All three steps.
    pub fn copy_into<T: Target>(&self, to: &T, now: u64) -> Result<Copied> {
        let mut copying = self.begin_copy(to)?;
        copying.take_logs(now)?;
        copying.finish()
    }

    /// How many statements and facts there are, without the names of files that are none.
    pub(super) fn numbers(&self) -> Result<(u64, u64)> {
        self.ask(|index| {
            let (statements, mut facts) = index.counts()?;
            index.facts(LOOSE, &[], &mut |_, _| {
                facts = facts.saturating_sub(1);
                Walk::On
            })?;
            Ok((statements, facts))
        })
    }
}

impl<F: Files, I: Index, R: Rule, T: Target> Copying<'_, F, I, R, T> {
    fn begin(&mut self) -> Result<()> {
        let mark = make(self.to.files(), MAKING)?;
        mark.write_at(b"a copy that is not finished\n", 0)?;
        mark.sync()?;
        // most of what is to be flushed, before anybody waits for it. If it fails the copy is behind by that, and its open reads it from the log
        _ = self.store.flush();
        self.has_room_for(self.logs()?.iter())?;
        for _ in 0..ROUNDS {
            if self.take_new_pieces()? <= FEW {
                break;
            }
        }
        self.settle()?;
        self.tidying = Some(self.store.tidying.lock().unwrap_or_else(PoisonError::into_inner));
        Ok(())
    }

    /// The store's files that are no pieces.
    fn logs(&self) -> Result<Vec<String>> {
        let (mut names, _) = of_a_store(&*self.store.files)?;
        names.retain(|n| !n.starts_with("bytes/") && !NOT_TAKEN.contains(&&n[..]));
        Ok(names)
    }

    fn has_room_for<'n>(&self, names: impl Iterator<Item = &'n String>) -> Result<()> {
        let Some(free) = self.to.files().free_space()? else { return Ok(()) };
        let mut needs = SPARE;
        for name in names {
            needs += size(&*self.store.files, name)?.unwrap_or(0);
        }
        match needs > free {
            true => Err(Error::Full),
            false => Ok(()),
        }
    }

    fn settle(&mut self) -> Result<()> {
        self.to.settle(&self.new)?;
        self.new.clear();
        Ok(())
    }

    /// How many there were.
    fn take_new_pieces(&mut self) -> Result<usize> {
        let (mut from, mut n) = ([0; 32], 0);
        loop {
            let page = match self.store.pieces(&from, PAGE) {
                // without an index the next step takes them, by their files
                Err(Error::IndexBroken | Error::Full | Error::Stopped) => return Ok(0),
                page => page?,
            };
            for hash in &page {
                if !self.have.contains(hash) && self.take_piece(hash)? {
                    n += 1;
                }
            }
            match page.last().and_then(behind) {
                Some(next) => from = next,
                None => return Ok(n),
            }
        }
    }

    /// False: it has gone meanwhile, or its file is lost.
    fn take_piece(&mut self, hash: &Id) -> Result<bool> {
        let name = log::piece_file(hash);
        let Some(_kept) = self.store.reader.keep_piece(hash) else { return Ok(false) };
        if size(&*self.store.files, &name)?.is_none() {
            return Ok(false);
        }
        self.has_room_for([&name].into_iter())?;
        if !self.to.take(&name)? {
            return Ok(false);
        }
        self.have.insert(*hash);
        self.taken(name);
        Ok(true)
    }

    fn taken(&mut self, name: String) {
        self.all.insert(name.clone());
        self.new.insert(name);
    }

    /// Copy the logs, the notes, the index and the pieces that are new. **Every change waits for this**, reads do not. `now`: the time by the caller's clock, which
    /// the copy says it was made at.
    pub fn take_logs(&mut self, now: u64) -> Result<()> {
        if self.said.is_some() || self.tidying.is_none() {
            return Err(Error::Invalid("the logs of a copy a second time"));
        }
        let store = self.store;
        // not `writer`: a store that has stopped can be copied
        let mut w = store.log.write().unwrap_or_else(PoisonError::into_inner);
        if !store.is_stopped() {
            // An error costs the copy nothing but time at its open. What it means for the store the next call finds
            _ = store.flush_index(&mut w);
            _ = w.log.note_the_end();
            store.after_a_change(&mut w);
        }
        let numbers = store.numbers().ok();
        let (names, left_out) = of_a_store(&*store.files)?;
        let gone = store.gone().take().unwrap_or_default();
        self.gone = gone.into_iter().filter(|hash| self.have.remove(hash)).collect();
        let logs = self.logs()?;
        self.has_room_for(logs.iter())?;
        for name in logs {
            if self.to.take(&name)? {
                self.taken(name);
            }
        }
        for hash in names.iter().filter_map(|n| log::piece_of(n)) {
            // one of which the facts were lost is taken too: it may be the only copy
            let is_none = |hash| matches!(store.at(LOOSE, hash), Ok(Some(_)));
            if !self.have.contains(&hash) && !is_none(&hash) && self.take_piece(&hash)? {
                self.gone.retain(|g| *g != hash);
            }
        }
        drop(w);
        self.tidying = None;
        let (statements, facts) = (numbers.map(|n| n.0), numbers.map(|n| n.1));
        self.said = Some(Copied { made: now, statements, facts, left_out, ..Copied::default() });
        Ok(())
    }

    /// Make it safe, and say that it is whole. The store goes on meanwhile.
    pub fn finish(mut self) -> Result<Copied> {
        let Some(mut said) = self.said.take() else { return Err(Error::Invalid("a copy without the logs")) };
        let to = self.to.files();
        for hash in std::mem::take(&mut self.gone) {
            let name = log::piece_file(&hash);
            // as where it was removed: its bytes are in no file
            if let Some(f) = to.open(&name, false)? {
                let (mut at, len, zeros) = (0, f.size()?, vec![0; CHUNK]);
                while at < len {
                    let n = (len - at).min(CHUNK as u64);
                    f.write_at(zeros.get(..n as usize).unwrap_or_default(), at)?;
                    at += n;
                }
                f.sync()?;
            }
            lost::take_away(to, &name)?;
            self.all.remove(&name);
            self.new.remove(&name);
        }
        self.settle()?;
        for name in &self.all {
            let len = size(to, name)?.ok_or(Error::Invalid("a file of a copy that went while it was made"))?;
            said.bytes += len;
            said.list.push((name.clone(), len));
        }
        said.files = said.list.len() as u64;
        let word = make(to, COPIED)?;
        word.write_at(text(&said).repeat(2).as_bytes(), 0)?;
        word.sync()?;
        lost::take_away(to, MAKING)?;
        self.done = true;
        Ok(said)
    }
}

impl<F: Files, I, R, T: Target> Drop for Copying<'_, F, I, R, T> {
    fn drop(&mut self) {
        *self.store.gone() = None;
        if !self.done {
            _ = clear(self.to.files());
        }
    }
}

/// Remove a copy that is not finished. That it is one goes last, and only if all else went.
fn clear<F: Files>(files: &F) -> Result<()> {
    let (mut names, _) = of_a_store(files)?;
    names.retain(|n| n != MAKING);
    let mut done = Ok(());
    for name in names {
        // one that fails does not keep the others
        done = done.and(lost::take_away(files, &name));
    }
    done?;
    lost::take_away(files, MAKING)
}

fn make<F: Files>(files: &F, name: &str) -> Result<F::File> {
    files.open(name, true)?.ok_or(Error::Invalid("a file layer that makes no file"))
}

fn size<F: Files>(files: &F, name: &str) -> Result<Option<u64>> {
    files.open(name, false)?.map(|f| f.size()).transpose()
}

/// The next hash.
pub(super) fn behind(hash: &Id) -> Option<Id> {
    let mut next = *hash;
    for b in next.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return Some(next);
        }
    }
    None
}

fn text(c: &Copied) -> String {
    let number = |n: Option<u64>| n.map_or("unknown".into(), |n| n.to_string());
    let mut s = MAGIC.to_owned();
    let (statements, facts) = (number(c.statements), number(c.facts));
    // a `String` takes all
    _ = writeln!(s, "made {}\nstatements {statements}\nfacts {facts}\nfiles {}\nbytes {}", c.made, c.files, c.bytes);
    for (name, len) in &c.list {
        _ = writeln!(s, "{len} {name}");
    }
    let crc = crc32fast::hash(s.as_bytes());
    _ = writeln!(s, "crc {crc:08x}");
    s
}

/// One of the two texts. `Error::Newer`: it is sound, and its format has a higher number.
fn parse(text: &str) -> Result<Option<Copied>> {
    let Some((body, crc)) = text.trim_end_matches('\n').rsplit_once(CRC) else { return Ok(None) };
    let sum = crc32fast::hash(body.as_bytes());
    let mut h = crc32fast::Hasher::new_with_initial_len(sum, body.len() as u64);
    h.update(b"\n");
    if crc != format!("{:08x}", h.finalize()) {
        return Ok(None);
    }
    if !body.starts_with(MAGIC) {
        return Err(Error::Newer);
    }
    Ok(fields(body))
}

fn fields(body: &str) -> Option<Copied> {
    let mut lines = body.lines().skip(1);
    let mut next = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(' ');
    let number = |n: &str| if n == "unknown" { Some(None) } else { n.parse().ok().map(Some) };
    let mut c = Copied {
        made: next("made")?.parse().ok()?,
        statements: number(next("statements")?)?,
        facts: number(next("facts")?)?,
        files: next("files")?.parse().ok()?,
        bytes: next("bytes")?.parse().ok()?,
        ..Copied::default()
    };
    for line in lines {
        let (len, name) = line.split_once(' ')?;
        c.list.push((name.to_owned(), len.parse().ok()?));
    }
    Some(c)
}

/// What the file `copied` says.
pub(super) enum Said {
    /// There is none, or an empty one: a file that was deleted may be back so.
    Nothing,
    /// Nothing sound is in it.
    Unsound,
    /// `true`: in both places, which only the check asks.
    Whole(Copied, #[allow(dead_code)] bool),
}

pub(super) fn said<F: Files>(files: &F) -> Result<Said> {
    let Some(f) = files.open(COPIED, false)? else { return Ok(Said::Nothing) };
    let mut b = vec![0; usize::try_from(f.size()?).map_err(|_| Error::Full)?];
    let n = f.read_at(&mut b, 0)?;
    b.truncate(n);
    if b.is_empty() {
        return Ok(Said::Nothing);
    }
    let text = String::from_utf8_lossy(&b);
    // the first ends with its checksum, the second begins where such a text last begins, and neither needs the other for that. No file has such a name
    let first = text.find(CRC).map_or(text.len(), |i| text.len().min(i + CRC.len() + 9));
    let begins = MAGIC.get(..7).unwrap_or_default();
    let second = text.rmatch_indices(begins).map(|m| m.0).find(|i| *i > 0);
    let (a, b) = (text.get(..first).unwrap_or_default(), text.get(second.unwrap_or(text.len())..).unwrap_or_default());
    let (a, b) = (parse(a)?, parse(b)?);
    let both = a.is_some() && a == b;
    Ok(a.or(b).map_or(Said::Unsound, |c| Said::Whole(c, both)))
}

/// The files that are not as the list says: missing, of another length, or not in it.
pub(super) fn not_as_listed<F: Files>(files: &F, c: &Copied) -> Result<Vec<String>> {
    let mut wrong = vec![];
    for (name, len) in &c.list {
        if size(files, name)? != Some(*len) {
            wrong.push(name.clone());
        }
    }
    if let Ok((there, _)) = of_a_store(files) {
        let listed: HashSet<&str> = c.list.iter().map(|l| &l.0[..]).collect();
        let known = |n: &str| ["reserve", MAKING, COPIED, FROM].contains(&n) || listed.contains(n);
        wrong.extend(there.into_iter().filter(|n| !known(n)));
    }
    Ok(wrong)
}

/// Before anything else of an open: refuse a copy that is not whole, and make a store of one that is. Where this store came from, if it was a copy.
pub(super) fn at_open<F: Files>(files: &F, now: u64) -> Result<Option<FromACopy>> {
    match said(files)? {
        Said::Nothing => {
            match size(files, MAKING)? {
                None => {}
                // it was cut to nothing when it went, and is back. But the making of a copy that came no further leaves the same, and nothing else
                Some(0)
                    if of_a_store(files).map_or(true, |(names, _)| names.iter().any(|n| !NOTES.contains(&&n[..]))) =>
                {
                    lost::take_away(files, MAKING)?;
                }
                Some(_) => return Err(Error::CopyNotWhole { file: None }),
            }
            // an open that was killed before this was gone had done all else
            if size(files, COPIED)?.is_some() {
                lost::take_away(files, COPIED)?;
            }
        }
        Said::Unsound => return Err(Error::CopyNotWhole { file: Some(COPIED.into()) }),
        Said::Whole(c, _) => {
            let known = from(files)?.filter(|f| f.made == c.made);
            // An open before this one may have got through. Where syncs are not kept the file is back then, and the store has gone on since
            if known.is_none() {
                if let Some(file) = not_as_listed(files, &c)?.into_iter().next() {
                    return Err(Error::CopyNotWhole { file: Some(file) });
                }
            }
            lost::take_away(files, MAKING)?;
            // also if it is there already: that one may not have been synced
            write_from(files, known.unwrap_or(FromACopy { made: c.made, put_back: now }))?;
            lost::take_away(files, COPIED)?;
        }
    }
    from(files)
}

fn write_from<F: Files>(files: &F, from: FromACopy) -> Result<()> {
    let mut b = FROM_MAGIC.to_vec();
    b.extend(from.made.to_le_bytes());
    b.extend(from.put_back.to_le_bytes());
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let f = make(files, FROM)?;
    // one after the other, so that one is whole at any time
    for at in [0, SECOND] {
        f.write_at(&b, at)?;
        f.sync()?;
    }
    Ok(())
}

fn from<F: Files>(files: &F) -> Result<Option<FromACopy>> {
    let Some(f) = files.open(FROM, false)? else { return Ok(None) };
    if f.size()? == 0 {
        return Ok(None);
    }
    // a second look, for a read can go wrong
    for at in [0, SECOND, 0, SECOND] {
        let mut b = [0; FROM_LEN];
        let n = f.read_at(&mut b, at)?;
        let (said, crc) = b.split_at(FROM_LEN - 4);
        let number = |i: usize| said.iter().skip(i).take(8).rev().fold(0, |n, b| n << 8 | u64::from(*b));
        if n == FROM_LEN && said.starts_with(&FROM_MAGIC) && crc == crc32fast::hash(said).to_le_bytes() {
            return Ok(Some(FromACopy { made: number(8), put_back: number(16) }));
        }
    }
    Ok(Some(FromACopy::default()))
}
