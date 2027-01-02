//! A copy of a store that runs, and how it becomes a store again.
//!
//! # Making one
//!
//! Three steps, and only the second one keeps anybody waiting:
//!
//! 1. [`Store::begin_copy`]: the files of large pieces, the segments of both logs and the index, while the store goes on. The log's files and the index note where they are written to
//!    meanwhile, and those places are copied again, round after round, until little is left. All of it is made safe.
//! 2. [`Copying::take_logs`]: every change and every tidying waits. The index is flushed, and what was written since the last round is copied, with the small notes of the store.
//!    So all files are of one moment: **the copy has what was confirmed when this step had the store, and nothing else.** What was erased before is in none of its
//!    files: it was written over in the copy too. Nothing is synced here.
//! 3. [`Copying::finish`]: what went out of the store meanwhile goes out of the copy, all is made safe, each file is read back for its checksum, and then the word is written that the copy is whole.
//!
//! **One copy at a time**, from the first step to the end of the last one: a second one would hear only a part of what is written.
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
//! - `copied` is written once all else is safe: when it was made, how much is in it, and each file with its length and its checksum, with a checksum over all of that. All of it is there twice. It is text, so a person can read it.
//!
//! The lengths are compared when a copy is put back, and not the checksums, for that reads all of it: `check_copy` does.
//!
//! # Putting it back
//!
//! The folder takes the place of the store's. [`Store::open`] finds `copied`, compares the list with the folder, writes `from-a-copy` (when it was made, and when it was put back), and only then
//! takes `copied` away. Nothing else in the folder is touched before that. So an open that is killed leaves it to the next one, which does the same again. Then the store is opened, files of pieces that no record
//! names are removed, and `from-a-copy` says that the first open is done. From then on every open says it: [`Opening::from_a_copy`](super::Opening).
//! `Error::CopyNotWhole`: a file is missing, has another length, or is none of the copy's, as when a copy was put into a folder that had an older store in it.
//!
//! **The list is compared whenever `copied` is there**, for it goes before anything else changes. And a copy has no `from-a-copy`: one beside a whole `copied` is that of a first open that
//! was cut just there, with the same time in it and without the word that the open was done, or the copy was put over a store that had been one, and that is refused. Where syncs are not kept `copied` can come back whole after
//! the store went on. Then that one is refused too.
//!
//! **Who wants a copy all the same of which a file is lost for good** takes the file `copied` away by hand. Then the folder is a store like any other, its open tells of the damage, and nothing says that it came from a copy.
//!
//! # What a copy is not
//!
//! **No erasure reaches it.** What is erased, deleted or replaced in the store after a copy was made stays in the copy, whoever promised that it is gone. Who keeps copies has to let them go in time.
use super::{lost, Opening, Store, Unrecorded, INDEX};
use crate::{
    files::{
        noted::{Places, ALL},
        of_a_store, File, Files,
    },
    index::{Index, Walk},
    log::{self, LOOSE},
    types::{Id, Rule},
    Error, Result,
};
use std::{
    collections::BTreeSet,
    fmt::Write,
    sync::{atomic::Ordering::SeqCst, MutexGuard, PoisonError},
};

/// It is being made.
const MAKING: &str = "copying";
/// It is whole.
pub(super) const COPIED: &str = "copied";
/// This store was a copy.
pub(crate) const FROM: &str = "from-a-copy";
/// What only this file writes.
pub(crate) const NOTES: [&str; 3] = [MAKING, COPIED, FROM];
/// The store's files that no copy has. The last is that of a move from an older store.
const NOT_TAKEN: [&str; 6] = ["reserve", "closed", MAKING, COPIED, FROM, "copy"];

/// So `copied` begins. The last byte is the format's number.
const MAGIC: &str = "cegcopy1\n";
const FROM_MAGIC: [u8; 8] = *b"cegfromc";
const FROM_LEN: usize = 32;
/// The second place of what is there twice.
const SECOND: u64 = 512;

/// So much is copied at once.
const CHUNK: u64 = 1 << 20;
/// So many rounds there are before the changes are held, as long as one of them copied more than so many bytes.
const ROUNDS: usize = 8;
const LITTLE: u64 = 1 << 20;
/// So much is written before the changes are held, and then synced: a sync of the store may have to wait until all is written that was not synced before.
const AT_ONCE: u64 = 8 << 20;
/// So much stays free on the volume of the copy. It may be the store's own, which goes on.
const SPARE: u64 = 16 << 20;

/// Where a store came from that was put back from a copy. Both times are the caller's numbers ([`Copying::take_logs`], [`super::Settings::now`]). If the file that has them is damaged, both are 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FromACopy {
    /// When the copy was made.
    pub made: u64,
    /// When it was put back: the first open.
    pub put_back: u64,
    /// Somebody has said that it is judged what the older state means ([`Store::copy_was_judged`]).
    pub judged: bool,
}

/// How far a store that was a copy is, as `from-a-copy` says it.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Stage {
    /// The first open has compared the files. Whether it was done nobody knows.
    Begun,
    /// It was. Whether it is judged is in the word itself.
    Opened,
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
    /// Each file, its length and its checksum, in order.
    pub(super) list: Vec<(String, u64, u32)>,
}

/// The folder `to` of this system, for a copy of the store in the folder `from`. It must not be there, or have no file in it, and not lie in the store's folder:
/// `Error::Invalid`, and nothing was done. One that is made can be read by whom the store's can. From here on nobody else can make a copy there.
#[cfg(any(unix, windows))]
pub fn place_for_a_copy(from: &std::path::Path, to: &std::path::Path) -> Result<crate::files::SystemFiles> {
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
        made => made.map(|_| files).map_err(crate::files::as_ours),
    }
}

const NOT_EMPTY: Error = Error::Invalid("a copy into a folder that has something in it");
const ONE_AT_A_TIME: Error = Error::Invalid(
    "a copy while another one of this store is made. One that was cancelled goes on until what it is doing is done",
);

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

/// A copy that is being made. If this is dropped before [`Copying::finish`], what there is of it is removed again, as far as the disk lets it.
pub struct Copying<'a, F: Files, I: Index, R: Rule, T: Files> {
    store: &'a Store<F, I, R>,
    to: &'a T,
    /// The files it has.
    have: BTreeSet<String>,
    /// Those of them that are not safe yet.
    new: BTreeSet<String>,
    /// Those of which a round passed over what was written. The next one copies all of them.
    behind: BTreeSet<String>,
    /// Those that the store has no more.
    gone: Vec<String>,
    /// Nobody tidies while this is there.
    tidying: Option<MutexGuard<'a, ()>>,
    said: Option<Copied>,
    done: bool,
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Begin a copy of this store into files of which there is none: the module's own words (`store/copied.rs`) say what it is. This copies nearly all, and the store goes on meanwhile. When it returns
    /// nobody begins to tidy until [`Copying::take_logs`] is done, so call that next.
    ///
    /// `Error::Invalid`: there is something in that place, or another copy is being made, which goes on until its [`Copying`] has ended. Nothing was done. `Error::Full`: there is not room for all of it, with 16 MB to spare. All of that is
    /// asked for before the first byte is copied, and what is still missing before each file.
    ///
    /// A copy into a folder is made with what [`place_for_a_copy`] gives. Other [`Files`] go round what it asks: whether that is the store's own folder, and who can read it.
    ///
    /// **No erasure reaches a copy.**
    pub fn begin_copy<'a, T: Files>(&'a self, to: &'a T) -> Result<Copying<'a, F, I, R, T>> {
        let (there, others) = of_a_store(to)?;
        let begun = there.iter().all(|n| n == MAKING) && size(to, MAKING)?.unwrap_or(0) == 0;
        if !(begun && others.is_empty()) {
            return Err(NOT_EMPTY);
        }
        if self.copying.swap(true, SeqCst) {
            _ = lost::take_away(to, MAKING);
            return Err(ONE_AT_A_TIME);
        }
        let mut copying = Copying {
            store: self,
            to,
            have: BTreeSet::new(),
            new: BTreeSet::new(),
            behind: BTreeSet::new(),
            gone: vec![],
            tidying: None,
            said: None,
            done: false,
        };
        copying.begin()?;
        Ok(copying)
    }

    /// All three steps. `to` is as for [`Store::begin_copy`]: into a folder with what [`place_for_a_copy`] gives.
    pub fn copy_into<T: Files>(&self, to: &T, now: u64) -> Result<Copied> {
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

    /// An open is done. Of a copy the first one has one thing left: a file of a piece that no record names goes. None is there unless the copy was not made as it should be, and nobody would hear of it later.
    /// Where facts are lost it may be the only copy, and stays.
    pub(super) fn opened_as_a_copy(&self, from: Option<(FromACopy, Stage)>, opening: &mut Opening) {
        let Some((from, stage)) = from else { return };
        opening.from_a_copy = Some(from);
        if stage == Stage::Begun {
            let gone = match self.unrecorded() {
                _ if opening.facts_lost => Ok(()),
                Unrecorded::Files(files) => files.iter().try_for_each(|(hash, _)| self.remove_piece(hash).map(drop)),
                _ => Ok(()),
            };
            // the next open does what this one could not
            _ = gone.and_then(|()| write_from(&*self.files, from, Stage::Opened));
        }
    }

    /// **Somebody has judged what it means that this store was put back from a copy**: every open says so from now on ([`FromACopy::judged`]), and goes on saying where it came from. Safe when this returns.
    /// False: it was no copy, or that was said before. The store itself never calls this.
    pub fn copy_was_judged(&self) -> Result<bool> {
        let _one = self.writer()?;
        match from(&*self.files)? {
            Some((from, stage)) if !from.judged => {
                write_from(&*self.files, FromACopy { judged: true, ..from }, stage)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Is this a file that can be large, and of which the log or the index notes what is written to it? All others are copied while the changes are held.
fn is_noted(name: &str) -> bool {
    // a segment has its number there, and nothing else has a digit
    name == INDEX || name.starts_with("bytes/") || name.as_bytes().get(4).is_some_and(u8::is_ascii_digit)
}

impl<F: Files, I: Index, R: Rule, T: Files> Copying<'_, F, I, R, T> {
    fn begin(&mut self) -> Result<()> {
        let store = self.store;
        let mut all = SPARE;
        for name in of_a_store(&*store.files)?.0 {
            if !NOT_TAKEN.contains(&&name[..]) {
                all += size(&*store.files, &name)?.unwrap_or(0);
            }
        }
        self.has_room_for(all)?;
        let mark = make(self.to, MAKING)?;
        mark.write_at(b"a copy that is not finished\n", 0)?;
        mark.sync()?;
        // from here on it is noted what is written
        store.notes.take(true);
        store.index().written(true);
        for _ in 0..ROUNDS {
            if self.round(true)? <= LITTLE {
                break;
            }
        }
        self.settle()?;
        // who tidies does so for long and keeps nobody waiting, so that is waited for before anybody waits for this
        self.tidying = Some(store.tidying.lock().unwrap_or_else(PoisonError::into_inner));
        // most of what is to be flushed. If it fails the copy is behind by that, and its open reads it from the log
        _ = store.flush();
        self.round(true)?;
        self.settle()
    }

    /// Copy what is not there yet, and what was written since the last round. How many bytes that was. `goes_on`: the store does; else the changes are held, and what is there after this is the store.
    fn round(&mut self, goes_on: bool) -> Result<u64> {
        let store = self.store;
        // asked before the files are looked at, so that nothing is missed
        let mut written = store.notes.take(goes_on).unwrap_or_default();
        let of_index = store.index().written(goes_on);
        let (names, left_out) = of_a_store(&*store.files)?;
        if let Some(said) = &mut self.said {
            said.left_out = left_out;
        }
        let (mut there, mut bytes) = (BTreeSet::new(), 0);
        for name in names {
            if NOT_TAKEN.contains(&&name[..]) || goes_on && !is_noted(&name) {
                continue;
            }
            let places = match self.have.contains(&name) && !self.behind.remove(&name) {
                true if name == INDEX => of_index.clone(),
                true => Some(written.remove(&name).unwrap_or_default()),
                false => None,
            };
            let places = places.unwrap_or(vec![ALL]);
            if !places.is_empty() {
                // One that is not finished is none yet, or none any more. One of which the facts were lost is taken: it may be the only copy
                let is_none = |hash: Id| matches!(store.at(LOOSE, &hash), Ok(Some(_)));
                if log::piece_of(&name).is_some_and(is_none) {
                    self.behind.insert(name);
                    continue;
                }
                let Some(n) = self.bring(&name, places)? else {
                    // It went just now. What was noted of it is used up, so one that gets this name is copied whole. What the copy has of it
                    // goes in the last step
                    self.behind.insert(name);
                    continue;
                };
                bytes += n;
                self.have.insert(name.clone());
                self.new.insert(name.clone());
            }
            there.insert(name);
        }
        if !goes_on {
            self.gone = self.have.difference(&there).cloned().collect();
        }
        Ok(bytes)
    }

    /// Copy these places of a file, over what is there. How many bytes that was. `None`: the store has no such file any more.
    fn bring(&self, name: &str, mut places: Places) -> Result<Option<u64>> {
        let Some(from) = self.store.files.open(name, false)? else { return Ok(None) };
        let (to, len) = (make(self.to, name)?, from.size()?);
        let had = to.size()?;
        if len > had {
            self.has_room_for(SPARE + len - had)?;
        }
        if len < had {
            to.truncate(len)?;
        }
        places.sort_unstable();
        let (mut behind, mut bytes) = (0, 0);
        let mut b = vec![];
        for (at, end) in places {
            // some lie over others
            let (mut at, end) = (at.max(behind), end.min(len));
            while at < end {
                b.resize((end - at).min(CHUNK) as usize, 0);
                let n = from.read_at(&mut b, at)?;
                if n == 0 {
                    // it became shorter meanwhile, and that is noted
                    break;
                }
                to.write_at(b.get(..n).unwrap_or_default(), at)?;
                at += n as u64;
                bytes += n as u64;
                if self.said.is_none() && bytes % AT_ONCE < n as u64 {
                    to.sync()?;
                }
            }
            behind = behind.max(end);
        }
        if to.size()? < len {
            to.truncate(len)?;
        }
        Ok(Some(bytes))
    }

    fn has_room_for(&self, bytes: u64) -> Result<()> {
        match self.to.free_space()? {
            Some(free) if bytes > free => Err(Error::Full),
            _ => Ok(()),
        }
    }

    /// Make what was copied safe, and its names: an open of a file does that, whoever made it.
    fn settle(&mut self) -> Result<()> {
        for name in &self.new {
            if let Some(f) = self.to.open(name, false)? {
                f.sync()?;
            }
        }
        self.new.clear();
        Ok(())
    }

    /// Copy what was written since, and the small notes of the store. **Every change waits for this**, reads do not. `now`: the time by the caller's clock, which
    /// the copy says it was made at. After an error this copy can only be dropped.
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
        let (statements, facts) = (numbers.map(|n| n.0), numbers.map(|n| n.1));
        self.said = Some(Copied { made: now, statements, facts, ..Copied::default() });
        if let Err(e) = self.round(false) {
            // neither the last step nor this one again: what was noted is used up
            (self.said, self.tidying) = (None, None);
            return Err(e);
        }
        drop(w);
        self.tidying = None;
        Ok(())
    }

    /// Make it safe, and say that it is whole. The store goes on meanwhile.
    pub fn finish(mut self) -> Result<Copied> {
        let Some(mut said) = self.said.take() else { return Err(Error::Invalid("a copy without the logs")) };
        let to = self.to;
        for name in std::mem::take(&mut self.gone) {
            // as where it was removed: its bytes are in no file
            if let Some(f) = to.open(&name, false)? {
                let (mut at, len) = (0, f.size()?);
                let zeros = vec![0; len.min(CHUNK) as usize];
                while at < len {
                    let n = (len - at).min(CHUNK);
                    f.write_at(zeros.get(..n as usize).unwrap_or_default(), at)?;
                    at += n;
                }
                f.sync()?;
            }
            lost::take_away(to, &name)?;
            self.have.remove(&name);
            self.new.remove(&name);
        }
        self.settle()?;
        for name in &self.have {
            let (len, sum) = sum_of(to, name)?.ok_or(Error::Invalid("a file of a copy that went while it was made"))?;
            said.bytes += len;
            said.list.push((name.clone(), len, sum));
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

impl<F: Files, I: Index, R: Rule, T: Files> Drop for Copying<'_, F, I, R, T> {
    fn drop(&mut self) {
        if !self.done {
            _ = clear(self.to);
        }
        self.store.notes.take(false);
        self.store.index().written(false);
        // last: who comes now begins anew
        self.store.copying.store(false, SeqCst);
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

/// The length of a file and the checksum of all its bytes, each chunk of them from its end to its beginning.
///
/// For the checksum of bytes that end with their own is the same whatever they are, and records and notes end so: a file of another copy with the same length would have the same one.
pub(super) fn sum_of<F: Files>(files: &F, name: &str) -> Result<Option<(u64, u32)>> {
    let Some(f) = files.open(name, false)? else { return Ok(None) };
    let (mut at, mut sum) = (0, crc32fast::Hasher::new());
    let len = f.size()?;
    let mut b = vec![];
    while at < len {
        b.resize((len - at).min(CHUNK) as usize, 0);
        let mut n = 0;
        while let Some(rest) = b.get_mut(n..).filter(|rest| !rest.is_empty()) {
            match f.read_at(rest, at + n as u64)? {
                0 => return Err(Error::Invalid("a file that becomes shorter while it is read")),
                more => n += more,
            }
        }
        b.reverse();
        sum.update(&b);
        at += n as u64;
    }
    Ok(Some((len, sum.finalize())))
}

/// The next hash.
#[cfg(feature = "check")]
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
    for (name, len, sum) in &c.list {
        _ = writeln!(s, "{len} {sum:08x} {name}");
    }
    let crc = crc32fast::hash(s.as_bytes());
    _ = writeln!(s, "crc {crc:08x}");
    s
}

/// The text that these bytes begin with. `Error::Newer`: it is sound, and its format has a higher number.
fn parse(b: &[u8]) -> Result<Option<Copied>> {
    let (mut at, mut sum) = (0, crc32fast::Hasher::new());
    for line in b.split(|c| *c == b'\n') {
        if let Some(crc) = line.strip_prefix(b"crc ") {
            let crc = std::str::from_utf8(crc).ok().and_then(|c| u32::from_str_radix(c, 16).ok());
            let body = b.get(..at).and_then(|b| std::str::from_utf8(b).ok());
            let (Some(body), true) = (body, crc == Some(sum.finalize())) else { return Ok(None) };
            return if body.starts_with(MAGIC) { Ok(fields(body)) } else { Err(Error::Newer) };
        }
        sum.update(line);
        sum.update(b"\n");
        at += line.len() + 1;
    }
    Ok(None)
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
        let mut parts = line.splitn(3, ' ');
        let (len, sum, name) = (parts.next()?, parts.next()?, parts.next()?);
        c.list.push((name.to_owned(), len.parse().ok()?, u32::from_str_radix(sum, 16).ok()?));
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
    // the second is as long as the first
    let (a, b) = (parse(&b)?, parse(b.get(b.len() / 2..).unwrap_or_default())?);
    let both = a.is_some() && a == b;
    Ok(a.or(b).map_or(Said::Unsound, |c| Said::Whole(c, both)))
}

/// The files that are not as the list says: missing, of another length, or not in it.
pub(super) fn not_as_listed<F: Files>(files: &F, c: &Copied) -> Result<Vec<String>> {
    let mut wrong = vec![];
    for (name, len, _) in &c.list {
        if size(files, name)? != Some(*len) {
            wrong.push(name.clone());
        }
    }
    if let Ok((there, _)) = of_a_store(files) {
        // the list is in order, as it was written
        let listed = |n: &str| c.list.binary_search_by(|l| l.0[..].cmp(n)).is_ok();
        let known = |n: &str| ["reserve", MAKING, COPIED, FROM].contains(&n) || listed(n);
        wrong.extend(there.into_iter().filter(|n| !known(n)));
    }
    Ok(wrong)
}

/// Before anything else of an open: refuse a copy that is not whole, and make a store of one that is. Where this store came from, if it was a copy.
pub(super) fn at_open<F: Files>(files: &F, now: u64) -> Result<Option<(FromACopy, Stage)>> {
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
            let not_whole = |file| Err(Error::CopyNotWhole { file: Some(file) });
            let known = match from(files)? {
                None => None,
                // one that was cut while it was written says nothing yet
                Some((FromACopy { made: 0, put_back: 0, .. }, _)) => None,
                // a first open that was cut before `copied` had gone: nothing else has changed
                Some((known, Stage::Begun)) if known.made == c.made => Some(known),
                // no copy has this file, so this one lies over a store that had been one
                Some(_) => return not_whole(FROM.into()),
            };
            if let Some(file) = not_as_listed(files, &c)?.into_iter().next() {
                return not_whole(file);
            }
            lost::take_away(files, MAKING)?;
            // also if it is there already: that one may not have been synced
            let from = known.unwrap_or(FromACopy { made: c.made, put_back: now, judged: false });
            write_from(files, from, Stage::Begun)?;
            lost::take_away(files, COPIED)?;
        }
    }
    from(files)
}

fn write_from<F: Files>(files: &F, from: FromACopy, stage: Stage) -> Result<()> {
    let mut b = FROM_MAGIC.to_vec();
    b.extend(from.made.to_le_bytes());
    b.extend(from.put_back.to_le_bytes());
    b.extend([u8::from(stage == Stage::Opened), u8::from(from.judged), 0, 0]);
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let f = make(files, FROM)?;
    // one after the other, so that one is whole at any time
    for at in [0, SECOND] {
        f.write_at(&b, at)?;
        f.sync()?;
    }
    Ok(())
}

/// Both times are 0 if none of the two places is sound.
fn from<F: Files>(files: &F) -> Result<Option<(FromACopy, Stage)>> {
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
            let stage = if b[24] == 0 { Stage::Begun } else { Stage::Opened };
            return Ok(Some((FromACopy { made: number(8), put_back: number(16), judged: b[25] != 0 }, stage)));
        }
    }
    Ok(Some((FromACopy::default(), Stage::Begun)))
}
