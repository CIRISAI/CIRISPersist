//! A store, opened to be looked at.
use super::{
    look::{Change, Look},
    raw::{
        confirmed, first, index_format, newer, note, AsIt, Body, Item, Kind, Record, Segment, What, CONFIRMED, HEADER,
        RESERVE, SMALL, TIDYING,
    },
    say::{line, Stop},
};
use ceg_store::{
    index::{Index, MemoryIndex, RedbIndex, Walk, FORMAT},
    log::{salts, Damage, Log, Settings, Which, LOOSE, PIECES},
    store::{closed_at, not_told, Broke, NotTold},
    types::{At, Id, Number, Position, Reading, Rule},
    Error, Result,
};
use fs4::fs_std::FileExt;
use std::{
    cell::{Ref, RefCell},
    collections::{HashMap, HashSet},
    fs,
    io::{self, Write},
    mem::ManuallyDrop,
    panic::{catch_unwind, set_hook, take_hook, AssertUnwindSafe},
    path::Path,
    sync::Arc,
};

/// The words that a store writes down for ever, each in a file of this name and in a second one ([`View::has_said`]): its log of facts lost records whose keys are not known...
pub const FACTS_LOST: &str = "facts-lost";
/// ... or the index still names them, and the log has no trace of them.
pub const FACTS_INDEXED: &str = "facts-indexed";
/// The same of statements that were lost: nobody knows which.
pub const STATEMENTS_LOST: &str = "statements-lost";
/// What an open found, until the host has done something.
const NOT_TOLD: &str = "not-told";

const KEEP_IT: &str = "Keep it: if facts are lost the next open takes their names from it";

/// The tool does not know what a statement means.
pub struct NoRule;

impl Rule for NoRule {
    fn version(&self) -> u64 {
        0
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

/// The index as it lies.
pub enum Found {
    /// There is no file, or an empty one: a store that threw its index away leaves that.
    Missing,
    /// It is sound as far as its head, and of a format this tool does not know.
    OtherFormat(u8),
    /// There is one, and it does not open. Why, if the index says it. Whoever opens it begins a new one in its place: here
    /// that was in memory only, and it is not used, for it is empty.
    Unusable(Option<String>),
    /// It opens, and says that it was made from a log that neither of these two is.
    OfAnotherStore,
    /// It opens, and covers more than there is of this log: the log has lost its end.
    OfAnotherLog,
    /// Never dropped: its engine would write once more, and on a file that was written wrong, under a right checksum, it
    /// may panic there twice, which ends the process.
    There(RefCell<ManuallyDrop<RedbIndex<Look>>>),
}

pub struct View {
    pub look: Look,
    pub index: Found,
    /// What the index covers and the version of its rule, if it opens.
    pub covers: (Position, Position, u64),
    pub log: Log<Look>,
    /// What the next open of the store would do to the log's files.
    pub changes: Vec<(String, Change)>,
    /// Where the logs ended when the store was closed. Only a store on a disk that keeps no syncs writes that down.
    pub closed: Option<(Position, Position)>,
    /// What opens found, and every open tells again until the host has done something.
    pub not_told: NotTold,
    /// What is damaged so that the log did not open with it.
    pub trouble: Option<Error>,
    /// The logs of which nothing can be read, and the file of each that is named for it. A store refuses to open
    /// then. Here they are begun anew, in memory, and the rest is shown.
    pub lost: Vec<(Kind, String)>,
    /// There is no lock file, so nobody can be kept out.
    unlocked: bool,
    /// Held as long as the process lives.
    _lock: Option<fs::File>,
}

/// What was erased.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// The row, with all voices it had then.
    Row,
    /// This one voice.
    Itself,
}

/// One statement of the log.
pub struct Statement {
    pub number: Number,
    pub first_held: u64,
    pub statement: Id,
    pub row: Id,
    pub record: Record,
    /// The log says that it was erased after it came.
    pub erased: Option<By>,
}

impl Statement {
    pub fn is_erased(&self) -> bool {
        self.erased.is_some() || matches!(self.record.body, Body::Erased { .. })
    }

    /// An erasure was not finished: the text, or a part of it, is still in the file.
    pub fn text_left(&self) -> bool {
        match self.record.body {
            Body::Erased { left, .. } => left,
            _ => self.erased.is_some(),
        }
    }

    /// Its state in words, and whether it was erased by itself while the others of its row stayed.
    pub fn state_and_how(&self) -> String {
        let how = if self.erased == Some(By::Itself) { ", this voice by itself" } else { "" };
        format!("{}{how}", self.state())
    }

    pub fn state(&self) -> &'static str {
        match self.record.body {
            _ if self.is_erased() => "erased",
            Body::Damaged => "damaged",
            _ => "held",
        }
    }
}

/// Every statement of the log, in order of arrival.
#[derive(Default)]
pub struct Statements {
    pub all: Vec<Statement>,
    /// Places in which no record can be read.
    pub unreadable: usize,
}

/// Run something of the index's engine. Its documentation says that it may panic on a file that was altered;
/// the checksums under it leave little of that, and the tool should go on without the index then.
pub fn guarded<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let hook = take_hook();
    set_hook(Box::new(|_| {}));
    let done = catch_unwind(AssertUnwindSafe(f));
    set_hook(hook);
    done.unwrap_or_else(|_| Err(Error::Io(io::Error::other("the index's engine gave up on this file"))))
}

/// Keep every store out, but no other of these tools, while this one looks. `None`: there is no lock file. It is
/// not made, for that would change the folder.
fn lock(folder: &Path) -> Result<Option<fs::File>> {
    let file = match fs::File::open(folder.join("lock")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    match FileExt::try_lock_shared(&file)? {
        true => Ok(Some(file)),
        false => Err(Error::Locked),
    }
}

/// What says that there is a store in a folder.
#[derive(PartialEq, Eq)]
enum Signs {
    /// A file of a log, or one of the small files that say something about one.
    Files,
    /// A file named `index`, which others have too: it must say that it is a store's.
    OnlyIndex,
    None,
}

fn signs(folder: &Path) -> io::Result<Signs> {
    let mut signs = Signs::None;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // an empty one says nothing: so a deleted file comes back after a power cut
        let is_a_log = name.starts_with("log-0") || name.starts_with("own-0");
        let is_one = is_a_log || SMALL.iter().any(|s| s.0 == name) || name == CONFIRMED;
        if is_one && entry.metadata()?.len() > 0 {
            return Ok(Signs::Files);
        }
        if name == "index" {
            signs = Signs::OnlyIndex;
        }
    }
    Ok(signs)
}

/// A log of a newer format. This tool cannot know what is damaged in it, so it says nothing else. A store asks this only
/// of the newest segment, which has the highest format of all; that one may be damaged, or lost.
fn refuse_newer(folder: &Path) -> std::result::Result<(), Stop> {
    let look = Look::new(folder);
    for entry in fs::read_dir(folder).map_err(Error::Io)? {
        let name = entry.map_err(Error::Io)?.file_name().to_string_lossy().into_owned();
        if Segment::of_name(&name).is_some() {
            if let Some(format) = newer(&look, &name)? {
                return Err(Stop::Newer { file: name, format });
            }
        }
    }
    Ok(())
}

/// What is done with each segment: its number, and the segment with the salt of its checksums.
type Each<'a> = &'a mut dyn FnMut(u32, Option<(&Segment, u64)>) -> std::result::Result<(), Stop>;

impl View {
    pub fn open(folder: &Path) -> std::result::Result<View, Stop> {
        let no_store = || Stop::Store(Error::Invalid("there is no store in this folder"));
        let signs = signs(folder).map_err(Error::Io)?;
        if signs == Signs::None {
            return Err(no_store());
        }
        let lock = lock(folder)?;
        refuse_newer(folder)?;
        // the index writes to its own file and the log to its own: each has a layer of its own
        let files = Look::new(folder);
        let there = files.on_disk("index").map_err(Error::Io)?.map(|f| f.metadata()).transpose().map_err(Error::Io)?;
        let mut covers = Default::default();
        let format = index_format(&files)?.filter(|f| *f != FORMAT);
        let mut index = match there {
            Some(_) if format.is_some() => format.map_or(Found::Unusable(None), Found::OtherFormat),
            Some(m) if m.len() > 0 => match guarded(|| RedbIndex::open(files.clone())) {
                Ok(index) if index.thrown_away().is_some() => {
                    let why = index.thrown_away().map(why);
                    // it is a new one, whose file is sound
                    drop(index);
                    Found::Unusable(why)
                }
                // it was deleted to begin a new one: there was none in it
                Ok(_) if files.is_deleted("index") || !is_whole(&files) => Found::Unusable(None),
                Ok(index) => {
                    covers = index.covers();
                    Found::There(RefCell::new(ManuallyDrop::new(index)))
                }
                Err(e) => Found::Unusable(Some(why(&e))),
            },
            _ => Found::Missing,
        };

        if signs == Signs::OnlyIndex && covers == Default::default() {
            return Err(no_store());
        }

        // As a store does it: an index of another one says nothing here. Where nothing of either log can be read nobody can
        // tell. Two zeros: it was never said
        if let Found::There(there) = &index {
            let (salts, tied) = (salts(&Look::new(folder))?, Some(there.borrow().tied_to()));
            // one that was just begun has nothing in it yet, but the version of its rule
            let is_new = (covers.0, covers.1) == Default::default();
            if salts != (None, None) && tied != salts.0 && tied != salts.1 && !is_new {
                (index, covers) = (Found::OfAnotherStore, Default::default());
            }
        }

        let open = |covers, begin_lost_anew| {
            let look = Look::new(folder);
            let settings = Settings { begin_lost_anew, ..Settings::default() };
            Log::open(Arc::new(look.clone()), settings, covers).map(|(log, opening)| (look, log, opening))
        };
        let (mut opened, mut trouble, mut refused) = (open((covers.0, covers.1), false), None, false);
        if matches!(opened, Err(Error::Lost { .. } | Error::Damaged { .. })) {
            // The store would not open. What it is told to go on without is begun anew in memory only. If that is
            // not enough, there is more to see without what the index says of the log's end
            refused = true;
            let mut again = open((covers.0, covers.1), true);
            let without = again.is_err() && covers != Default::default();
            if without {
                again = open(Default::default(), true);
            }
            if again.is_ok() {
                let first = std::mem::replace(&mut opened, again).err();
                trouble = first.filter(|_| without);
            }
        }
        let (look, log, opening) = opened?;
        if matches!(index, Found::There(_)) && (trouble.is_some() || !opening.index_fits) {
            index = Found::OfAnotherLog;
        }
        let unlocked = lock.is_none();
        let mut changes = look.changes()?;
        // every open that follows no close notes how far the logs go, and fills what is kept for a full disk: that mends
        // nothing
        changes.retain(|(name, change)| {
            name != RESERVE.0 && (name != CONFIRMED || !matches!(change, Change::Written { .. }))
        });
        let (closed, not_told) = (closed_at(&Look::new(folder))?, not_told(&Look::new(folder))?);
        let mut view =
            View { look, index, covers, log, changes, closed, not_told, trouble, lost: vec![], unlocked, _lock: lock };
        if refused {
            for kind in [Kind::Statements, Kind::Own] {
                view.lost.extend(view.lost_file(kind)?.map(|file| (kind, file)));
            }
        }
        Ok(view)
    }

    /// If neither a header nor a record of this log can be read on the disk: its last file, or the one it would have.
    /// The log has removed those files by now, in memory, so this looks past it.
    fn lost_file(&self, kind: Kind) -> std::result::Result<Option<String>, Stop> {
        let disk = Look::new(self.look.root());
        let (own, other) = (Self::files_in(&disk, &disk, kind)?, Self::files_in(&disk, &disk, kind.other())?);
        let (mut salt, by_word) = (0, confirmed(&disk, kind)?.salt());
        for (n, _) in &other {
            let header = Segment::read(&disk, kind.other(), *n, AsIt::Lies)?.and_then(|s| s.header());
            salt = header.map_or(salt, |h| h.salt.rotate_left(32));
        }
        for (n, _) in &own {
            let Some(s) = Segment::read(&disk, kind, *n, AsIt::Lies)? else { continue };
            let has_record = |salt| s.items(salt).any(|i| matches!(i, Item::Record(_)));
            if s.header().is_some() || has_record(salt) || by_word.is_some_and(has_record) {
                return Ok(None);
            }
        }
        let end = Segment::names(kind, first(&disk, kind)?)[0].clone();
        Ok(Some(own.last().map_or(end, |f| f.1.clone())))
    }

    /// The segments of a log that have a file on the disk, in order.
    pub fn files(&self, kind: Kind) -> Result<Vec<(u32, String)>> {
        Self::files_in(&Look::new(self.look.root()), &self.look, kind)
    }

    /// The same without those that were removed in `look`.
    fn files_in(disk: &Look, look: &Look, kind: Kind) -> Result<Vec<(u32, String)>> {
        let mut all = vec![];
        for entry in fs::read_dir(disk.root())? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let Some((_, n)) = Segment::of_name(&name).filter(|s| s.0 == kind) else { continue };
            if Segment::is_one(disk, &name, kind, n)? && !look.is_deleted(&name) {
                all.push((n, name));
            }
        }
        all.sort();
        Ok(all)
    }

    /// Segments behind the end of their log. The log cannot list its files: it looks for the next few numbers, and
    /// at its note of the newest one. So it does not see what is behind a wide gap if that note is lost.
    pub fn beyond(&self) -> Result<Vec<(Kind, String)>> {
        let mut all = vec![];
        for kind in [Kind::Statements, Kind::Own] {
            let files = self.files(kind)?.into_iter().filter(|f| f.0 > self.end(kind).segment);
            all.extend(files.map(|(_, name)| (kind, name)));
        }
        Ok(all)
    }

    pub fn is_lost(&self, kind: Kind) -> bool {
        self.lost.iter().any(|l| l.0 == kind)
    }

    /// The index, if it can be asked.
    pub fn index(&self) -> Option<Ref<'_, ManuallyDrop<RedbIndex<Look>>>> {
        match &self.index {
            Found::There(index) => Some(index.borrow()),
            _ => None,
        }
    }

    /// The segments of statements, or of own facts, with the salt of their checksums. `None` in
    /// the place of one that is not there. Only one is in memory at a time.
    pub fn segments(&self, kind: Kind, as_it: AsIt, each: Each) -> std::result::Result<(), Stop> {
        let end = self.end(kind);
        let read = |n| Segment::read(&self.look, kind, n, as_it);
        // Each segment says the salt, and it is the same in all: one with a damaged header takes another's. If none
        // says it the log has found it elsewhere, unless it is lost: in the other log, for both are begun with one salt,
        // turned in one of them, or in the words of how far it is confirmed
        let mut any = None;
        for n in first(&self.look, kind)?..=end.segment {
            let segment = read(n)?;
            if any.is_none() && segment.as_ref().is_some_and(|s| s.header().is_none()) {
                any = Some(match self.salt(kind, as_it)? {
                    Some(salt) => salt,
                    None if self.is_lost(kind) => self.salt(kind.other(), as_it)?.unwrap_or(0).rotate_left(32),
                    None => match (kind, self.log.salts()) {
                        (Kind::Statements, (salt, _)) => salt,
                        (Kind::Own, (_, salt)) => salt.rotate_left(32),
                    },
                });
            }
            let salt = segment.as_ref().and_then(Segment::header).map(|h| h.salt).or(any).unwrap_or(0);
            each(n, segment.as_ref().map(|s| (s, salt)))?;
        }
        Ok(())
    }

    /// The salt of a log, as its last sound header says it.
    pub fn salt(&self, kind: Kind, as_it: AsIt) -> Result<Option<u64>> {
        for n in (1..=self.end(kind).segment).rev() {
            if let Some(h) = Segment::read(&self.look, kind, n, as_it)?.and_then(|s| s.header()) {
                return Ok(Some(h.salt));
            }
        }
        Ok(None)
    }

    /// Where the last whole commit ends.
    pub fn end(&self, kind: Kind) -> Position {
        match kind {
            Kind::Statements => self.log.covers().0,
            Kind::Own => self.log.covers().1,
        }
    }

    /// Where this log ended when the store was closed, if it ends before that now.
    pub fn closed_behind(&self, kind: Kind) -> Option<Position> {
        let at = self.closed.map(|c| if kind == Kind::Statements { c.0 } else { c.1 })?;
        (at > self.end(kind)).then_some(at)
    }

    /// What is lost by the word of that close, as the log itself says it: a store opens it so first.
    pub fn lost_since_closed(&self) -> Result<Vec<Damage>> {
        let is_behind = [Kind::Statements, Kind::Own].iter().any(|kind| self.closed_behind(*kind).is_some());
        let Some(closed) = self.closed.filter(|_| is_behind) else { return Ok(vec![]) };
        match Log::open(Arc::new(Look::new(self.look.root())), Settings::default(), closed) {
            Ok((log, _)) => log.look_through(log.covers(), &NoRule, &mut |_| Ok(())),
            // that a log is lost whole is told already
            Err(Error::Lost { .. } | Error::Damaged { .. }) => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    /// Whether this is before the end of the last whole commit.
    pub fn is_confirmed(&self, kind: Kind, segment: u32, offset: u32) -> bool {
        Position { segment, offset } < self.end(kind)
    }

    pub fn statements(&self) -> std::result::Result<Statements, Stop> {
        let mut found = Statements::default();
        // for each row that was erased: how many statements there were at its last erasure
        let mut erasures: HashMap<Id, usize> = HashMap::new();
        let mut voices: HashSet<Number> = HashSet::new();
        self.segments(Kind::Statements, AsIt::Lies, &mut |n, segment| {
            let Some((segment, salt)) = segment else {
                // the last one may never have been finished: then it has no record
                found.unreadable += usize::from(self.is_confirmed(Kind::Statements, n, HEADER));
                return Ok(());
            };
            for item in segment.items(salt) {
                let record = match item {
                    Item::Record(r) if self.is_confirmed(Kind::Statements, n, r.at.offset) => r,
                    Item::Garbage { from, .. } if self.is_confirmed(Kind::Statements, n, from) => {
                        found.unreadable += 1;
                        continue;
                    }
                    _ => break,
                };
                match record.what {
                    What::Statement { number, first_held, statement, row } => {
                        found.all.push(Statement { number, first_held, statement, row, record, erased: None });
                    }
                    What::Erase { row } => _ = erasures.insert(row, found.all.len()),
                    What::EraseVoice { number, .. } => _ = voices.insert(number),
                    _ => {}
                }
            }
            Ok(())
        })?;
        for (i, s) in found.all.iter_mut().enumerate() {
            let with_its_row = erasures.get(&s.row).is_some_and(|n| i < *n).then_some(By::Row);
            s.erased = with_its_row.or(voices.contains(&s.number).then_some(By::Itself));
        }
        Ok(found)
    }

    /// The text of a statement, from the log. `None`: it is erased, or it is damaged.
    pub fn text(&self, s: &Statement) -> Result<Option<Vec<u8>>> {
        if s.state() != "held" {
            return Ok(None);
        }
        match self.log.statement(s.record.at, &s.statement) {
            Ok(it) => Ok(it.bytes),
            Err(Error::Damaged { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// This device's own facts and the pieces, by the log: where each record is.
    pub fn facts(&self) -> Result<MemoryIndex> {
        let mut facts = MemoryIndex::new();
        let from = (self.log.covers().0, Position::default());
        self.log.walk(from, &NoRule, &mut |c| facts.add(&c))?;
        Ok(facts)
    }

    /// The files of bytes that no record names, neither as a piece nor as one that has to go, by their hash, with their
    /// lengths. The log looks for them itself.
    pub fn unrecorded(&self, facts: &MemoryIndex) -> Result<Vec<(Id, u64)>> {
        let mut files = self.log.unrecorded_pieces(&|space, key| facts.fact(space, key))?.unwrap_or_default();
        files.sort();
        Ok(files)
    }

    /// The logs that a store has begun anew, and nobody has said since that this is judged.
    pub fn was_lost(&self) -> impl Iterator<Item = Kind> + '_ {
        let is = |kind: &Kind| {
            let log = if *kind == Kind::Statements { Which::Statements } else { Which::Facts };
            self.log.is_begun_anew(log) && !self.is_lost(*kind)
        };
        [Kind::Statements, Kind::Own].into_iter().filter(is)
    }

    /// Files of a log that was lost: which log, the name, how long. They lie in the folder under the names they had, and no
    /// store reads them. If the log is one that only this look has begun anew, the next open would set them aside.
    pub fn aside(&self) -> Vec<(Kind, String, u64)> {
        let kind = |log| if log == Which::Statements { Kind::Statements } else { Kind::Own };
        self.log.aside().iter().map(|a| (kind(a.log), a.file.clone(), a.bytes)).collect()
    }

    /// A file that is set aside, with the salt of its log. That is said by its header, or by another of these files. Else by
    /// the other log, for both are begun with one salt, turned in one of them; but that one may have been begun anew too.
    pub fn read_aside(&self, name: &str) -> Result<Option<(Kind, Segment, u64)>> {
        let aside = self.aside();
        let Some((kind, ..)) = aside.iter().find(|a| a.1 == name) else { return Ok(None) };
        let Some(segment) = Segment::of_file(&self.look, name)? else { return Ok(None) };
        let mut salt = segment.header().map(|h| h.salt);
        for (_, other, _) in aside.iter().filter(|a| a.0 == *kind) {
            if salt.is_none() {
                salt = Segment::of_file(&self.look, other)?.and_then(|s| s.header()).map(|h| h.salt);
            }
        }
        let salt = match salt {
            Some(salt) => salt,
            None => self.salt(kind.other(), AsIt::Lies)?.unwrap_or(0).rotate_left(32),
        };
        Ok(Some((*kind, segment, salt)))
    }

    /// Which of these files the index still names as a piece. The log has lost the record.
    pub fn named_by_index(&self, files: &[(Id, u64)]) -> Vec<bool> {
        let Some(index) = self.index() else { return vec![false; files.len()] };
        let is_named = |hash: &Id| guarded(|| index.fact(PIECES, hash)).is_ok_and(|at| at.is_some());
        files.iter().map(|(hash, _)| is_named(hash)).collect()
    }

    /// Whether the store has written one of these three words. Only that one of its two files is there counts.
    pub fn has_said(&self, word: &str) -> Result<bool> {
        let there = |name: &str| -> Result<bool> { Ok(self.look.on_disk(name)?.is_some()) };
        Ok(there(word)? || there(&[word, "-2"].concat())?)
    }

    /// Whether the store has written down that facts were lost: what is not there may have been. `None`: it
    /// has not. The words are for the reader.
    pub fn facts_lost(&self) -> Result<Option<&'static str>> {
        Ok(if self.has_said(FACTS_LOST)? {
            Some("this store has said that facts were lost: what is not there may have been")
        } else if !self.has_said(FACTS_INDEXED)? {
            None
        } else if matches!(self.index, Found::There(_)) {
            Some(
                "this store has said that its log may have lost facts that only its index still names. They are known as \
                 long as that index is kept, so do not remove it. This tool lists facts from the log, without them",
            )
        } else if matches!(self.index, Found::OfAnotherLog) {
            Some(
                "this store has said that its log may have lost facts that only its index still names. That index does not \
                 fit this log and is not asked here: do not remove it, for the next open takes the names from it if it can",
            )
        } else {
            Some(
                "this store has said that its log may have lost facts that only its index still named, and that index is \
                 not used here: what is not there may have been",
            )
        })
    }

    /// What the reader has to know: that the store was not closed, and what is not as the store would show it.
    pub fn notes(&self, facts: Option<&MemoryIndex>, out: &mut dyn Write) -> std::result::Result<(), Stop> {
        if self.unlocked {
            writeln!(out, "note: there is no lock file, so no store can be kept out while this looks")?;
        }
        if let Some(e) = &self.trouble {
            writeln!(out, "note: a store would not open here: {e}")?;
        }
        match &self.index {
            Found::Missing => writeln!(out, "note: there is no index. The next open makes it from the log")?,
            Found::OtherFormat(f) if *f < FORMAT => {
                let what = "the index was not checked, and is not used here; the next open makes a new one";
                writeln!(out, "note: the index has format {f}, and this tool knows {FORMAT}: {what}")?;
            }
            Found::OtherFormat(f) => {
                let what = "the index was not checked, and is not used here. A newer tool can read it; a store \
                            opened by a program as old as this one throws it away";
                writeln!(out, "note: the index has format {f}, and this tool knows {FORMAT}: {what}")?;
            }
            Found::Unusable(why) => {
                let why = why.as_ref().map(|why| format!(": {why}")).unwrap_or_default();
                writeln!(out, "note: the index does not open{why}. The next open makes a new one")?;
            }
            Found::OfAnotherStore => {
                let what = "a store takes nothing from it, and makes a new one";
                writeln!(
                    out,
                    "note: the index was made from the log of another store, or of logs that were lost since: {what}"
                )?;
            }
            Found::OfAnotherLog => {
                writeln!(out, "note: the index does not fit this log, and is not used here. {KEEP_IT}")?;
            }
            Found::There(_) if (self.covers.0, self.covers.1) != self.log.covers() => {
                writeln!(out, "note: the store was not closed: its index ends before the log does")?;
            }
            Found::There(_) => {}
        }
        let aside = self.aside();
        for kind in [Kind::Statements, Kind::Own] {
            let files = || aside.iter().filter(|a| a.0 == kind);
            let (n, bytes) = (files().count(), files().fold(0u64, |n, a| n.saturating_add(a.2)));
            if n > 0 && !self.is_lost(kind) {
                let log = kind.words();
                writeln!(
                    out,
                    "note: {log} was lost and begun anew. {n} files of the lost one, {bytes} bytes, are set aside: no store \
                     reads them, and no erasure reaches what is in them. See list. Whoever has judged them can have the \
                     program remove them (Store::remove_aside); this tool does not. Old files of it are brought back into a \
                     copy only: an open can take one for a segment that was tidied away, and delete it"
                )?;
            } else if self.was_lost().any(|lost| lost == kind) {
                let log = kind.words();
                writeln!(
                    out,
                    "note: {log} was lost and begun anew, and no file was left of the lost one. The program says so at every \
                     open until somebody has judged it (Store::remove_aside)"
                )?;
            }
        }
        // damage, or a power cut while it was written. The open does without, and writes it again
        if note(&self.look, TIDYING)?.is_some_and(|n| n.sound.len() < 2) {
            writeln!(out, "note: tidying has not two sound copies, as a power cut may leave it")?;
        }
        self.not_told(out)?;
        for kind in [Kind::Statements, Kind::Own] {
            if let Some(Position { segment, offset }) = self.closed_behind(kind) {
                let log = kind.words();
                writeln!(
                    out,
                    "note: when the store was closed {log} went on up to {offset} in segment {segment}. Its end is lost since"
                )?;
            }
        }
        if self.has_said(STATEMENTS_LOST)? {
            writeln!(out, "note: this store has said that statements were lost: what is not there may have been")?;
        }
        let beyond = self.beyond()?;
        if !beyond.is_empty() {
            let n = beyond.len();
            writeln!(out, "note: {n} files of segments lie behind the end of their log, and are not shown. See check")?;
        }
        let mut loose = 0;
        if let Some(facts) = facts {
            if let Some(said) = self.facts_lost()? {
                writeln!(out, "note: {said}")?;
            }
            facts.facts(LOOSE, &[], &mut |_, _| {
                loose += 1;
                Walk::On
            })?;
        }
        if self.changes.is_empty() && loose == 0 {
            return Ok(());
        }
        let (log, own) = (first(&self.look, Kind::Statements)?, first(&self.look, Kind::Own)?);
        let is_before =
            |name: &str| Segment::of_name(name).is_some_and(|(kind, n)| n < if kind == Kind::Own { own } else { log });
        match self.lost.is_empty() {
            true => {
                writeln!(
                    out,
                    "note: this store needs recovery and is shown as it lies. The next open of the store would"
                )?;
            }
            false => {
                writeln!(out, "note: the next open refuses this store. Told to go on without what is lost, it would")?;
            }
        }
        for (name, change) in &self.changes {
            match change {
                Change::Made => writeln!(out, "  make {name}")?,
                Change::Removed if is_before(name) => {
                    writeln!(out, "  remove {name}: its log begins behind it. If somebody put it there, copy it first")?
                }
                Change::Removed if name.starts_with("log-") => {
                    writeln!(out, "  remove {name}: a tidying was interrupted, and the segment's other file counts")?;
                }
                Change::Removed => writeln!(out, "  remove {name}")?,
                Change::Cut { to, from } => {
                    let n = from - to;
                    writeln!(out, "  cut {n} bytes off {name} at {to}: they follow the last whole commit")?;
                }
                Change::Written { at } => writeln!(out, "  write in {name} from {at} on")?,
            }
        }
        if loose > 0 {
            writeln!(out, "  remove {loose} files of pieces that were not finished, or not removed")?;
        }
        Ok(())
    }
}

impl View {
    /// What the file `not-told` says, but for the damage: that is among the faults that `check` tells.
    fn not_told(&self, out: &mut dyn Write) -> std::result::Result<(), Stop> {
        let len =
            self.look.on_disk(NOT_TOLD)?.map(|f| f.metadata()).transpose().map_err(Error::Io)?.map_or(0, |m| m.len());
        if len == 0 {
            return Ok(());
        }
        let NotTold { damage, cut, index_broke, unread, .. } = &self.not_told;
        let what = "holds what an open of this store found and may have mended since. Every open tells it again until the \
                    program has changed something or closed the store. It can be all that has the names of lost facts: keep it";
        writeln!(out, "note: {NOT_TOLD} {what}")?;
        if !damage.is_empty() {
            writeln!(out, "  damage: see check")?;
        }
        if *cut > 0 {
            writeln!(out, "  {cut} bytes that were never confirmed were cut off, as after a power cut")?;
        }
        if let Some(why) = index_broke {
            let why = match why {
                Broke::Damaged { file, at } => format!("the block at {at} of {file} does not match its checksum"),
                Broke::Full => "there was no room for it".into(),
                Broke::Io => "it could not be read or written".into(),
                Broke::Panicked => "its engine panicked".into(),
                Broke::OtherLog => "it was made from the log of another store".into(),
                Broke::Older => "it was an older one of this store".into(),
                _ => "it gave an error".into(),
            };
            writeln!(out, "  the index was of no use: {}", line(&why))?;
        }
        if *unread > 0 {
            writeln!(out, "  {unread} bytes of it cannot be read: a write that a power cut stopped, or damage")?;
        }
        Ok(())
    }
}

/// Why an index does not open.
fn why(e: &Error) -> String {
    match e {
        Error::Damaged { at: 0, .. } => "it has no sound head".into(),
        Error::Damaged { at, .. } => format!("the block at {at} does not match its checksum"),
        Error::Invalid(what) => (*what).into(),
        // an engine's error can have bytes of the file in it
        e => line(e),
    }
}

/// An index spoils its file when it reads something wrong while it opens.
fn is_whole(files: &Look) -> bool {
    !matches!(files.changes(), Ok(c) if c.iter().any(|(_, c)| matches!(c, Change::Cut { to: 0, .. })))
}

/// A record's file and place in words.
pub fn place(segment: &str, at: At) -> String {
    format!("{segment} at {}, {} bytes", at.offset, at.len)
}
