//! A store, opened to be looked at.
use super::{
    look::{Change, Look},
    raw::{copies, AsIt, Body, Item, Kind, Record, Segment, What, HEADER, TIDYING},
    say::Stop,
};
use ceg_store::{
    index::{Index, MemoryIndex, RedbIndex, Walk},
    log::{Log, Settings, LOOSE},
    types::{At, Id, Number, Position, Reading, Rule},
    Error, Result,
};
use fs4::fs_std::FileExt;
use std::{
    cell::{Ref, RefCell},
    collections::HashMap,
    fs,
    io::{self, Write},
    mem::ManuallyDrop,
    panic::{catch_unwind, set_hook, take_hook, AssertUnwindSafe},
    path::Path,
    sync::Arc,
};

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
    /// There is one, and it does not open.
    Unusable,
    /// It opens, and is not of this log, or the log has lost its end.
    OfAnotherLog,
    /// Never dropped: its engine would write once more, and may panic.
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
    /// What is damaged so that the log did not open with it.
    pub trouble: Option<Error>,
    /// There is no lock file, so nobody can be kept out.
    unlocked: bool,
    /// Held as long as the process lives.
    _lock: Option<fs::File>,
}

/// One statement of the log.
pub struct Statement {
    pub number: Number,
    pub first_held: u64,
    pub statement: Id,
    pub row: Id,
    pub record: Record,
    /// The log says that its row was erased after it came.
    pub erased: bool,
}

impl Statement {
    pub fn is_erased(&self) -> bool {
        self.erased || matches!(self.record.body, Body::Erased { .. })
    }

    /// An erasure was not finished: the text is still in the file.
    pub fn text_left(&self) -> bool {
        self.erased && !matches!(self.record.body, Body::Erased { .. })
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

/// Whether a file of a log is in this folder.
fn is_store(folder: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(folder)? {
        let name = entry?.file_name();
        if name.to_string_lossy().starts_with("log-0") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What is done with each segment: its number, and the segment with the salt of its checksums.
type Each<'a> = &'a mut dyn FnMut(u32, Option<(&Segment, u64)>) -> std::result::Result<(), Stop>;

impl View {
    pub fn open(folder: &Path) -> std::result::Result<View, Stop> {
        if !is_store(folder).map_err(Error::Io)? {
            return Err(Stop::Store(Error::Invalid("there is no store in this folder")));
        }
        let lock = lock(folder)?;
        // the index writes to its own file and the log to its own: each has a layer of its own
        let files = Look::new(folder);
        let there = files.on_disk("index").map_err(Error::Io)?.map(|f| f.metadata()).transpose().map_err(Error::Io)?;
        let mut covers = Default::default();
        let mut index = match there {
            Some(m) if m.len() > 0 => match guarded(|| RedbIndex::open(files.clone())) {
                // it was deleted to begin a new one
                Ok(_) if files.is_deleted("index") || !is_whole(&files) => Found::Unusable,
                Ok(index) => {
                    covers = index.covers();
                    Found::There(RefCell::new(ManuallyDrop::new(index)))
                }
                Err(_) => Found::Unusable,
            },
            _ => Found::Missing,
        };

        let open = |covers| {
            let look = Look::new(folder);
            Log::open(Arc::new(look.clone()), Settings::default(), covers).map(|(log, opening)| (look, log, opening))
        };
        let (mut opened, mut trouble) = (open((covers.0, covers.1)), None);
        if matches!(opened, Err(Error::Damaged { .. })) && covers != Default::default() {
            // the store would not open. Without what the index says of the log's end there is more to see
            let again = open(Default::default());
            if again.is_ok() {
                trouble = std::mem::replace(&mut opened, again).err();
            }
        }
        let (look, log, opening) = opened?;
        if matches!(index, Found::There(_)) && (trouble.is_some() || !opening.index_fits) {
            index = Found::OfAnotherLog;
        }
        let changes = look.changes()?;
        Ok(View { look, index, covers, log, changes, trouble, unlocked: lock.is_none(), _lock: lock })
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
        // each segment says the salt, and it is the same in all: one with a damaged header takes another's
        let mut salt = None;
        for n in 1..=end.segment {
            let segment = read(n)?;
            salt = segment.as_ref().and_then(Segment::header).map(|h| h.salt).or(salt);
            for other in n + 1..=end.segment {
                if salt.is_some() {
                    break;
                }
                salt = read(other)?.and_then(|s| s.header()).map(|h| h.salt);
            }
            each(n, segment.as_ref().map(|s| (s, salt.unwrap_or(0))))?;
        }
        Ok(())
    }

    /// Where the last whole commit ends.
    pub fn end(&self, kind: Kind) -> Position {
        match kind {
            Kind::Statements => self.log.covers().0,
            Kind::Own => self.log.covers().1,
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
                        found.all.push(Statement { number, first_held, statement, row, record, erased: false });
                    }
                    What::Erase { row } => _ = erasures.insert(row, found.all.len()),
                    _ => {}
                }
            }
            Ok(())
        })?;
        for (i, s) in found.all.iter_mut().enumerate() {
            s.erased = erasures.get(&s.row).is_some_and(|n| i < *n);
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
            Found::Unusable => writeln!(out, "note: the index does not open. The next open makes a new one")?,
            Found::OfAnotherLog => {
                writeln!(out, "note: the index does not fit this log, and is not used here")?;
            }
            Found::There(_) if (self.covers.0, self.covers.1) != self.log.covers() => {
                writeln!(out, "note: the store was not closed: its index ends before the log does")?;
            }
            Found::There(_) => {}
        }
        // damage, or a power cut while it was written. The open does without, and writes it again
        if matches!(copies(&self.look, TIDYING).map_err(Error::Io)?, Some((0 | 1, _))) {
            writeln!(out, "note: tidying has not two sound copies, as a power cut may leave it")?;
        }
        let mut loose = 0;
        if let Some(facts) = facts {
            facts.facts(LOOSE, &[], &mut |_, _| {
                loose += 1;
                Walk::On
            })?;
        }
        if self.changes.is_empty() && loose == 0 {
            return Ok(());
        }
        writeln!(out, "note: this store needs recovery and is shown as it lies. The next open of the store would")?;
        for (name, change) in &self.changes {
            match change {
                Change::Made => writeln!(out, "  make {name}")?,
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

/// An index spoils its file when it reads something wrong while it opens.
fn is_whole(files: &Look) -> bool {
    !matches!(files.changes(), Ok(c) if c.iter().any(|(_, c)| matches!(c, Change::Cut { to: 0, .. })))
}

/// A record's file and place in words.
pub fn place(segment: &str, at: At) -> String {
    format!("{segment} at {}, {} bytes", at.offset, at.len)
}
