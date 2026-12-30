//! The log's files as they lie, read by the format that is written down in the library's `src/log/mod.rs`.
//!
//! The log itself says where a statement is and gives its bytes. It does not say what a record's head is, nor
//! when the record of an erasure, one of the two copies of a header, or a mark over a whole body is damaged. So the tool reads the records once more by itself. It only reads: what to do
//! about a record that is not sound is the log's to say.
use super::look::{Look, LookFile};
use ceg_store::{
    files::{File, Files},
    types::{At, Id, Number, Space},
    Result,
};

/// Where the first record of a segment begins.
pub const HEADER: u32 = 1024;
const COPY: usize = 512;
const HEADER_LEN: usize = 48;
const FIXED: usize = 40;
const ALIGN: usize = 8;
const MAX_HEAD: usize = FIXED + 16 + 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Statements,
    Own,
}

/// Which bytes of a file to read.
#[derive(Clone, Copy)]
pub enum AsIt {
    Lies,
    /// After the next open of the store, which cuts off an unfinished end and finishes erasures.
    WillBe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub generation: u32,
    pub salt: u64,
}

/// What a record says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Statement {
        number: Number,
        first_held: u64,
        statement: Id,
        row: Id,
    },
    Put {
        space: Space,
    },
    Delete,
    Erase {
        row: Id,
    },
    /// One voice of a row, and the others stay.
    EraseVoice {
        number: Number,
        row: Id,
    },
    Tidied,
    End {
        start: u32,
        records: u32,
    },
    /// Nothing can be read here any more. [`Segment::items`] gives it as a hole and not as a record.
    WrittenOver,
    /// A sound record of a kind this tool does not know: a newer program wrote it.
    Other(u8),
}

/// What is behind a record's head. Its bytes are not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Whole,
    /// Overwritten. So many bytes are kept of what the rule read; `sound`: they match their checksum; `left`: there is
    /// more behind them than zeros, so the overwriting was cut short.
    Erased {
        kept: u32,
        sound: bool,
        left: bool,
    },
    Damaged,
}

/// A record whose head is sound.
#[derive(Clone, Debug)]
pub struct Record {
    pub what: What,
    pub at: At,
    pub head_len: u32,
    pub body_len: u32,
    pub body_crc: u32,
    pub body: Body,
    /// The mark is neither empty nor sound.
    pub mark_damaged: bool,
}

pub enum Item {
    Record(Record),
    /// Bytes that are no record.
    Garbage {
        from: u32,
        to: u32,
        hole: Hole,
    },
}

/// What is in bytes that are no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hole {
    /// Something in which there is no sound head.
    Unreadable,
    /// Nothing but zeros, and nothing says that a store wrote them.
    Zeros,
    /// The record of kind 8: a store could not read what was here, or had to erase it unread. It wrote over it, and says so.
    /// It is never counted among the records of a commit.
    WrittenOver,
}

/// One segment, all of it in memory.
pub struct Segment {
    pub number: u32,
    pub name: String,
    /// The two copies of its header.
    pub headers: [Option<Header>; 2],
    pub bytes: Vec<u8>,
}

/// Reads numbers and never past the end.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (a, b) = self.0.split_first_chunk()?;
        self.0 = b;
        Some(*a)
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
}

/// A checksum over parts.
fn crc(parts: &[&[u8]]) -> u32 {
    let mut c = crc32fast::Hasher::new();
    parts.iter().for_each(|p| c.update(p));
    c.finalize()
}

/// The number of the format, the last byte of a header's first 8.
pub const LOG_FORMAT: u8 = b'1';

/// If a copy of this segment's header is sound and says a higher format than this tool knows: that format's number. The
/// first 8 bytes of a header, its length, its two places and its checksum are the same in every format.
pub fn newer(look: &Look, name: &str) -> Result<Option<char>> {
    let Some(file) = look.open(name, false)? else { return Ok(None) };
    let mut b = vec![0; HEADER as usize];
    file.read_at(&mut b, 0)?;
    let format = |at| {
        let h = b.get(at..)?.get(..HEADER_LEN)?;
        let sound = h.starts_with(b"cegstor") && h[HEADER_LEN - 4..] == crc(&[&h[..HEADER_LEN - 4]]).to_le_bytes();
        (sound && h[7] > LOG_FORMAT).then_some(h[7].into())
    };
    Ok(format(0).or(format(COPY)))
}

impl Header {
    fn read(b: &[u8], of: Kind, number: u32) -> Option<Header> {
        let b = b.get(..HEADER_LEN)?;
        let mut r = Bytes(b);
        let (magic, kind, segment, generation) = (r.array::<8>()?, r.u32()?, r.u32()?, r.u32()?);
        let (_, salt, _, _) = (r.u32()?, r.u64()?, r.u64()?, r.u32()?);
        let sound = magic == *b"cegstor1" && r.u32()? == crc(&[&b[..HEADER_LEN - 4]]);
        (sound && kind == of as u32 && segment == number).then_some(Header { generation, salt })
    }
}

impl Kind {
    pub fn other(self) -> Kind {
        match self {
            Kind::Statements => Kind::Own,
            Kind::Own => Kind::Statements,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Kind::Statements => "the log of statements",
            Kind::Own => "the log of own facts",
        }
    }
}

impl Segment {
    pub fn header(&self) -> Option<Header> {
        self.headers[0].or(self.headers[1])
    }

    /// The names a segment can have.
    pub fn names(kind: Kind, number: u32) -> Vec<String> {
        match kind {
            Kind::Statements => vec![format!("log-{number:08}"), format!("log-{number:08}-b")],
            Kind::Own => vec![format!("own-{number:08}")],
        }
    }

    /// Whether a segment has two files also after the next open, which removes the one that does not count.
    pub fn has_two(look: &Look, number: u32) -> Result<bool> {
        for name in Self::names(Kind::Statements, number) {
            if !Self::is_one(look, &name, Kind::Statements, number)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether this file is a segment for the log, and not one that was never finished or is gone.
    pub fn is_one(look: &Look, name: &str, kind: Kind, number: u32) -> Result<bool> {
        let Some(file) = look.open(name, false)? else { return Ok(false) };
        let mut b = vec![0; HEADER as usize];
        file.read_at(&mut b, 0)?;
        let header = |at| Header::read(b.get(at..)?, kind, number);
        Ok(file.size()? > HEADER.into() || header(0).or(header(COPY)).is_some())
    }

    /// Which segment has a file of this name.
    pub fn of_name(name: &str) -> Option<(Kind, u32)> {
        let kind = match name.get(..4)? {
            "log-" => Kind::Statements,
            "own-" => Kind::Own,
            _ => return None,
        };
        let number = name.get(4..12)?.parse().ok()?;
        Self::names(kind, number).iter().any(|n| n == name).then_some((kind, number))
    }

    /// One file as it lies on the disk, whatever log or segment counts: for files that a store has set aside.
    pub fn of_file(look: &Look, name: &str) -> Result<Option<Segment>> {
        let (Some((kind, number)), Some(file)) = (Self::of_name(name), Look::new(look.root()).open(name, false)?)
        else {
            return Ok(None);
        };
        let mut bytes = vec![0; file.size()?.min(u32::MAX.into()) as usize];
        file.read_at(&mut bytes, 0)?;
        let headers = [0, COPY].map(|at| Header::read(bytes.get(at..)?, kind, number));
        Ok(Some(Segment { number, name: name.into(), headers, bytes }))
    }

    /// The space and the key of a record of a fact.
    pub fn fact(&self, r: &Record) -> Option<(Space, &[u8])> {
        let head = self.bytes.get(r.at.offset as usize..)?.get(FIXED..r.head_len as usize)?;
        let mut f = Bytes(head);
        let (space, len) = (f.u16()?, f.u16()?);
        // behind them the place of the older value
        Some((space, head.get(16..16 + usize::from(len))?))
    }

    /// The file of a segment that counts, as the log found it: `look` knows which of two it would remove.
    /// `None`: there is none.
    pub fn read(look: &Look, kind: Kind, number: u32, as_it: AsIt) -> Result<Option<Segment>> {
        let mut best: Option<(String, LookFile, [Option<Header>; 2])> = None;
        for name in Self::names(kind, number) {
            if look.is_deleted(&name) {
                continue;
            }
            let file = match as_it {
                // a layer of its own, to which nothing was written
                AsIt::Lies => Look::new(look.root()).open(&name, false)?,
                AsIt::WillBe => look.open(&name, false)?,
            };
            let Some(file) = file else { continue };
            let mut b = vec![0; HEADER as usize];
            file.read_at(&mut b, 0)?;
            let headers = [0, COPY].map(|at| Header::read(b.get(at..)?, kind, number));
            let newest = |h: &[Option<Header>; 2]| h[0].or(h[1]).map(|h| h.generation);
            let empty = newest(&headers).is_none() && file.size()? <= HEADER.into();
            if !empty && best.as_ref().is_none_or(|b| newest(&b.2) < newest(&headers)) {
                best = Some((name, file, headers));
            }
        }
        let Some((name, file, headers)) = best else { return Ok(None) };
        let mut bytes = vec![0; file.size()?.min(u32::MAX.into()) as usize];
        file.read_at(&mut bytes, 0)?;
        Ok(Some(Segment { number, name, headers, bytes }))
    }

    /// Everything in it from its header to its end, with the salt of its chain.
    pub fn items(&self, salt: u64) -> impl Iterator<Item = Item> + '_ {
        let mut at = HEADER as usize;
        std::iter::from_fn(move || {
            if at >= self.bytes.len() {
                return None;
            }
            let from = at;
            if let Some(r) = self.record(salt, at) {
                at += r.at.len as usize;
                let (from, to) = (from as u32, at as u32);
                return Some(match (&r.what, r.body) {
                    // only its head came to the disk, before what it was to write over
                    (What::WrittenOver, Body::Damaged) => Item::Garbage { from, to, hole: Hole::Unreadable },
                    (What::WrittenOver, _) => Item::Garbage { from, to, hole: Hole::WrittenOver },
                    _ => Item::Record(r),
                });
            }
            at += ALIGN;
            while at < self.bytes.len() && self.head(salt, at).is_none() {
                at += ALIGN;
            }
            at = at.min(self.bytes.len());
            let zero = self.bytes.get(from..at).is_some_and(|b| b.iter().all(|b| *b == 0));
            let hole = if zero { Hole::Zeros } else { Hole::Unreadable };
            Some(Item::Garbage { from: from as u32, to: at as u32, hole })
        })
    }

    /// The lengths of a sound head: the record, the head.
    fn head(&self, salt: u64, at: usize) -> Option<(usize, usize)> {
        let b = self.bytes.get(at..)?;
        let fixed = b.get(..FIXED)?;
        if fixed[0] != 0xCE {
            return None;
        }
        let mut r = Bytes(&fixed[4..]);
        let (len, head) = (r.u32()? as usize, r.u32()? as usize);
        let sane = (FIXED..=MAX_HEAD).contains(&head) && head <= len && len <= b.len();
        if !sane || len % ALIGN != 0 || head % ALIGN != 0 {
            return None;
        }
        let h = &b[..head];
        let place = self.place(salt, at);
        (h[20..24] == crc(&[&place, &h[..20], &h[FIXED..]]).to_le_bytes()).then_some((len, head))
    }

    /// What every checksum of a head begins with.
    fn place(&self, salt: u64, at: usize) -> [u8; 16] {
        let mut place = [0; 16];
        place[..8].copy_from_slice(&salt.to_le_bytes());
        place[8..12].copy_from_slice(&self.number.to_le_bytes());
        place[12..].copy_from_slice(&(at as u32).to_le_bytes());
        place
    }

    fn record(&self, salt: u64, at: usize) -> Option<Record> {
        let (len, head) = self.head(salt, at)?;
        let (h, area) = self.bytes.get(at..at + len)?.split_at_checked(head)?;
        let mut r = Bytes(&h[12..]);
        let (body_len, body_crc, _) = (r.u32()?, r.u32()?, r.u32()?);
        let mark = &h[24..FIXED];
        let mut m = Bytes(mark);
        let (state, kept, kept_crc, mark_crc) = (m.u32()?, m.u32()?, m.u32()?, m.u32()?);
        let empty = mark.iter().all(|b| *b == 0);
        let erased = state == 1 && mark_crc == crc(&[b"mark", &self.place(salt, at), &mark[..12]]);
        let matches = |len: u32, sum: u32| area.get(..len as usize).is_some_and(|b| crc(&[b]) == sum);
        let body = match erased {
            true => {
                let sound = matches(kept, kept_crc);
                let rest = area.get(if sound { kept as usize } else { 0 }..).unwrap_or_default();
                Body::Erased { kept, sound, left: rest.iter().any(|b| *b != 0) }
            }
            false if matches(body_len, body_crc) => Body::Whole,
            false => Body::Damaged,
        };
        let at = At { segment: self.number, offset: at as u32, len: len as u32 };
        let mark_damaged = !empty && !erased;
        let what = Self::what(h[1], &h[FIXED..])?;
        Some(Record { what, at, head_len: head as u32, body_len, body_crc, body, mark_damaged })
    }

    fn what(kind: u8, fields: &[u8]) -> Option<What> {
        let mut f = Bytes(fields);
        Some(match kind {
            1 => What::Statement { number: f.u64()?, first_held: f.u64()?, statement: f.array()?, row: f.array()? },
            2 => What::Put { space: f.u16()? },
            3 => What::Delete,
            4 => What::Erase { row: f.array()? },
            5 => What::EraseVoice { number: f.u64()?, row: f.array()? },
            6 => What::Tidied,
            7 => What::End { start: f.u32()?, records: f.u32()? },
            8 => What::WrittenOver,
            0 => return None,
            _ => What::Other(kind),
        })
    }
}

/// The small files that are written twice, in two sectors, and what they begin with. Two numbers follow.
pub const OWN_FIRST: (&str, &[u8; 8]) = ("own-first", b"cegfirst");
/// There only if the log of statements was begun anew behind one that was lost.
pub const LOG_FIRST: (&str, &[u8; 8]) = ("log-first", b"cegfirst");
pub const TIDYING: (&str, &[u8; 8]) = ("tidying", b"cegtidy1");
/// How far each log goes: which log, and the number of its newest segment.
pub const NEWEST: [(&str, &[u8; 8]); 2] = [("newest-log", b"cegnewst"), ("newest-own", b"cegnewst")];
pub const SMALL: [(&str, &[u8; 8]); 5] = [OWN_FIRST, LOG_FIRST, TIDYING, NEWEST[0], NEWEST[1]];

/// What such a file says.
pub struct Note {
    /// The two numbers of each sound copy.
    pub sound: Vec<(u32, u32)>,
    pub len: usize,
}

/// Read one as it lies on the disk; `None`: it is not there.
pub fn note(look: &Look, file: (&str, &[u8; 8])) -> Result<Option<Note>> {
    note_in(&Look::new(look.root()), file)
}

fn note_in(look: &Look, (name, magic): (&str, &[u8; 8])) -> Result<Option<Note>> {
    let Some(file) = look.open(name, false)? else { return Ok(None) };
    let mut b = vec![0; COPY + 20];
    let len = file.read_at(&mut b, 0)?;
    b.truncate(len);
    let read = |at: usize| {
        let b = b.get(at..at + 20)?;
        let mut r = Bytes(&b[8..]);
        let numbers = (r.u32()?, r.u32()?);
        // the note of one log in the place of the other's says nothing
        let is_its_own = NEWEST.iter().position(|n| n.0 == name).is_none_or(|kind| numbers.0 as usize == kind);
        // files of a lost log are set aside before that number
        let aside = [OWN_FIRST.0, LOG_FIRST.0].contains(&name) && b[..8] == *b"cegaside";
        ((b[..8] == *magic || aside) && b[16..] == crc(&[&b[..16]]).to_le_bytes() && is_its_own).then_some(numbers)
    };
    Ok(Some(Note { sound: [0, COPY].into_iter().filter_map(read).collect(), len }))
}

/// The first segment of a log, as the log found it: those before it are given up.
pub fn first(look: &Look, kind: Kind) -> Result<u32> {
    let file = if kind == Kind::Own { OWN_FIRST } else { LOG_FIRST };
    let note = note_in(look, file)?.map(|n| n.sound).unwrap_or_default();
    Ok(note.into_iter().filter(|(lowest, first)| lowest < first).map(|n| n.1).max().unwrap_or(1))
}

/// The format of the index by its newest sound head. There are two, at 0 and at 4096, as `src/index/blocks.rs` has
/// it: "cegidx", 0, the format · sequence u64 · length u64 · crc u32 of the 512 bytes without it · 0 u32 · the rest.
/// `None`: there is no sound head.
pub fn index_format(look: &Look) -> Result<Option<u8>> {
    let Some(file) = look.on_disk("index")? else { return Ok(None) };
    let mut newest = None;
    for at in [0, 4096] {
        let mut b = [0; 512];
        super::look::read_file(&file, &mut b, at)?;
        if b[..7] == *b"cegidx\0" && b[24..28] == crc(&[&b[..24], &b[28..]]).to_le_bytes() {
            newest = newest.max(Bytes(&b[8..]).u64().map(|sequence| (sequence, b[7])));
        }
    }
    Ok(newest.map(|n| n.1))
}

/// Room that an erasure on a full disk may take. What is in it says nothing, and how much of it is there is no fault.
pub const RESERVE: (&str, u64) = ("reserve", ceg_store::log::RESERVE_WHOLE);

/// How far each log was confirmed, as the log notes it behind each commit: three words for each.
pub const CONFIRMED: &str = "confirmed";
const WORDS: usize = 3;

/// What the file `confirmed` has of one log.
#[derive(Default)]
pub struct Confirmed {
    /// The salt of the log it was written for, the segment, and the place in it.
    pub words: Vec<(u64, u32, u32)>,
    /// So many of the three have something in them that is no such word.
    pub torn: usize,
}

impl Confirmed {
    /// The salt of a log without a sound header, as the log takes it from here: that of the newest word, if a second place has it
    /// too. It counts only if a record is sound with it.
    pub fn salt(&self) -> Option<u64> {
        let salt = self.words.iter().max_by_key(|w| (w.1, w.2))?.0;
        (self.words.iter().filter(|w| w.0 == salt).count() > 1).then_some(salt)
    }
}

pub fn confirmed(look: &Look, kind: Kind) -> Result<Confirmed> {
    let mut found = Confirmed::default();
    let Some(file) = Look::new(look.root()).open(CONFIRMED, false)? else { return Ok(found) };
    for i in 0..WORDS {
        let mut b = [0; 32];
        let n = file.read_at(&mut b, ((kind as usize * WORDS + i) * COPY) as u64)?;
        let mut r = Bytes(&b[8..]);
        let mut word = || {
            let (of, segment, offset, salt, sum) = (r.u32()?, r.u32()?, r.u32()?, r.u64()?, r.u32()?);
            let sound = b[..8] == *b"cegsures" && of == kind as u32 && sum == crc(&[&b[..28]]);
            (sound && segment > 0 && offset >= HEADER).then_some((salt, segment, offset))
        };
        match word() {
            Some(word) => found.words.push(word),
            None => found.torn += usize::from(b[..n].iter().any(|b| *b != 0)),
        }
    }
    Ok(found)
}
