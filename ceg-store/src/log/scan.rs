//! Reading a segment from one end to the other, whatever is in it.
use super::record::{self, Body, Head, Mark, Seal, What, ALIGN, FIXED};
use crate::{files::File, types::Number, Result};

const CHUNK: u64 = 1 << 20;

/// A part of a file in memory.
struct Window<'a, F: File> {
    file: &'a F,
    end: u64,
    at: u64,
    buf: Vec<u8>,
}

impl<F: File> Window<'_, F> {
    /// `len` bytes at `at`; `None` if the file, or the part that is read, ends before.
    fn get(&mut self, at: u64, len: usize) -> Result<Option<&[u8]>> {
        let to = at + len as u64;
        if to > self.end {
            return Ok(None);
        }
        if at < self.at || to > self.at + self.buf.len() as u64 {
            self.buf.resize((len as u64).max(CHUNK).min(self.end - at) as usize, 0);
            self.at = at;
            let n = self.file.read_at(&mut self.buf, at);
            self.buf.truncate(*n.as_ref().unwrap_or(&0));
            n?;
        }
        let from = (at - self.at) as usize;
        Ok(self.buf.get(from..from + len))
    }

    fn forget(&mut self) {
        self.buf.clear();
    }
}

/// What is found in a segment.
#[derive(Debug)]
pub(super) enum Item {
    /// A record whose head is sound.
    Record(Head, Body),
    /// Bytes that are no record.
    Garbage { from: u32, to: u32, hole: Hole },
}

/// What is in bytes that are no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hole {
    /// Something that nobody can read.
    Text,
    /// Zeros, and nothing says that the log wrote them.
    Zeros,
    /// The log wrote over it ([`What::Blank`]), and it was told of or was to go.
    Blank,
}

/// Walks the records of a segment. What is damaged is stepped over, never trusted.
pub(super) struct Scanner<'a, F: File> {
    win: Window<'a, F>,
    seal: Seal,
    at: u32,
    /// Where records that say that they were overwritten still have text: see [`Chain::fill`](super::chain::Chain::fill).
    pub left: Vec<(u32, u32)>,
}

impl<'a, F: File> Scanner<'a, F> {
    pub fn new(file: &'a F, seal: Seal, from: u32, to: u32) -> Self {
        Scanner { win: Window { file, end: to.into(), at: 0, buf: vec![] }, seal, at: from, left: vec![] }
    }

    fn head(&mut self, at: u32) -> Result<Option<Head>> {
        let end = self.win.end;
        let Some(len) = self.win.get(at.into(), FIXED)?.and_then(record::head_len) else { return Ok(None) };
        let head = self.win.get(at.into(), len)?.and_then(|b| record::decode(self.seal, at, b));
        Ok(head.filter(|h| u64::from(at) + u64::from(h.at.len) <= end))
    }

    fn record(&mut self, at: u32) -> Result<Option<(Head, Body)>> {
        let Some(h) = self.head(at)? else { return Ok(None) };
        let from = u64::from(at) + u64::from(h.head_len);
        let body = self.win.get(from, h.area())?.map_or(Body::Damaged, |b| h.body(b));
        Ok(Some((h, body)))
    }

    /// What comes next, or `None` at the end. What does not match its checksum is read a second time
    /// before that is believed.
    pub fn next(&mut self) -> Result<Option<Item>> {
        let at = self.at;
        if u64::from(at) >= self.win.end {
            return Ok(None);
        }
        let mut found = self.record(at)?;
        if !matches!(&found, Some((_, Body::Whole(_) | Body::Erased(Some(_))))) {
            self.win.forget();
            found = self.record(at)?.or(found);
        }
        if let Some((h, body)) = found {
            self.at = at + h.at.len;
            if h.what == What::Blank {
                // a cut can leave its head alone, before what it was to write over
                let hole = if body == Body::Damaged { Hole::Text } else { Hole::Blank };
                return Ok(Some(Item::Garbage { from: at, to: self.at, hole }));
            }
            if matches!(body, Body::Erased(_)) {
                let area = self.win.get(u64::from(at) + u64::from(h.head_len), h.area())?;
                self.left.extend(area.and_then(|area| h.left(area)));
            }
            return Ok(Some(Item::Record(h, body)));
        }
        let (mut to, mut zero) = (at, true);
        while u64::from(to) < self.win.end && (to == at || self.head(to)?.is_none()) {
            let n = (self.win.end - u64::from(to)).min(ALIGN as u64) as usize;
            zero &= self.win.get(to.into(), n)?.is_some_and(|b| b.iter().all(|b| *b == 0));
            to += n as u32;
        }
        self.at = to;
        Ok(Some(Item::Garbage { from: at, to, hole: if zero { Hole::Zeros } else { Hole::Text } }))
    }
}

/// Where the log ends in its last segment.
#[derive(Clone, Debug, Default)]
pub(super) struct Tail {
    /// The first byte after the last whole commit (or where the reading began).
    pub end: u32,
    /// Up to where a record says that something was confirmed before it: the end of a commit names where that begins, and
    /// a fact names the place of its older value.
    pub sure: u32,
    /// Where that commit begins, if there is one.
    pub last: Option<u32>,
    /// The next statement's number, by what counts: what is before `end`, sound commit or not. 0 if nothing says.
    pub next: Number,
    /// The same by everything that was read, also behind `end`.
    pub next_of_all: Number,
    /// How many numbers at most were given after those, in bytes that cannot be read.
    pub dark: u64,
    pub all_dark: u64,
}

/// No record of a statement is shorter. So many bytes that cannot be read may have had a number in them.
pub(super) const SHORTEST: u64 = 120;

/// Find the last whole commit from `from` on. Nothing before `floor` is ever given up: the index has seen
/// it confirmed, or the log has noted that it was.
///
/// A commit is only written after the one before it was synced. So whatever is damaged before a whole
/// commit was confirmed once, and what follows the last whole commit never was.
pub(super) fn tail<F: File>(file: &F, seal: Seal, from: u32, floor: u32, to: u32) -> Result<Tail> {
    let mut s = Scanner::new(file, seal, from, to);
    let mut t = Tail { end: from.max(floor), ..Tail::default() };
    // the records since the last commit, and where the last trouble ends
    let (mut since, mut trouble) = (vec![], from);
    // bytes that cannot be read since something said a number: before `floor`, and all
    let (mut dark, mut all_dark) = (0, 0);
    while let Some(item) = s.next()? {
        let (h, body) = match item {
            Item::Record(h, body) => (h, body),
            Item::Garbage { from, to, .. } => {
                trouble = to;
                dark += u64::from(to.min(floor).saturating_sub(from));
                all_dark += u64::from(to - from);
                continue;
            }
        };
        let end = h.at.offset + h.at.len;
        t.sure = t.sure.max(match h.what {
            What::End { start, .. } => start,
            What::Put { old: Some(old), .. } | What::Delete { old: Some(old), .. } if old.segment == seal.segment => {
                old.offset.saturating_add(old.len)
            }
            _ => 0,
        });
        if let What::End { start, records, next } = h.what {
            (t.next_of_all, all_dark) = (t.next_of_all.max(next), 0);
            if end <= floor {
                (t.next, dark) = (t.next.max(next), 0);
            }
            let count = since.iter().filter(|o| **o >= start).count();
            if start >= trouble && count == records as usize {
                (t.next, dark) = (t.next.max(next), 0);
                // at `floor` ends the last one of which it is known that it was confirmed: it can still need finishing
                if end >= t.end {
                    (t.end, t.last) = (end, Some(start));
                }
            }
            since.clear();
            continue;
        }
        if let What::Statement { number, .. } = h.what {
            let next = number.saturating_add(1);
            (t.next_of_all, all_dark) = (t.next_of_all.max(next), 0);
            if end <= floor {
                (t.next, dark) = (t.next.max(next), 0);
            }
        }
        since.push(h.at.offset);
        // a mark is written only after its record was confirmed, so a damaged one is no sign of a torn commit
        if body == Body::Damaged && h.mark != Mark::Unsound {
            trouble = end;
        }
    }
    (t.dark, t.all_dark) = (dark / SHORTEST, all_dark / SHORTEST);
    Ok(t)
}
