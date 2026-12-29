//! What an open found and nobody was told yet.
//!
//! An open mends: it cuts off what a power cut left, writes lost notes again and makes the index anew. The next open finds nothing of that.
//! So an open that ends in an error, for want of room or for any other reason, would take the evidence with it, and so would a process that
//! is killed in it. It is written down in the file [`NOT_TOLD`]: what the log is about to write over, before that; the rest
//! right after the log is open; why the index was of no use, when the open gives its error. The next open adds it to what it tells,
//! no item twice, and the file goes when an open has succeeded.
//!
//! It is written only if there is something to tell. A damage in it has not the statement, the fact and the neighbours it may have had: what
//! has those is in a segment, and is found again there.
use super::{lost, Broke};
use crate::{
    files::{File, Files},
    log::{Between, Damage, Harm},
    Error, Result,
};

pub(super) const NOT_TOLD: &str = "not-told";
/// No more of it is read. Some hundred items are far below that.
const MOST: u64 = 1 << 20;

#[derive(Default)]
pub(super) struct Found {
    /// What was cut off too ([`Harm::Cut`]), by its place: an open that was killed before it cut leaves that to the next, and it is
    /// one all the same.
    pub damage: Vec<Damage>,
    pub broke: Option<Broke>,
    /// The index was being made, so what is there now is no more than begun: `broke` says all there is to say, also `None`.
    pub making: bool,
    /// So much of it is in the file: how many damages, whether an index was being made, and how long that is.
    written: (usize, bool, u64),
}

/// By their number in the file.
const HARMS: [Harm; 10] = [
    Harm::Record,
    Harm::Hole,
    Harm::End,
    Harm::Segment,
    Harm::Header,
    Harm::Note,
    Harm::BegunAnew,
    Harm::LastWord,
    Harm::Unknown,
    Harm::Cut,
];
const BROKE: [Broke; 6] = [Broke::Full, Broke::Io, Broke::Panicked, Broke::Stopped, Broke::OtherLog, Broke::Older];
const DAMAGED: u8 = 65;
const OTHER: u8 = 66;

/// Whether these are the same damage, whatever else each open could say of it.
fn same(a: &Damage, b: &Damage) -> bool {
    (a.kind, a.at, &a.file) == (b.kind, b.at, &b.file) && (a.len == b.len || a.kind == Harm::Cut)
}

/// These too, each once.
pub(super) fn add(to: &mut Vec<Damage>, more: impl IntoIterator<Item = Damage>) {
    for d in more {
        if !to.iter().any(|t| same(t, &d)) {
            to.push(d);
        }
    }
}

/// Kind, two numbers, the name of the file with its length before it, and a checksum over these.
fn item(to: &mut Vec<u8>, kind: u8, at: u64, len: u64, file: &str) {
    let from = to.len();
    to.push(kind);
    to.extend(at.to_le_bytes());
    to.extend(len.to_le_bytes());
    to.push(file.len() as u8);
    to.extend(file.as_bytes());
    let sum = crc32fast::hash(to.get(from..).unwrap_or_default());
    to.extend(sum.to_le_bytes());
}

fn number(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

impl Found {
    /// What an earlier open wrote down. What does not match its checksum is left out, with all behind it: a write that was cut.
    pub fn read<F: Files>(files: &F) -> Result<Found> {
        let mut found = Found::default();
        let Some(f) = files.open(NOT_TOLD, false)? else { return Ok(found) };
        let mut all = vec![0; f.size()?.min(MOST) as usize];
        let n = f.read_at(&mut all, 0)?;
        let mut b = all.get(..n).unwrap_or_default();
        while let Some((head, rest)) = b.split_at_checked(18) {
            let Some((file, rest)) = rest.split_at_checked(head[17].into()) else { break };
            let Some((sum, rest)) = rest.split_at_checked(4) else { break };
            let whole = b.get(..18 + file.len()).unwrap_or_default();
            if sum != crc32fast::hash(whole).to_le_bytes() {
                break;
            }
            b = rest;
            let (kind, at, len) = (head[0], number(&head[1..9]), number(&head[9..17]));
            let file = String::from_utf8_lossy(file).into_owned();
            // of what is there more than once the last counts
            match kind {
                DAMAGED => (found.making, found.broke) = (true, Some(Broke::Damaged { file, at })),
                OTHER.. => (found.making, found.broke) = (true, BROKE.get(usize::from(kind - OTHER)).cloned()),
                kind => {
                    let kind = HARMS.get(usize::from(kind)).copied().unwrap_or(Harm::Unknown);
                    let between = Between::default();
                    found.damage.push(Damage { kind, file, at, len, statement: None, fact: None, between });
                }
            }
            found.written = (found.damage.len(), found.making, (n - b.len()) as u64);
        }
        Ok(found)
    }

    /// How many bytes were cut off.
    pub fn cut(&self) -> u64 {
        self.damage.iter().filter(|d| d.kind == Harm::Cut).map(|d| d.len).sum()
    }

    /// All but that, for after a power cut that is no loss.
    pub fn losses(&self) -> impl Iterator<Item = &Damage> {
        self.damage.iter().filter(|d| d.kind != Harm::Cut)
    }

    /// What the file has not.
    fn news(&self) -> Vec<u8> {
        let (damages, making, _) = self.written;
        let mut b = vec![];
        match &self.broke {
            _ if making == self.making => {}
            Some(Broke::Damaged { file, at }) => item(&mut b, DAMAGED, *at, 0, file),
            why => {
                let n = BROKE.iter().position(|b| Some(b) == why.as_ref()).unwrap_or(BROKE.len());
                item(&mut b, OTHER + n as u8, 0, 0, "");
            }
        }
        for d in self.damage.iter().skip(damages) {
            let kind = HARMS.iter().position(|h| *h == d.kind).unwrap_or(HARMS.len());
            item(&mut b, kind as u8, d.at, d.len, &d.file);
        }
        b
    }

    pub fn is_news(&self) -> bool {
        !self.news().is_empty()
    }

    /// Write down what is new, behind what is there: so a power cut takes nothing of that. It can be done again.
    pub fn write<F: Files>(&mut self, files: &F) -> Result<()> {
        let (b, at) = (self.news(), self.written.2);
        if !b.is_empty() {
            let f = files.open(NOT_TOLD, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
            f.write_at(&b, at)?;
            f.sync()?;
            self.written = (self.damage.len(), self.making, at + b.len() as u64);
        }
        Ok(())
    }

    /// It is told. If the file cannot be taken away it is told once more, and that is no harm.
    pub fn told<F: Files>(&self, files: &F) {
        if self.written.2 > 0 {
            _ = lost::take_away(files, NOT_TOLD);
        }
    }
}
