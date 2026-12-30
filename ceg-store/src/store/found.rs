//! What an open found and nobody was told yet.
//!
//! An open mends: it cuts off what a power cut left, writes lost notes again and makes the index anew. The next open finds nothing of that.
//! So an open that ends in an error, for want of room or for any other reason, would take the evidence with it, and so would a process that
//! is killed in it. It is written down in the file [`NOT_TOLD`]: what the log is about to write over, before that; the rest
//! before the index goes past it or is deleted. The next open adds it to what it tells,
//! no item twice. **What was found is told at least once**: by every open until the host has made its first change after one, or has closed the store
//! in order. Only then the file goes, for a host can die before it has read what an open said.
//!
//! It is written only if there is something to tell. If there is no room for it, also not in what is kept for erasures, the open ends with
//! [`Error::Full`] before it has mended anything of that. Of some hundred damages it has the first ones ([`ENOUGH`]).
use super::{lost, Broke};
use crate::{
    files::{File, Files},
    index::Fact,
    log::{Between, Damage, Harm, Neighbour},
    types::{At, Position, Space},
    Error, Result,
};

pub(super) const NOT_TOLD: &str = "not-told";
/// No damage is added once it is so long: it has to find room in what is kept for erasures. That is some 400.
const ENOUGH: u64 = 48 << 10;
/// No more of it is read.
const MOST: u64 = 1 << 20;

#[derive(Default)]
pub(super) struct Found {
    /// What was cut off too ([`Harm::Cut`]), by its place: an open that was killed before it cut leaves that to the next, and it is
    /// one all the same.
    pub damage: Vec<Damage>,
    pub broke: Option<Broke>,
    /// The index was being made, so what is there now is no more than begun: `broke` says all there is to say, also `None`.
    pub making: bool,
    /// The old index was asked for the names of lost facts before that. It went so far, and these are all that it had and the log
    /// has not.
    pub asked: Option<Position>,
    pub names: Vec<Fact>,
    /// So many of them the index has now that the log has not: [`super::Opening::facts_named`].
    pub given: usize,
    /// What the log of facts had then: [`lost::News::has`]. If it has something else now it has lost more since, whatever words it says that in.
    had: u64,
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
/// The name of a lost fact, and where it was: the segment for its length.
const NAME: u8 = 64;
/// The index is made: from here on what is there is a whole one again, and the names are in it, so many as `at` says.
const MADE: u8 = 65;
const DAMAGED: u8 = 66;
const OTHER: u8 = 67;

/// Whether these are the same damage, whatever else each open could say of it. A file has one end to lose, and it may have lost more of it
/// since: that is told once, with the place where it ends now, and counts once more.
pub(super) fn same(a: &Damage, b: &Damage) -> bool {
    let place = a.at == b.at && (a.len == b.len || a.kind == Harm::Cut);
    a.kind == b.kind && a.file == b.file && (place || a.kind == Harm::End)
}

/// How much is said of it: a walk that begins behind it does not know what is before it, and so on.
fn said(d: &Damage) -> usize {
    let some = [d.statement.is_some(), d.fact.is_some(), d.between.before.is_some(), d.between.after.is_some()];
    some.iter().filter(|s| **s).count()
}

/// These too, each once, as whoever knew most of it said it, and with the place that these have.
pub(super) fn add<'a>(to: &mut Vec<Damage>, more: impl Iterator<Item = &'a Damage>) {
    for d in more {
        match to.iter_mut().find(|t| same(t, d)) {
            Some(t) if said(t) < said(d) || !(t.at == d.at && t.len == d.len) => *t = d.clone(),
            Some(_) => {}
            None => to.push(d.clone()),
        }
    }
}

/// Its length, a checksum, and the rest: the kind, which of the parts are there, the numbers, the file, the statement, the key.
fn item(to: &mut Vec<u8>, kind: u8, d: &Damage) {
    let mut parts = 0;
    let mut numbers = [d.at, d.len, 0, 0, 0, 0];
    for (i, near) in [d.between.before, d.between.after].into_iter().enumerate() {
        if let Some(n) = near {
            parts |= 1 << (2 * i);
            numbers[2 + 2 * i] = n.number;
            if let Some(first) = n.first_held {
                parts |= 2 << (2 * i);
                numbers[3 + 2 * i] = first;
            }
        }
    }
    // one byte is enough for the names that a store gives its files
    debug_assert!(d.file.len() < 256);
    let mut b = vec![kind, 0, d.file.len() as u8];
    numbers.iter().for_each(|n| b.extend(n.to_le_bytes()));
    b.extend(d.file.as_bytes());
    if let Some(statement) = &d.statement {
        parts |= 16;
        b.extend(statement);
    }
    if let Some((space, key)) = &d.fact {
        parts |= 32;
        b.extend(space.to_le_bytes());
        b.extend(key);
    }
    b[1] = parts;
    to.extend((b.len() as u32).to_le_bytes());
    to.extend(crc32fast::hash(&b).to_le_bytes());
    to.extend(b);
}

fn number(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// The first item of these: its kind, what it says, and how long it is. `None`: it is not whole, for a write of it was cut.
fn first(b: &[u8]) -> Option<(u8, Damage, usize)> {
    let len = number(b.get(..4)?) as usize;
    let all = b.get(8..)?.get(..len)?;
    if number(b.get(4..8)?) != crc32fast::hash(all).into() {
        return None;
    }
    let (kind, parts, file) = (*all.first()?, *all.get(1)?, usize::from(*all.get(2)?));
    let mut numbers = [0; 6];
    for (n, b) in numbers.iter_mut().zip(all.get(3..51)?.chunks_exact(8)) {
        *n = number(b);
    }
    let [at, length, before, before_first, after, after_first] = numbers;
    let near = |shift: u8, number, first| {
        let there = |bit: u8| parts >> shift & bit != 0;
        there(1).then(|| Neighbour { number, first_held: there(2).then_some(first) })
    };
    let (file, rest) = all.get(51..)?.split_at_checked(file)?;
    let (statement, rest) = match parts & 16 {
        0 => (None, rest),
        _ => rest.split_first_chunk::<32>().map(|(id, rest)| (Some(*id), rest))?,
    };
    let fact = match parts & 32 {
        0 => None,
        _ => rest.split_first_chunk::<2>().map(|(space, key)| (Space::from_le_bytes(*space), key.to_vec())),
    };
    let damage = Damage {
        kind: HARMS.get(usize::from(kind)).copied().unwrap_or(Harm::Unknown),
        file: String::from_utf8_lossy(file).into_owned(),
        at,
        len: length,
        statement,
        fact,
        between: Between { before: near(0, before, before_first), after: near(2, after, after_first) },
    };
    Some((kind, damage, 8 + len))
}

/// An item that is no damage.
fn other(to: &mut Vec<u8>, kind: u8, at: u64, (asked, had): (u64, u64), file: &str) {
    let between = Between { before: Some(Neighbour { number: had, first_held: None }), after: None };
    item(
        to,
        kind,
        &Damage { kind: Harm::Note, file: file.into(), at, len: asked, statement: None, fact: None, between },
    );
}

/// The host was told. If the file cannot be taken away it is told once more, and that is no harm.
pub(super) fn forget<F: Files>(files: &F) {
    _ = lost::take_away(files, NOT_TOLD);
}

impl Found {
    /// What an earlier open wrote down. What does not match its checksum is left out, with all behind it: a write that was cut.
    pub(in crate::store) fn read<F: Files>(files: &F) -> Result<Found> {
        let mut found = Found::default();
        let Some(f) = files.open(NOT_TOLD, false)? else { return Ok(found) };
        let mut all = vec![0; f.size()?.min(MOST) as usize];
        let n = f.read_at(&mut all, 0)?;
        let mut b = all.get(..n).unwrap_or_default();
        while let Some((kind, d, len)) = first(b) {
            b = b.get(len..).unwrap_or_default();
            // of what is there more than once the last counts
            match kind {
                MADE => {
                    (found.making, found.asked, found.names, found.given) = (false, None, vec![], d.at as usize);
                }
                DAMAGED.. => {
                    (found.making, found.had) = (true, d.between.before.map_or(0, |n| n.number));
                    found.asked =
                        (d.len > 0).then_some(Position { segment: (d.len >> 32) as u32, offset: d.len as u32 });
                    found.broke = match kind {
                        DAMAGED => Some(Broke::Damaged { file: d.file, at: d.at }),
                        _ => BROKE.get(usize::from(kind - OTHER)).cloned(),
                    };
                }
                NAME => {
                    let at = At { segment: d.len as u32, offset: d.at as u32, len: 0 };
                    found.names.extend(d.fact.map(|(space, key)| Fact::Put(space, key, at)));
                }
                _ => found.damage.push(d),
            }
            found.written = (found.damage.len(), found.making, (n - b.len()) as u64);
        }
        Ok(found)
    }

    /// The index is a whole one, and not to be used for this reason, whatever was found before.
    pub(in crate::store) fn is_not_ours(&mut self, why: Broke) {
        (self.broke, self.making, self.written.1) = (Some(why), false, false);
    }

    /// Whether an index has said all names of facts that are lost now. One that an open before this asked did not know of what was lost since.
    /// `has`: what the log has now, if all of it was read. If not, the index that is there has the rest itself.
    pub(in crate::store) fn has_all_names(&self, has: Option<u64>) -> bool {
        self.asked.is_some() && has.is_none_or(|has| has == self.had)
    }

    /// These names an index has, up to there; and those that were there stay. The file may say already that one is being made, for an open was
    /// killed right after that: then it is said once more, with them.
    pub(in crate::store) fn has_asked(&mut self, names: Vec<Fact>, covered: Option<Position>, has: Option<u64>) {
        let more: Vec<_> = names.into_iter().filter(|n| !self.names.contains(n)).collect();
        self.names.extend(more);
        (self.asked, self.written.1, self.had) = (covered, false, has.unwrap_or(0));
    }

    /// How many bytes were cut off.
    pub(in crate::store) fn cut(&self) -> u64 {
        self.damage.iter().filter(|d| d.kind == Harm::Cut).map(|d| d.len).sum()
    }

    /// All but that, for after a power cut that is no loss.
    pub(in crate::store) fn losses(&self) -> impl Iterator<Item = &Damage> {
        self.damage.iter().filter(|d| d.kind != Harm::Cut)
    }

    /// What the file has not.
    fn news(&self) -> Vec<u8> {
        let (damages, making, _) = self.written;
        let mut b = vec![];
        for d in self.damage.iter().skip(damages) {
            if self.written.2 + b.len() as u64 > ENOUGH {
                break;
            }
            let kind = HARMS.iter().position(|h| *h == d.kind).unwrap_or(HARMS.len());
            item(&mut b, kind as u8, d);
        }
        if making == self.making {
            return b;
        }
        if making {
            other(&mut b, MADE, self.given as u64, (0, 0), "");
            return b;
        }
        // that there are no more names is said behind them, and only if all are there
        let mut asked = self.asked;
        for name in &self.names {
            let Fact::Put(space, key, at) = name else { continue };
            if self.written.2 + b.len() as u64 > ENOUGH {
                asked = None;
                break;
            }
            let fact = Some((*space, key.clone()));
            let (at, len, between) = (at.offset.into(), at.segment.into(), Between::default());
            item(
                &mut b,
                NAME,
                &Damage { kind: Harm::Note, file: String::new(), at, len, statement: None, fact, between },
            );
        }
        let asked = (asked.map_or(0, |a| u64::from(a.segment) << 32 | u64::from(a.offset)), self.had);
        match &self.broke {
            Some(Broke::Damaged { file, at }) => other(&mut b, DAMAGED, *at, asked, file),
            why => {
                let n = BROKE.iter().position(|b| Some(b) == why.as_ref()).unwrap_or(BROKE.len());
                other(&mut b, OTHER + n as u8, 0, asked, "");
            }
        }
        b
    }

    /// Whether there is something to write down before the next step.
    pub(in crate::store) fn is_news(&self) -> bool {
        !self.news().is_empty()
    }

    /// Remember this damage, once, or once more if there is more to say of it. Not of more than a thousand.
    pub(in crate::store) fn add(&mut self, more: &[Damage]) {
        for d in more {
            if self.damage.len() < 1000 && !self.damage.iter().any(|t| same(t, d) && said(t) >= said(d)) {
                self.damage.push(d.clone());
            }
        }
    }

    /// Write down what is new, behind what is there: so a power cut takes nothing of that. It can be done again.
    pub(in crate::store) fn write<F: Files>(&mut self, files: &F) -> Result<()> {
        let (b, at) = (self.news(), self.written.2);
        if !b.is_empty() {
            let f = files.open(NOT_TOLD, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
            f.write_at(&b, at)?;
            f.sync()?;
            self.written = (self.damage.len(), self.making, at + b.len() as u64);
        }
        Ok(())
    }

    /// The open succeeds. Whether the file stays, for there is something in it that is told now.
    pub(in crate::store) fn is_told<F: Files>(&mut self, files: &F) -> bool {
        if self.written.2 == 0 {
            return false;
        }
        let tells = self.broke.is_some() || !self.damage.is_empty() || self.given > 0;
        if tells {
            // if there is no room to say so the next open puts the names into the index once more
            self.making = false;
            _ = self.write(files);
        } else {
            forget(files);
        }
        tells
    }
}

/// What an open found that gave an error or was killed, so that the next one will tell it: for a tool that looks at a folder. It
/// changes nothing.
#[cfg(feature = "check")]
#[derive(Debug, Default)]
pub struct NotTold {
    /// The damage in the order in which it was found. One can be there twice, if more was known of it later.
    pub damage: Vec<Damage>,
    /// How many bytes were cut off.
    pub cut: u64,
    /// Why the index was of no use.
    pub index_broke: Option<Broke>,
    /// Bytes behind the last whole item: a write that was cut.
    pub unread: u64,
}

/// See [`NotTold`]. By the same function as an open.
#[cfg(feature = "check")]
pub fn not_told<F: Files>(files: &F) -> Result<NotTold> {
    let found = Found::read(files)?;
    let size = files.open(NOT_TOLD, false)?.map_or(Ok(0), |f| f.size())?;
    Ok(NotTold {
        cut: found.cut(),
        damage: found.losses().cloned().collect(),
        index_broke: found.broke,
        unread: size - found.written.2.min(size),
    })
}

/// Whether these two are one loss, by the function with which the store takes each once: for a tool that finds damage itself and
/// has some from [`not_told`] too.
#[cfg(feature = "check")]
pub fn is_one_loss(a: &Damage, b: &Damage) -> bool {
    same(a, b)
}
