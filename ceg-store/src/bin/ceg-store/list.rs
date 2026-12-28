//! What a store holds.
use super::{
    raw::{AsIt, Body, Item, Kind, Segment, What, HEADER},
    run::Words,
    say::{date, hex, short, Stop},
    view::{Statement, View},
};
use ceg_store::{
    index::{Index, Walk},
    log::{LOOSE, PIECES},
    types::{At, Id, Space},
    Error,
};
use std::{collections::HashSet, io::Write};

/// Numbers from one to another, both among them.
#[derive(Clone, Copy)]
pub struct Range {
    pub from: u64,
    pub to: u64,
}

impl Range {
    pub fn read(words: &mut Words) -> Result<Range, Stop> {
        Ok(Range { from: words.number("--from")?.unwrap_or(0), to: words.number("--to")?.unwrap_or(u64::MAX) })
    }

    pub fn has(&self, s: &Statement) -> bool {
        (self.from..=self.to).contains(&s.number)
    }
}

pub enum Ask {
    Store(Range, u64),
    Facts(Space),
    Pieces,
}

impl Ask {
    pub fn read(words: &mut Words) -> Result<Ask, Stop> {
        let ask = if words.flag("--pieces") {
            Ask::Pieces
        } else if let Some(n) = words.number("--facts")? {
            Ask::Facts(space(n)?)
        } else {
            Ask::Store(Range::read(words)?, words.number("--limit")?.unwrap_or(100))
        };
        words.done()?;
        Ok(ask)
    }
}

pub fn space(n: u64) -> Result<Space, Stop> {
    let n = Space::try_from(n).ok().filter(|n| *n < LOOSE);
    n.ok_or_else(|| Stop::Usage(format!("a space is a number below {LOOSE}")))
}

/// Everything in a space: the key, and where its record is.
pub fn all(facts: &dyn Index, space: Space) -> Result<Vec<(Vec<u8>, At)>, Error> {
    let mut all = vec![];
    facts.facts(space, &[], &mut |key, at| {
        all.push((key.to_vec(), at));
        Walk::On
    })?;
    Ok(all)
}

pub fn list(view: &View, ask: &Ask, out: &mut dyn Write) -> Result<i32, Stop> {
    let facts = view.facts()?;
    view.notes(Some(&facts), out)?;
    match ask {
        Ask::Store(range, limit) => return store(view, &facts, *range, *limit, out),
        Ask::Facts(space) => {
            let all = all(&facts, *space)?;
            writeln!(out, "own facts in space {space}: {}", all.len())?;
            for (key, at) in all {
                match view.log.fact(at, *space, &key) {
                    Ok(value) => writeln!(out, "  {:>9} bytes  {}", value.len(), short(&key))?,
                    Err(Error::Damaged { .. }) => writeln!(out, "    damaged        {}", short(&key))?,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ask::Pieces => {
            let all = all(&facts, PIECES)?;
            writeln!(out, "large pieces of bytes: {}", all.len())?;
            for (key, at) in all {
                match piece_len(view, &key, at)? {
                    Some(n) => writeln!(out, "  {n:>12} bytes  {}", hex(&key))?,
                    None => writeln!(out, "       damaged        {}", hex(&key))?,
                }
            }
        }
    }
    Ok(0)
}

/// How long a piece is, as the log says. `None`: its record is damaged.
pub fn piece_len(view: &View, key: &[u8], at: At) -> Result<Option<u64>, Stop> {
    let Ok(hash) = Id::try_from(key) else { return Ok(None) };
    match view.log.piece_len(at, &hash) {
        Ok(n) => Ok(Some(n)),
        Err(Error::Damaged { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn store(view: &View, facts: &dyn Index, range: Range, limit: u64, out: &mut dyn Write) -> Result<i32, Stop> {
    writeln!(out, "segments of statements: {}", view.log.segments())?;
    for n in 1..=view.log.segments() {
        let found = Segment::read(&view.look, Kind::Statements, n, AsIt::Lies)?;
        let Some(Segment { name, bytes, .. }) = found else {
            let what = if view.is_lost(Kind::Statements) {
                "lost"
            } else if view.is_confirmed(Kind::Statements, n, HEADER) {
                "missing"
            } else {
                "not finished"
            };
            writeln!(out, "  {:<14}  {what}", Segment::names(Kind::Statements, n)[0])?;
            continue;
        };
        match view.log.usage(n) {
            Ok(u) => writeln!(out, "  {name:<14}  {:>12} bytes, {:>12} needed", bytes.len(), u.live)?,
            Err(Error::Damaged { .. }) => writeln!(out, "  {name:<14}  {:>12} bytes, damaged", bytes.len())?,
            Err(e) => return Err(e.into()),
        }
    }
    writeln!(out, "segments of own facts")?;
    view.segments(Kind::Own, AsIt::Lies, &mut |_, segment| {
        let Some((s, salt)) = segment else { return Ok(()) };
        let live = |i| match i {
            Item::Record(r) => matches!((r.what, r.body), (What::Put { .. }, Body::Whole)),
            Item::Garbage { .. } => false,
        };
        let n = s.items(salt).filter_map(|i| live(i).then_some(())).count();
        Ok(writeln!(out, "  {:<14}  {:>12} bytes, {n} values in it", s.name, s.bytes.len())?)
    })?;

    let statements = view.statements()?;
    let rows = |all: &mut dyn Iterator<Item = &Statement>| all.map(|s| s.row).collect::<HashSet<Id>>().len();
    let erased = rows(&mut statements.all.iter().filter(|s| s.is_erased()));
    let damaged = statements.all.iter().filter(|s| s.state() == "damaged").count();
    writeln!(out, "statements: {}", statements.all.len())?;
    writeln!(out, "rows: {}, of them with an erased voice: {erased}", rows(&mut statements.all.iter()))?;
    if damaged + statements.unreadable > 0 {
        let places = statements.unreadable;
        writeln!(out, "damaged: {damaged} statements, and {places} places without a readable record. See check")?;
    }
    writeln!(out, "own facts by space")?;
    for space in 0..LOOSE {
        let all = all(facts, space)?;
        if !all.is_empty() {
            let bytes: u64 = all.iter().map(|(_, at)| u64::from(at.len)).sum();
            writeln!(out, "  {space:<5}  {} facts, {bytes} bytes with their records", all.len())?;
        }
    }
    let pieces = all(facts, PIECES)?;
    let mut bytes = 0u64;
    for (key, at) in &pieces {
        bytes = bytes.saturating_add(piece_len(view, key, *at)?.unwrap_or(0));
    }
    writeln!(out, "large pieces of bytes: {}, together {bytes} bytes", pieces.len())?;

    writeln!(out)?;
    writeln!(out, "{:>8}  {:<24}  {:>9}  {:<7}  {:<64}  statement", "number", "first held", "length", "state", "row")?;
    let (mut left, mut shown) = (limit, 0);
    let mut asked = statements.all.iter().filter(|s| range.has(s));
    while left > 0 {
        let Some(s) = asked.next() else { break };
        let len = if s.is_erased() { "-".into() } else { s.record.body_len.to_string() };
        let (row, id, held) = (hex(&s.row), hex(&s.statement), date(s.first_held));
        let more = if s.text_left() { "  its text is still in the file" } else { "" };
        writeln!(out, "{:>8}  {held:<24}  {len:>9}  {:<7}  {row}  {id}{more}", s.number, s.state())?;
        (left, shown) = (left - 1, shown + 1);
    }
    if let Some(next) = asked.next() {
        let more = 1 + asked.count();
        writeln!(out, "{shown} shown, {more} more: --from {}, or a larger --limit", next.number)?;
    }
    Ok(0)
}
