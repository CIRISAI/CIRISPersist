//! What a store holds.
use super::{
    raw::{first, AsIt, Body, Item, Kind, Segment, What, HEADER},
    run::Words,
    say::{hex, line, short, Stop},
    view::{guarded, By, Statement, View},
};
use ceg_store::{
    index::{Index, Walk},
    log::{LOOSE, PIECES},
    types::{At, Id, Space},
    Error,
};
use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
};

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
    /// Which statements, how many of them, and whether in order of their id and not of arrival.
    Store {
        range: Range,
        limit: u64,
        by_id: bool,
    },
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
            let (range, by_id) = (Range::read(words)?, words.flag("--by-id"));
            Ask::Store { range, limit: words.number("--limit")?.unwrap_or(100), by_id }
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
        Ask::Store { range, limit, by_id } => return store(view, &facts, *range, *limit, *by_id, out),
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
            let unrecorded = view.unrecorded(&facts)?;
            if !unrecorded.is_empty() {
                writeln!(out, "files of bytes that no record names: {}", unrecorded.len())?;
                let named = view.named_by_index(&unrecorded);
                for ((hash, n), named) in unrecorded.iter().zip(named) {
                    let named = if named { "  a piece whose record is lost: the index still names it" } else { "" };
                    writeln!(out, "  {n:>12} bytes  {}{named}", hex(hash))?;
                }
                writeln!(
                    out,
                    "note: such a file may be whole, half written, or one that had to go. Its bytes tell only"
                )?;
                writeln!(out, "  whether it is whole, by their hash. Nothing here says whether it may be used")?;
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

/// How many proofs there are, by the version of the rules they were made under.
fn proofs(view: &View, statements: &[Statement], out: &mut dyn Write) -> Result<(), Stop> {
    let Some(index) = view.index() else {
        return Ok(writeln!(out, "proofs: not known, for only an index has them")?);
    };
    let mut by_rules: BTreeMap<u64, usize> = BTreeMap::new();
    let done = guarded(|| {
        for s in statements {
            if let Some((rules, _)) = index.proof(s.number)? {
                *by_rules.entry(rules).or_default() += 1;
            }
        }
        Ok(())
    });
    writeln!(out, "proofs: {}", by_rules.values().sum::<usize>())?;
    for (rules, n) in by_rules {
        writeln!(out, "  {n} under rules {rules}")?;
    }
    if let Err(e) = done {
        writeln!(out, "  and the rest is not known: {}", line(&e))?;
    }
    Ok(())
}

fn store(
    view: &View,
    facts: &dyn Index,
    range: Range,
    limit: u64,
    by_id: bool,
    out: &mut dyn Write,
) -> Result<i32, Stop> {
    let first = first(&view.look, Kind::Statements)?;
    writeln!(out, "segments of statements: {}", view.log.segments() + 1 - first)?;
    for n in first..=view.log.segments() {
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
    let aside = view.aside();
    for kind in [Kind::Statements, Kind::Own] {
        let files: Vec<_> = aside.iter().filter(|a| a.0 == kind).collect();
        if !files.is_empty() {
            let will = if view.is_lost(kind) { "the next open would set aside" } else { "set aside" };
            writeln!(out, "files of {} that was lost, {will}: {}", kind.words(), files.len())?;
            for (_, name, bytes) in files {
                writeln!(out, "  {name:<14}  {bytes:>12} bytes")?;
            }
        }
    }
    writeln!(out, "segments of own facts")?;
    view.segments(Kind::Own, AsIt::Lies, &mut |number, segment| {
        let Some((s, salt)) = segment else { return Ok(()) };
        let (mut values, mut places) = (0, 0);
        for item in s.items(salt) {
            match item {
                Item::Record(r) => values += usize::from(matches!((r.what, r.body), (What::Put { .. }, Body::Whole))),
                Item::Garbage { from, .. } => places += usize::from(view.is_confirmed(Kind::Own, number, from)),
            }
        }
        write!(out, "  {:<14}  {:>12} bytes, {values} values in it", s.name, s.bytes.len())?;
        if places > 0 {
            write!(out, ", and {places} places in which nothing can be read")?;
        }
        Ok(writeln!(out)?)
    })?;

    let statements = view.statements()?;
    let rows = |all: &mut dyn Iterator<Item = &Statement>| all.map(|s| s.row).collect::<HashSet<Id>>().len();
    let erased = rows(&mut statements.all.iter().filter(|s| s.is_erased()));
    let damaged = statements.all.iter().filter(|s| s.state() == "damaged").count();
    writeln!(out, "statements: {}", statements.all.len())?;
    writeln!(out, "rows: {}, of them with an erased voice: {erased}", rows(&mut statements.all.iter()))?;
    if damaged + statements.unreadable > 0 {
        let places = statements.unreadable;
        writeln!(out, "damaged: {damaged} statements, and {places} places in which nothing can be read. See check")?;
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
    proofs(view, &statements.all, out)?;

    writeln!(out)?;
    writeln!(out, "{:>8}  {:>20}  {:>9}  {:<7}  {:<64}  statement", "number", "first held", "length", "state", "row")?;
    let (mut left, mut shown) = (limit, 0);
    let mut asked: Vec<&Statement> = statements.all.iter().filter(|s| range.has(s)).collect();
    if by_id {
        // from the log, so it needs no index; two copies of one stay in order of arrival
        asked.sort_by_key(|s| (s.statement, s.number));
    }
    let mut asked = asked.into_iter();
    while left > 0 {
        let Some(s) = asked.next() else { break };
        let len = if s.is_erased() { "-".into() } else { s.record.body_len.to_string() };
        let (row, id, held) = (hex(&s.row), hex(&s.statement), s.first_held);
        let more = match (s.text_left(), s.erased) {
            (true, _) => "  its text is still in the file",
            (_, Some(By::Itself)) => "  this voice by itself",
            _ => "",
        };
        writeln!(out, "{:>8}  {held:>20}  {len:>9}  {:<7}  {row}  {id}{more}", s.number, s.state())?;
        (left, shown) = (left - 1, shown + 1);
    }
    if let Some(next) = asked.next() {
        let more = 1 + asked.count();
        match by_id {
            true => writeln!(out, "{shown} shown, {more} more: a larger --limit")?,
            false => writeln!(out, "{shown} shown, {more} more: --from {}, or a larger --limit", next.number)?,
        }
    }
    Ok(0)
}
