//! One thing of a store.
use super::{
    list::{all, piece_len, space},
    raw::{AsIt, Body, Item, Kind, Segment, What},
    run::Words,
    say::{self, hex, line, short, unhex, Stop},
    view::{guarded, place, Statement, View},
};
use ceg_store::{
    index::{Index, Walk},
    log::PIECES,
    types::{Held, Id, Key, Space},
    Error,
};
use std::{collections::HashSet, io::Write};

pub enum Ask {
    Number(u64),
    Id(Id),
    Key(Key),
    Fact {
        space: Space,
        key: Vec<u8>,
        bytes: bool,
    },
    Piece(Id),
    /// A file of a lost log that is set aside.
    Aside(String),
}

fn exactly<const N: usize>(word: &str, what: &str) -> Result<[u8; N], Stop> {
    let id = unhex(word).and_then(|b| b.try_into().ok());
    id.ok_or_else(|| Stop::Usage(format!("{what} is {} digits in hex", N * 2)))
}

impl Ask {
    pub fn read(words: &mut Words) -> Result<Ask, Stop> {
        let ask = if words.flag("--key") {
            Ask::Key(exactly(&words.word("the key")?, "a key")?)
        } else if words.flag("--piece") {
            Ask::Piece(exactly(&words.word("the hash")?, "a hash")?)
        } else if words.flag("--aside") {
            Ask::Aside(words.word("the file's name")?)
        } else if words.flag("--fact") {
            let bytes = words.flag("--print-the-secret-value");
            let n = words.word("the space")?.parse().map_err(|_| Stop::Usage("a space is a number".into()))?;
            let word = words.word("the fact's key")?;
            let key = match word.strip_prefix("text:") {
                Some(text) => Some(text.as_bytes().to_vec()),
                None => unhex(&word),
            };
            let key = key.ok_or_else(|| Stop::Usage("the key of a fact is in hex, or text:abc".into()))?;
            Ask::Fact { space: space(n)?, key, bytes }
        } else {
            let word = words.word("what to show")?;
            match word.parse() {
                // an id of digits alone is 64 of them
                Ok(n) if word.len() < 64 => Ask::Number(n),
                _ => Ask::Id(exactly(&word, "a number, or an id: an id")?),
            }
        };
        words.done()?;
        Ok(ask)
    }
}

pub fn show(view: &View, ask: &Ask, out: &mut dyn Write) -> Result<i32, Stop> {
    match ask {
        Ask::Key(key) => {
            view.notes(None, out)?;
            writeln!(out, "rows under the key {}, newest first", hex(key))?;
            indexed(view, out, &mut |index, f| index.under(key, f))?;
            // a key may be in one of the two lists and not in the other: the rule says it
            writeln!(out, "rows under the key in order of their id, without the erased ones")?;
            by_row(view, *key, out)?;
            Ok(0)
        }
        Ask::Fact { space, key, bytes } => fact(view, *space, key, *bytes, out),
        Ask::Piece(hash) => piece(view, hash, out),
        Ask::Aside(name) => aside(view, name, out),
        Ask::Number(n) => {
            view.notes(None, out)?;
            let all = view.statements()?.all;
            let found: Vec<_> = all.iter().filter(|s| s.number == *n).collect();
            statements(view, &found, &all, out)
        }
        Ask::Id(id) => {
            view.notes(None, out)?;
            let all = view.statements()?.all;
            let found: Vec<_> = all.iter().filter(|s| s.statement == *id || s.row == *id).collect();
            if found.is_empty() {
                writeln!(out, "no statement and no row with this id is held. It is named by")?;
                indexed(view, out, &mut |index, f| index.namers(id, f))?;
                return Ok(1);
            }
            statements(view, &found, &all, out)
        }
    }
}

/// What can still be read in a file of a lost log. No text and no value: it may have been erased since, and the store that went
/// on without this log knows nothing of that.
fn aside(view: &View, name: &str, out: &mut dyn Write) -> Result<i32, Stop> {
    let Some((kind, segment, salt)) = view.read_aside(name)? else {
        writeln!(out, "no file of this name is set aside. See list")?;
        return Ok(1);
    };
    writeln!(out, "{name}, set aside: of {} that was lost", kind.words())?;
    writeln!(out, "its texts and values are not shown: nobody can say what of them was erased since")?;
    let (mut records, mut places) = (0, 0);
    for item in segment.items(salt) {
        let r = match item {
            Item::Record(r) => r,
            Item::Garbage { .. } => {
                places += 1;
                continue;
            }
        };
        records += 1;
        let state = match r.body {
            Body::Whole => "whole",
            Body::Damaged => "damaged",
            Body::Erased { .. } => "overwritten",
        };
        let (at, len) = (r.at.offset, r.body_len);
        match &r.what {
            What::Statement { number, first_held, statement, row } => {
                let (row, statement) = (hex(row), hex(statement));
                writeln!(out, "  statement {number}, first held {first_held}, {len} bytes, {state}, at {at}")?;
                writeln!(out, "    row {row}  statement {statement}")?;
            }
            What::Erase { row } => writeln!(out, "  row {} was erased, at {at}", hex(row))?,
            What::EraseVoice { number, row } => {
                writeln!(out, "  statement {number} of row {} was erased, at {at}", hex(row))?;
            }
            What::Put { .. } | What::Delete { .. } => {
                let (space, key) = segment.fact(&r).unwrap_or_default();
                let what =
                    if matches!(r.what, What::Put { .. }) { format!("{len} bytes, {state}") } else { "deleted".into() };
                writeln!(out, "  fact in space {space}, {what}, at {at}: {}", short(key))?;
            }
            _ => {}
        }
    }
    writeln!(out, "{records} records can be read, and {places} places cannot")?;
    Ok(i32::from(records == 0))
}

type List<'a> = &'a mut dyn FnMut(&dyn Index, &mut dyn FnMut(Held) -> Walk) -> Result<(), Error>;

/// A list only the index has.
fn indexed(view: &View, out: &mut dyn Write, ask: List) -> Result<(), Stop> {
    let Some(index) = view.index() else {
        return Ok(writeln!(out, "    not known: only an index says it, and there is none to ask")?);
    };
    let mut found = vec![];
    let done = guarded(|| {
        // a wrong index could go round for ever
        let mut seen = HashSet::new();
        ask(&**index, &mut |held| {
            if !seen.insert(held.number) {
                return Walk::Stop;
            }
            found.push(held);
            Walk::On
        })
    });
    for h in &found {
        writeln!(out, "    {:>8}  row {}  statement {}", h.number, hex(&h.row), hex(&h.statement))?;
    }
    match done {
        Err(e) => writeln!(out, "    and the rest is not known: {}", line(&e))?,
        Ok(()) if found.is_empty() => writeln!(out, "    nobody")?,
        Ok(()) => {}
    }
    Ok(())
}

fn statements(view: &View, found: &[&Statement], all: &[Statement], out: &mut dyn Write) -> Result<i32, Stop> {
    let Some(first) = found.first() else {
        writeln!(out, "not held")?;
        return Ok(1);
    };
    let mut code = 0;
    for s in found {
        let r = &s.record;
        let name = file(view, Kind::Statements, r.at.segment)?;
        writeln!(out, "statement {}", hex(&s.statement))?;
        writeln!(out, "  row          {}", hex(&s.row))?;
        writeln!(out, "  number       {}", s.number)?;
        writeln!(out, "  first held   {}", s.first_held)?;
        writeln!(out, "  record       {}", place(&name, r.at))?;
        writeln!(
            out,
            "  its head     {} bytes, then a body of {}, checksum {:08x}",
            r.head_len, r.body_len, r.body_crc
        )?;
        if r.mark_damaged {
            writeln!(out, "  its mark     damaged")?;
        }
        match (s.state(), r.body) {
            ("erased", Body::Erased { kept, left: false, .. }) => {
                writeln!(out, "  state        {}, {kept} bytes kept of what the rule read from it", s.state_and_how())?;
            }
            ("erased", _) => {
                writeln!(
                    out,
                    "  state        erased, but its text is still in the file: the erasure was not finished"
                )?;
            }
            _ => match view.text(s)? {
                Some(b) => {
                    writeln!(out, "  state        held")?;
                    say::bytes(out, &b)?;
                }
                None => {
                    writeln!(out, "  state        damaged: its bytes do not match their checksum")?;
                    code = 1;
                }
            },
        }
    }
    for s in found {
        proof(view, s.number, out)?;
    }
    let voices: Vec<_> = all.iter().filter(|s| s.row == first.row).collect();
    writeln!(out, "voices of the row, by the log: {}", voices.len())?;
    for v in voices {
        writeln!(out, "    {:>8}  statement {}  {}", v.number, hex(&v.statement), v.state_and_how())?;
    }
    writeln!(out, "the row is named by, as the index has it and newest first")?;
    indexed(view, out, &mut |index, f| index.namers(&first.row, f))?;
    writeln!(out, "what it names and its keys: not known here. Only the Kernel's rule reads them from a statement")?;
    Ok(code)
}

fn by_row(view: &View, key: Key, out: &mut dyn Write) -> Result<(), Stop> {
    let Some(index) = view.index() else {
        return Ok(writeln!(out, "    not known: only an index says it, and there is none to ask")?);
    };
    let mut rows = vec![];
    let done = guarded(|| {
        index.rows_under(&[key], None, &mut |row| {
            if rows.last().is_some_and(|last| row <= last) {
                return Walk::Stop;
            }
            rows.push(*row);
            Walk::On
        })
    });
    rows.iter().try_for_each(|row| writeln!(out, "    row {}", hex(row)))?;
    match done {
        Err(e) => writeln!(out, "    and the rest is not known: {}", line(&e))?,
        Ok(()) if rows.is_empty() => writeln!(out, "    nobody")?,
        Ok(()) => {}
    }
    Ok(())
}

/// Whether a statement has a proof. Its bytes are the caller's, and not shown.
fn proof(view: &View, number: u64, out: &mut dyn Write) -> Result<(), Stop> {
    let what = match view.index().map(|index| guarded(|| index.proof(number))) {
        None => "not known: only an index has it, and there is none to ask".into(),
        Some(Err(e)) => format!("not known: {}", line(&e)),
        Some(Ok(None)) => "none".into(),
        Some(Ok(Some((rules, bytes)))) => format!("made under rules {rules}, {} bytes", bytes.len()),
    };
    Ok(writeln!(out, "proof of number {number}: {what}")?)
}

fn file(view: &View, kind: Kind, segment: u32) -> Result<String, Stop> {
    let found = Segment::read(&view.look, kind, segment, AsIt::Lies)?;
    Ok(found.map_or_else(|| Segment::names(kind, segment)[0].clone(), |s| s.name))
}

fn fact(view: &View, space: Space, key: &[u8], bytes: bool, out: &mut dyn Write) -> Result<i32, Stop> {
    let facts = view.facts()?;
    view.notes(Some(&facts), out)?;
    let Some(at) = facts.fact(space, key)? else {
        writeln!(out, "there is no such fact")?;
        return Ok(1);
    };
    writeln!(out, "own fact in space {space}, key {}", short(key))?;
    writeln!(out, "  record       {}", place(&file(view, Kind::Own, at.segment)?, at))?;
    match view.log.fact(at, space, key) {
        Ok(value) => {
            writeln!(out, "  its value    {} bytes", value.len())?;
            match bytes {
                true => say::bytes(out, &value)?,
                false => writeln!(out, "  it may be a secret: --print-the-secret-value prints it")?,
            }
            Ok(0)
        }
        Err(Error::Damaged { .. }) => {
            writeln!(out, "  its value    damaged: it does not match its checksum")?;
            Ok(1)
        }
        Err(e) => Err(e.into()),
    }
}

fn piece(view: &View, hash: &Id, out: &mut dyn Write) -> Result<i32, Stop> {
    let facts = view.facts()?;
    view.notes(Some(&facts), out)?;
    let Some((key, at)) = all(&facts, PIECES)?.into_iter().find(|(key, _)| key == hash) else {
        writeln!(out, "there is no such piece")?;
        return Ok(1);
    };
    writeln!(out, "piece {}", hex(hash))?;
    let len = piece_len(view, &key, at)?;
    match len {
        Some(n) => writeln!(out, "  length       {n} bytes, by the log. check reads them")?,
        None => writeln!(out, "  length       not known: the log's record of it is damaged")?,
    }
    let name = super::check::piece_file(hash);
    let there = view.look.on_disk(&name).map_err(Error::Io)?;
    match there.map(|f| f.metadata()).transpose().map_err(Error::Io)? {
        Some(m) => writeln!(out, "  file         {name}, {} bytes", m.len())?,
        None => writeln!(out, "  file         {name}, and it is not there")?,
    }
    Ok(i32::from(len.is_none()))
}
