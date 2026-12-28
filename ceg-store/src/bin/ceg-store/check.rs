//! Is everything sound? Every record of the log is read twice, by the log itself and by [`raw`](super::raw),
//! which also looks at what the log does not tell of; every piece is read; and the index is compared with one made
//! again from the log in memory.
//!
//! What an unfinished erasure left half overwritten, and what follows the last whole commit, is no damage: the log
//! is judged as the next open will have it, and what that would do is told.
//!
//! An index that ends before the log is brought up to date first, in memory, as the next open would do it. Then
//! both must say the same: every number with its statement, row, place and when it was first held; the voices of each
//! row; which statement is found under which id, asked one by one and read as a list; the newest; every own fact. Of
//! names, keys and rooms there is only what an erasure kept to compare, for the tool does not have the rule, and of
//! the rows in order of their id not even that. The log knows nothing of proofs: two ways to read them must agree.
use super::{
    list::all,
    look::Change,
    raw::{note, AsIt, Body, Header, Item, Kind, Record, Segment, What, HEADER, NEWEST, OWN_FIRST, TIDYING},
    say::{hex, line, Stop},
    view::{guarded, Found, NoRule, View},
};
use ceg_store::{
    index::{Index, MemoryIndex, Walk},
    log::{Damage, LOOSE, PIECES},
    types::{self, At, Held, Id, Number},
    Error,
};
use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    hash::Hash,
    io::Write,
};

/// So many differences of the index are told one by one.
const TOLD: usize = 20;

/// Why a note can be lost without a fault of anybody.
const NO_SYNCS: &str = "a power cut can do this on a disk that keeps no syncs";

/// Something that is not sound.
struct Fault {
    file: String,
    /// Where, and how many bytes; 0: not known.
    at: Option<(u64, u64)>,
    what: String,
}

#[derive(Default)]
struct Faults(Vec<Fault>);

impl Faults {
    fn add(&mut self, file: &str, at: Option<(u64, u64)>, what: impl Into<String>) {
        self.0.push(Fault { file: file.into(), at, what: line(&what.into()) });
    }

    /// Add what the log's own reader says, unless it is said already.
    fn add_new(&mut self, d: &Damage) {
        if self.0.iter().any(|f| f.file == d.file && f.at.is_some_and(|(at, _)| at == d.at)) {
            return;
        }
        let what = match (&d.statement, d.at) {
            _ if d.file == OWN_FIRST.0 => {
                "it does not say which file of own facts is the first: what is there says it".into()
            }
            _ if d.file == TIDYING.0 => "no sound note of the last tidying, and a segment with two files".into(),
            _ if NEWEST.iter().any(|n| n.0 == d.file) => {
                format!("no sound note of the newest segment of this log ({NO_SYNCS})")
            }
            (Some(id), _) => format!("statement {} does not match its checksum", hex(id)),
            (None, 0) if d.len == 0 => "the file is missing".into(),
            (None, _) => "bytes that are missing or do not match their checksum".into(),
        };
        self.add(&d.file, Some((d.at, d.len)), what);
    }

    fn add_error(&mut self, e: Error, or: &str) -> Result<(), Stop> {
        match e {
            Error::Damaged { file, at } => self.add_new(&Damage { file, at, len: 0, statement: None }),
            Error::Invalid(what) => self.add(or, None, what),
            e => return Err(e.into()),
        }
        Ok(())
    }
}

/// The name of a piece's file, as the contract has it.
pub fn piece_file(hash: &Id) -> String {
    format!("bytes/{:02x}/{}", hash[0], hex(hash))
}

pub fn check(view: &View, out: &mut dyn Write) -> Result<i32, Stop> {
    let mut faults = Faults::default();

    for (kind, file) in &view.lost {
        let what = format!("{} is lost whole, and a store refuses to open. The rest is checked", kind.words());
        faults.add(file, Some((0, 0)), what);
    }

    // the log, record by record
    for kind in [Kind::Statements, Kind::Own] {
        records(view, kind, &mut faults, out)?;
    }
    small(view, &mut faults, out)?;
    ends(view, &mut faults, out)?;
    two_files(view, &mut faults)?;
    if let Some(e) = &view.trouble {
        let e = match e {
            Error::Damaged { file, at } => Error::Damaged { file: file.clone(), at: *at },
            _ => Error::Invalid("the log does not open"),
        };
        faults.add_error(e, "log")?;
    }
    // the log as it reads itself, into an index in memory
    let mut model = MemoryIndex::new();
    let mut kept: Vec<types::Entry> = vec![];
    let walked = view.log.walk(Default::default(), &NoRule, &mut |commit| {
        kept.extend(commit.entries.iter().filter(|e| e.reading != Default::default()).cloned());
        model.add(&commit)
    });
    let damage = match walked {
        Ok(damage) => damage,
        Err(e) => {
            faults.add_error(e, "log")?;
            vec![]
        }
    };
    damage.iter().for_each(|d| faults.add_new(d));

    pieces(view, &model, &mut faults, out)?;
    index(view, &model, &kept, &damage, &mut faults, out)?;

    writeln!(out, "not checked: signatures, and whether an id is the hash of its bytes")?;
    view.notes(Some(&model), out)?;
    if view.changes.iter().any(|(_, c)| matches!(c, Change::Cut { .. })) && view.index().is_none() {
        writeln!(out, "note: without an index damage to the last commit looks like one that was never confirmed")?;
    }
    for Fault { file, at, what } in &faults.0 {
        match at {
            Some((at, 0)) => writeln!(out, "DAMAGED {file} at {at}: {what}")?,
            Some((at, len)) => writeln!(out, "DAMAGED {file} at {at}, {len} bytes: {what}")?,
            None => writeln!(out, "DAMAGED {file}: {what}")?,
        }
    }
    match faults.0.len() {
        0 if matches!(view.index, Found::OtherFormat(_)) => {
            writeln!(out, "what was checked is sound. The index was not checked")?;
        }
        0 => writeln!(out, "all is sound")?,
        n => writeln!(out, "NOT SOUND: {n} faults")?,
    }
    Ok(i32::from(!faults.0.is_empty()))
}

#[derive(Default)]
struct Counts {
    segments: usize,
    records: usize,
    statements: usize,
    overwritten: usize,
    erasures: usize,
}

fn records(view: &View, kind: Kind, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    let mut n = Counts::default();
    let mut last: Number = 0;
    view.segments(kind, AsIt::WillBe, &mut |number, segment| {
        // the log's own reader tells of one that is missing: of the own facts the first ones may have gone
        let Some((segment, salt)) = segment else { return Ok(()) };
        n.segments += 1;
        let sound = segment.headers.iter().filter(|h: &&Option<Header>| h.is_some()).count();
        // a power cut may tear a header that was just begun, and only then are there no records behind it
        if sound < 2 && segment.bytes.len() > HEADER as usize {
            let what = if sound == 1 { "one of the two copies of its header" } else { "both copies of its header" };
            faults.add(&segment.name, Some((0, HEADER.into())), what);
        }
        let mut since = Some(0);
        for item in segment.items(salt) {
            let (at, len) = match &item {
                Item::Record(r) => (r.at.offset, r.at.len),
                Item::Garbage { from, to, .. } => (*from, to - from),
            };
            if !view.is_confirmed(kind, number, at) {
                break;
            }
            let mut fault = |what: &str| faults.add(&segment.name, Some((at.into(), len.into())), what);
            let r = match item {
                Item::Record(r) => r,
                Item::Garbage { zero, .. } => {
                    // the log writes over what it cannot read, where that may be what is to go
                    fault(match zero {
                        true => "no record, only zeros: it was lost, or could not be read and was written over",
                        false => "no record can be read here",
                    });
                    since = None;
                    continue;
                }
            };
            n.records += 1;
            n.overwritten += usize::from(matches!(r.body, Body::Erased { .. }));
            if r.mark_damaged {
                fault("the mark that says whether the body is overwritten is damaged");
            }
            if let Some(what) = body(&r) {
                fault(&what);
            }
            match r.what {
                What::Statement { number, .. } => {
                    n.statements += 1;
                    if number <= last {
                        fault("a statement whose number is not after the one before it");
                    }
                    last = last.max(number);
                }
                What::Erase { .. } => n.erasures += 1,
                What::End { records, .. } => {
                    if since.is_some_and(|n| n != records) {
                        fault("the end of a commit that had another number of records");
                    }
                    since = Some(0);
                    continue;
                }
                _ => {}
            }
            since = since.map(|n: u32| n + 1);
        }
        Ok(())
    })?;
    let Counts { segments, records, statements, overwritten, erasures } = n;
    match kind {
        Kind::Statements => writeln!(
            out,
            "log of statements: {segments} segments, {records} records, of them {statements} statements \
             ({overwritten} overwritten) and {erasures} erasures"
        )?,
        Kind::Own => {
            writeln!(out, "log of own facts: {segments} segments, {records} records, {overwritten} overwritten")?
        }
    }
    Ok(())
}

/// What is wrong with a record's body.
fn body(r: &Record) -> Option<String> {
    match (&r.what, r.body) {
        (_, Body::Whole | Body::Erased { sound: true, .. }) => None,
        (What::Statement { number, statement, .. }, Body::Damaged) => {
            Some(format!("the text of statement {number}, {}", hex(statement)))
        }
        (What::Statement { number, .. }, _) => Some(format!("what was kept of the erased statement {number}")),
        // the key may tell too much to print it
        (What::Put { space }, _) => Some(format!("the value of a fact in space {space}")),
        (What::Erase { row }, _) => Some(format!("the list of places in the erasure of row {}", hex(row))),
        _ => Some("a record's body".into()),
    }
}

/// The files that say which segment of a log is the first and which the newest.
fn small(view: &View, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    for file in [OWN_FIRST, NEWEST[0], NEWEST[1]] {
        let name = file.0;
        let Some(note) = note(&view.look, file).map_err(Error::Io)? else { continue };
        match note.sound.len() {
            // one is written after the other, so a cut leaves one of them, and the file as short as the first
            0 if note.len > 512 => faults.add(name, Some((0, note.len as u64)), "both of its copies"),
            0 | 1 => writeln!(out, "note: {name} has not two sound copies, as a power cut may leave it")?,
            _ => {}
        }
    }
    Ok(())
}

/// How far each log goes: by its note, by its files, and as the log found it. The note is written once a segment has
/// its header and before its first commit, so it can be one behind, but not if there is a record in that one.
fn ends(view: &View, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    for (kind, file) in [Kind::Statements, Kind::Own].into_iter().zip(NEWEST) {
        let log = kind.words();
        let noted = note(&view.look, file).map_err(Error::Io)?.and_then(|n| n.sound.into_iter().map(|n| n.1).max());
        let files = view.files(kind)?;
        let there = files.last().map(|f| f.0);
        let words = match (noted, there) {
            (None, None) => "no note of it, and no file".into(),
            (None, Some(n)) => format!("not noted, and the files end at {n}"),
            (Some(n), None) => format!("{n} is noted, and there is no file"),
            (Some(n), Some(m)) if n == m => format!("{n}, as noted"),
            // the walk tells of what is missing
            (Some(n), Some(m)) if n > m => format!("{n} is noted, and the files end at {m}"),
            (Some(n), Some(m)) => format!("{m}, and {n} is noted"),
        };
        writeln!(out, "newest segment of {log}: {words}")?;
        for (n, name) in files.iter().filter(|f| noted.is_some_and(|n| f.0 > n)) {
            let found = Segment::read(&view.look, kind, *n, AsIt::WillBe)?;
            if found.is_some_and(|s| s.bytes.len() > HEADER as usize) {
                faults.add(
                    file.0,
                    Some((8, 8)),
                    format!("it does not know of {name}, in which there is more than a header ({NO_SYNCS})"),
                );
            }
        }
    }
    for (kind, name) in view.beyond()? {
        let what = format!("{} ends before this segment, so nobody sees what is in it", kind.words());
        faults.add(&name, None, what);
    }
    Ok(())
}

/// A segment with two files that the next open leaves there.
///
/// The open settles the segment that its note `tidying` names, and without a sound note it looks at every segment
/// and tells of damage where one has two files ([`Faults::add_new`] says it here). With a sound note it does not look
/// at the others. No tidying leaves two files there, but whoever copies files into a store can, and what
/// is in the file that does not count is reached by no erasure.
fn two_files(view: &View, faults: &mut Faults) -> Result<(), Stop> {
    for n in 1..=view.log.segments() {
        if Segment::has_two(&view.look, n)? {
            let [a, b] = [0, 1].map(|i| Segment::names(Kind::Statements, n)[i].clone());
            faults.add(&b, None, format!("{a} is there too, and an open leaves both"));
        }
    }
    Ok(())
}

fn pieces(view: &View, model: &MemoryIndex, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    // the smallest block with a checksum of its own, and how much is read at once
    const BLOCK: u64 = 64 << 10;
    const PART: usize = 1 << 20;
    let (known, mut read) = (all(model, PIECES)?, 0u64);
    for (key, at) in &known {
        let Ok(hash) = Id::try_from(&key[..]) else {
            faults.add("log", None, format!("a piece whose name is not a hash: {}", hex(key)));
            continue;
        };
        let len = match view.log.piece_len(*at, &hash) {
            Ok(len) => len,
            Err(e) => {
                faults.add_error(e, "log")?;
                continue;
            }
        };
        if view.look.on_disk(&piece_file(&hash)).map_err(Error::Io)?.is_none() {
            faults.add(&piece_file(&hash), Some((0, len)), "a piece whose file is missing");
            continue;
        }
        let mut from = 0;
        while from < len {
            match view.log.read_piece(*at, &hash, from, PART) {
                Ok(b) if b.is_empty() => break,
                Ok(b) => {
                    from += b.len() as u64;
                    read += b.len() as u64;
                }
                Err(Error::Damaged { file, at }) => {
                    if faults.0.last().is_none_or(|f| f.file != file || f.at.is_none_or(|(a, _)| a != at)) {
                        faults.add(&file, Some((at, 0)), "a block of a piece");
                    }
                    from = from.max(at).saturating_add(BLOCK);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    writeln!(out, "large pieces of bytes: {}, {read} bytes of them read and sound", known.len())?;

    let known: HashSet<Vec<u8>> = known.into_iter().chain(all(model, LOOSE)?).map(|(key, _)| key).collect();
    let strays = strays(&view.look, &known).map_err(Error::Io)?;
    if strays > 0 {
        writeln!(out, "note: {strays} files with something in them under bytes/ that the log does not know")?;
    }
    Ok(())
}

fn strays(look: &super::look::Look, known: &HashSet<Vec<u8>>) -> std::io::Result<usize> {
    let mut n = 0;
    let bytes = look.root().join("bytes");
    if !bytes.is_dir() {
        return Ok(0);
    }
    for folder in fs::read_dir(bytes)? {
        let folder = folder?.path();
        if !folder.is_dir() {
            continue;
        }
        for file in fs::read_dir(folder)? {
            let file = file?;
            let hash = super::say::unhex(&file.file_name().to_string_lossy());
            // a deletion that a power cut undid leaves an empty file
            n += usize::from(file.metadata()?.len() > 0 && hash.is_none_or(|h| !known.contains(&h)));
        }
    }
    Ok(n)
}

/// Compare the index with the model.
fn index(
    view: &View,
    model: &MemoryIndex,
    kept: &[types::Entry],
    damage: &[Damage],
    faults: &mut Faults,
    out: &mut dyn Write,
) -> Result<(), Stop> {
    let index = match &view.index {
        // it is a cache, and one that is not there costs seconds
        Found::Missing => return Ok(writeln!(out, "index: there is none, so nothing was compared")?),
        Found::OtherFormat(f) => {
            return Ok(writeln!(
                out,
                "index: it has format {f}, which this tool does not know, so it was not checked"
            )?);
        }
        Found::Unusable => {
            faults.add("index", None, "it does not open: damaged, or the power went when it was begun");
            return Ok(writeln!(out, "index: it does not open, so nothing was compared")?);
        }
        // it is not the index's fault, and the log tells of what is lost
        Found::OfAnotherLog if !damage.is_empty() || !view.lost.is_empty() => {
            return Ok(writeln!(out, "index: it covers more than is left of the log, so nothing was compared")?);
        }
        Found::OfAnotherLog => {
            faults.add("index", None, "it covers more than this log has: the log lost its end, or it is another's");
            return Ok(writeln!(out, "index: it does not fit the log, so nothing was compared")?);
        }
        Found::There(index) => index,
    };
    let (a, b, version) = view.covers;
    // it is written to in memory only
    let mut index = index.borrow_mut();
    let done = guarded(|| {
        view.log.walk((a, b), &NoRule, &mut |commit| index.add(&commit))?;
        differences(&**index, model, kept, damage)
    });
    match done {
        Ok(all) => {
            let entries = count(model)?;
            writeln!(
                out,
                "index: made under version {version} of the rule, compared with {entries} statements of the log"
            )?;
            writeln!(
                out,
                "  compared: numbers, places, rows, statements, the newest, own facts, and what erasures kept"
            )?;
            writeln!(out, "  not compared: names, keys, rooms and rows in order of their id, for this tool does not have the Kernel's rule")?;
            writeln!(out, "  proofs: compared with each other only, for the log knows nothing of them")?;
            all.iter().take(TOLD).for_each(|d| faults.add("index", None, d));
            if all.len() > TOLD {
                faults.add("index", None, format!("and {} more differences", all.len() - TOLD));
            }
        }
        Err(e) => {
            writeln!(out, "index: it could not be read to its end")?;
            match e {
                Error::Damaged { file, at } => {
                    faults.add(&file, Some((at, 0)), "a block that does not match its checksum")
                }
                e => faults.add("index", None, e.to_string()),
            }
        }
    }
    Ok(())
}

fn count(index: &dyn Index) -> Result<usize, Error> {
    let mut n = 0;
    index.feed(0, &mut |_| {
        n += 1;
        Walk::On
    })?;
    Ok(n)
}

/// The numbers of a walk.
fn numbers(walk: impl FnOnce(&mut dyn FnMut(Held) -> Walk) -> Result<(), Error>) -> Result<BTreeSet<Number>, Error> {
    let mut all = BTreeSet::new();
    walk(&mut |held| {
        all.insert(held.number);
        Walk::On
    })?;
    Ok(all)
}

/// Whether a number is in a list of the index. Each list is read once.
fn has_number<K: Eq + Hash>(
    read: &mut HashMap<K, BTreeSet<Number>>,
    list: K,
    number: Number,
    walk: impl FnOnce(&mut dyn FnMut(Held) -> Walk) -> Result<(), Error>,
) -> Result<bool, Error> {
    Ok(match read.entry(list) {
        Entry::Occupied(numbers) => numbers.get().contains(&number),
        Entry::Vacant(e) => e.insert(numbers(walk)?).contains(&number),
    })
}

/// The statements that are not erased, as the index lists them.
fn live(index: &dyn Index) -> Result<Vec<Id>, Error> {
    let mut all = vec![];
    index.statements_from(&[0; 32], &mut |id| {
        all.push(*id);
        Walk::On
    })?;
    Ok(all)
}

fn feed(index: &dyn Index) -> Result<BTreeMap<Number, Held>, Error> {
    let mut all = BTreeMap::new();
    index.feed(0, &mut |held| {
        all.insert(held.number, held);
        Walk::On
    })?;
    Ok(all)
}

/// Whether something is damaged where this record is: then an index made again does not have it.
fn is_damaged(damage: &[Damage], kind: Kind, at: At) -> bool {
    let names = Segment::names(kind, at.segment);
    let from = u64::from(at.offset);
    damage.iter().filter(|d| names.contains(&d.file)).any(|d| {
        // no length: all of the segment is missing
        d.len == 0 || d.at < from + u64::from(at.len) && from < d.at + d.len
    })
}

fn differences(
    index: &dyn Index,
    model: &MemoryIndex,
    kept: &[types::Entry],
    damage: &[Damage],
) -> Result<Vec<String>, Error> {
    let mut all = vec![];
    if (index.covers().0, index.covers().1) != (model.covers().0, model.covers().1) {
        all.push("it does not end where the log does".to_owned());
    }
    let (has, should) = (feed(index)?, feed(model)?);
    // what is damaged in the log is told already, and the index may still know of it
    let known =
        |n: &Number| has.get(n).is_some_and(|h| is_damaged(damage, Kind::Statements, h.at)) && !should.contains_key(n);
    for (n, h) in &has {
        match should.get(n) {
            Some(s) if s == h => {}
            Some(s) => {
                let parts = [
                    (h.at != s.at, "place"),
                    (h.statement != s.statement, "statement"),
                    (h.row != s.row, "row"),
                    (h.first_held != s.first_held, "word on when it was first held"),
                    (h.erased != s.erased, "word on whether it is erased"),
                ];
                let parts: Vec<_> = parts.iter().filter(|p| p.0).map(|p| p.1).collect();
                all.push(format!("number {n} has another {} than in the log", parts.join(", ")));
            }
            None if known(n) => {}
            None => all.push(format!("number {n} is not in the log: it was lost there, or the index is wrong")),
        }
    }
    for n in should.keys().filter(|n| !has.contains_key(n)) {
        all.push(format!("number {n} is missing"));
    }

    let mut rows = BTreeSet::new();
    index.rows_from(&[0; 32], &mut |row| {
        rows.insert(*row);
        Walk::On
    })?;
    rows.extend(should.values().map(|h| h.row));
    for row in &rows {
        let mut voices = numbers(|f| index.voices(row, f))?;
        voices.retain(|n| !known(n));
        if voices != numbers(|f| model.voices(row, f))? {
            all.push(format!("row {} has other voices than in the log", hex(row)));
        }
        // read for its checksums, too: who names it cannot be compared
        numbers(|f| index.namers(row, f))?;
        let waits = !numbers(|f| index.waiting(row, f))?.is_empty();
        if waits && !voices.is_empty() {
            all.push(format!("row {} is held, and somebody still waits for it", hex(row)));
        }
    }
    let ids: BTreeSet<Id> = has.values().chain(should.values()).map(|h| h.statement).collect();
    for id in &ids {
        let (h, s) = (index.statement(id)?.map(|h| h.number), model.statement(id)?.map(|h| h.number));
        if h != s && !h.is_some_and(|n| known(&n)) {
            all.push(format!("statement {} is found under another number than in the log", hex(id)));
        }
    }
    // the same table read from end to end: here is also what no number leads to
    let (live, should_live) = (live(index)?, live(model)?);
    if !live.is_sorted_by(|a, b| a < b) {
        all.push("the statements are not in order of their ids, or one is there twice".into());
    }
    let (live, should_live): (BTreeSet<_>, BTreeSet<_>) =
        (live.into_iter().collect(), should_live.into_iter().collect());
    let lost: HashSet<Id> = has.values().filter(|h| known(&h.number)).map(|h| h.statement).collect();
    for id in live.symmetric_difference(&should_live).filter(|id| !lost.contains(*id)) {
        let what = if live.contains(id) { "is" } else { "is not" };
        all.push(format!("statement {} {what} among those not erased, unlike in the log", hex(id)));
    }
    let newest = index.newest()?;
    if newest != model.newest()? && !newest.is_some_and(|h| known(&h.number)) || newest.as_ref() != has.values().last()
    {
        let number = newest.map_or("none".into(), |h| format!("number {}", h.number));
        all.push(format!("it says that the newest is {number}, and that is another one"));
    }

    let mut proofs: BTreeMap<u64, BTreeSet<Number>> = BTreeMap::new();
    for (n, held) in &has {
        let Some((rules, _)) = index.proof(*n)? else { continue };
        proofs.entry(rules).or_default().insert(*n);
        if held.erased {
            all.push(format!("number {n} is erased and has a proof"));
        }
    }
    for (rules, one_by_one) in &proofs {
        let listed = numbers(|f| index.proofs_under(*rules, 0, f))?;
        for n in listed.symmetric_difference(one_by_one) {
            let what = if listed.contains(n) { "is" } else { "is not" };
            all.push(format!("number {n} {what} in the list of proofs under rules {rules}, unlike its own proof says"));
        }
    }
    for space in 0..=u16::MAX {
        let mut has = BTreeMap::new();
        index.facts(space, &[], &mut |key, at| {
            has.insert(key.to_vec(), at);
            Walk::On
        })?;
        let should: BTreeMap<Vec<u8>, At> = super::list::all(model, space)?.into_iter().collect();
        // it may still know of a fact whose record is damaged, and that is told already
        has.retain(|key, at| should.contains_key(key) || !is_damaged(damage, Kind::Own, *at));
        if has != should {
            let wrong = has.iter().filter(|(k, at)| should.get(*k) != Some(at)).count();
            let missing = should.keys().filter(|k| !has.contains_key(*k)).count();
            all.push(format!("own facts in space {space}: {wrong} are not as in the log, and {missing} are missing"));
        }
    }

    // an erased statement's record keeps what the rule read from it
    let (mut named, mut under, mut rooms) = (HashMap::new(), HashMap::new(), HashMap::new());
    for e in kept {
        let mut lacks = false;
        for name in &e.reading.names {
            lacks |= !has_number(&mut named, *name, e.number, |f| index.namers(name, f))?;
        }
        for key in &e.reading.keys {
            lacks |= !has_number(&mut under, *key, e.number, |f| index.under(key, f))?;
        }
        if let Some((room, family)) = e.reading.room {
            lacks |= !has_number(&mut rooms, (room, family), e.number, |f| index.room(&room, &[family], f))?;
        }
        if lacks {
            all.push(format!("number {} is not under every name, key and room its record kept", e.number));
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ceg_store::{
        index::{Commit, Fact},
        types::{Key, Position, Reading, Space},
        Result,
    };

    /// What an index can say that is not so.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Lie {
        None,
        LacksAStatement,
        HasAnotherStatement,
        ListsAnErased,
        WrongOrder,
        ListedTwice,
        AnotherNewest,
        NoNewest,
        LacksAProof,
        ProofUnderOtherRules,
        ProofOfAnErased,
        LacksAVoice,
        LacksAName,
        LacksAKey,
        LacksARoom,
        StillWaits,
        LacksAFact,
    }

    /// The model, but for one lie.
    struct Lying(MemoryIndex, Lie);

    type Each<'a> = &'a mut dyn FnMut(Held) -> Walk;

    impl Lying {
        fn without(&self, lie: Lie, n: Number, f: Each, walk: impl FnOnce(Each) -> Result<()>) -> Result<()> {
            walk(&mut |h| if self.1 == lie && h.number == n { Walk::On } else { f(h) })
        }
    }

    impl Index for Lying {
        fn covers(&self) -> (Position, Position, u64) {
            self.0.covers()
        }
        fn add(&mut self, c: &Commit) -> Result<()> {
            self.0.add(c)
        }
        fn flush(&self) -> Result<()> {
            self.0.flush()
        }
        fn reset(&mut self, rule: u64) -> Result<()> {
            self.0.reset(rule)
        }
        fn feed(&self, after: Number, f: Each) -> Result<()> {
            self.0.feed(after, f)
        }
        fn voices(&self, row: &Id, f: Each) -> Result<()> {
            self.without(Lie::LacksAVoice, 2, f, |f| self.0.voices(row, f))
        }
        fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
            self.0.rows_from(from, f)
        }
        fn statement(&self, id: &Id) -> Result<Option<Held>> {
            self.0.statement(id)
        }
        fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
            let mut all = vec![];
            self.0.statements_from(from, &mut |id| {
                all.push(*id);
                Walk::On
            })?;
            match self.1 {
                Lie::LacksAStatement => _ = all.pop(),
                Lie::HasAnotherStatement => all.push([99; 32]),
                Lie::ListsAnErased => all.insert(0, [1; 32]),
                Lie::WrongOrder => all.reverse(),
                Lie::ListedTwice => all.push(all[all.len() - 1]),
                _ => {}
            }
            all.iter().for_each(|id| _ = f(id));
            Ok(())
        }
        fn newest(&self) -> Result<Option<Held>> {
            match self.1 {
                Lie::NoNewest => Ok(None),
                Lie::AnotherNewest => self.0.statement(&[3; 32]),
                _ => self.0.newest(),
            }
        }
        fn namers(&self, named: &Id, f: Each) -> Result<()> {
            self.without(Lie::LacksAName, 1, f, |f| self.0.namers(named, f))
        }
        fn under(&self, key: &Key, f: Each) -> Result<()> {
            self.without(Lie::LacksAKey, 1, f, |f| self.0.under(key, f))
        }
        fn rows_under(&self, k: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
            self.0.rows_under(k, after, f)
        }
        fn room(&self, room: &Key, families: &[u16], f: Each) -> Result<()> {
            self.without(Lie::LacksARoom, 1, f, |f| self.0.room(room, families, f))
        }
        fn waiting(&self, missing: &Id, f: Each) -> Result<()> {
            if let (Lie::StillWaits, Some(h)) = (self.1, self.0.newest()?) {
                f(h);
            }
            self.0.waiting(missing, f)
        }
        fn proof(&self, n: Number) -> Result<Option<(u64, Vec<u8>)>> {
            match (self.1, n) {
                (Lie::ProofUnderOtherRules, 3) => Ok(Some((8, vec![]))),
                (Lie::ProofOfAnErased, 1) => Ok(Some((7, vec![]))),
                _ => self.0.proof(n),
            }
        }
        fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
            self.0.set_proofs(proofs)
        }
        fn proofs_under(&self, rules: u64, after: Number, f: Each) -> Result<()> {
            self.without(Lie::LacksAProof, 3, f, |f| self.0.proofs_under(rules, after, f))
        }
        fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
            self.0.fact(space, key)
        }
        fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
            match self.1 {
                Lie::LacksAFact => Ok(()),
                _ => self.0.facts(space, from, f),
            }
        }
    }

    #[test]
    fn each_lie_of_an_index_is_told() {
        let at = |n: u8| At { segment: 1, offset: 1024 * u32::from(n), len: 200 };
        // statement n of row 10 + n, but 2 and 3 are of one row; 1 is erased and kept what it named
        let entry = |n: u8, reading| types::Entry {
            number: n.into(),
            statement: [n; 32],
            row: [if n == 3 { 12 } else { 10 + n }; 32],
            first_held: 1,
            at: at(n),
            reading,
        };
        let reading =
            Reading { names: vec![[14; 32]], keys: vec![[5; 16]], room: Some(([6; 16], 1)), ..Default::default() };
        let kept = [entry(1, reading.clone())];
        let mut entries = vec![entry(1, reading)];
        entries.extend((2..=4).map(|n| entry(n, Reading::default())));
        let facts = vec![Fact::Put(1, b"a".to_vec(), at(9))];
        let commit = Commit { entries, erased: vec![[11; 32]], facts, ..Default::default() };
        let mut model = MemoryIndex::new();
        model.add(&commit).unwrap();
        model.set_proofs(&[(2, 7, b"a"), (3, 7, b"b")]).unwrap();
        for (lie, told) in [
            (Lie::None, ""),
            (Lie::LacksAStatement, "is not among those not erased"),
            (Lie::HasAnotherStatement, "statement 6363"),
            (Lie::ListsAnErased, "statement 0101"),
            (Lie::WrongOrder, "not in order of their ids"),
            (Lie::ListedTwice, "or one is there twice"),
            (Lie::AnotherNewest, "it says that the newest is number 3"),
            (Lie::NoNewest, "it says that the newest is none"),
            (Lie::LacksAProof, "number 3 is not in the list of proofs under rules 7"),
            (Lie::ProofUnderOtherRules, "number 3 is in the list of proofs under rules 7"),
            (Lie::ProofOfAnErased, "number 1 is erased and has a proof"),
            (Lie::LacksAVoice, "has other voices than in the log"),
            (Lie::LacksAName, "number 1 is not under every name"),
            (Lie::LacksAKey, "number 1 is not under every name"),
            (Lie::LacksARoom, "number 1 is not under every name"),
            (Lie::StillWaits, "somebody still waits for it"),
            (Lie::LacksAFact, "own facts in space 1: 0 are not as in the log, and 1 are missing"),
        ] {
            let all = differences(&Lying(model.clone(), lie), &model, &kept, &[]).unwrap();
            match lie {
                Lie::None => assert_eq!(all, Vec::<String>::new()),
                _ => assert!(all.iter().any(|d| d.contains(told)), "{lie:?}: {all:?}"),
            }
        }
    }
}
