//! Is everything sound? Every record of the log is read twice, by the log itself and by [`raw`](super::raw),
//! which also looks at what the log does not tell of; every piece is read; and the index is compared with one made
//! again from the log in memory.
//!
//! What an unfinished erasure left half overwritten, and what follows the last whole commit, is no damage: the log
//! is judged as the next open will have it, and what that would do is told.
//!
//! An index that ends before the log is brought up to date first, in memory, as the next open would do it. How far
//! it can be compared without the Kernel's rule is said by [`ceg_store::check`], which does it.
use super::{
    list::all,
    look::Change,
    raw::{
        confirmed, first, note, AsIt, Body, Header, Hole, Item, Kind, Record, Segment, What, CONFIRMED, HEADER,
        LOG_FIRST, NEWEST, OWN_FIRST, RESERVE, TIDYING,
    },
    say::{hex, line, Stop},
    view::{guarded, Found, NoRule, View, FACTS_INDEXED, STATEMENTS_LOST},
};
use ceg_store::{
    check::{Anew, Answer, How, Wrong},
    index::{Index, Line, MemoryIndex},
    log::{Between, Damage, Harm, Neighbour, PIECES},
    store::is_one_loss,
    types::{Id, Number},
    Error,
};
use std::{fs, io::Write};

/// So many differences of the index are told one by one.
const TOLD: usize = 20;

/// Why a note can be lost without a fault of anybody.
const NO_SYNCS: &str = "a power cut can do this on a disk that keeps no syncs";

/// Something that is not sound.
struct Fault {
    file: String,
    /// It is not damaged, but nobody here knows what it says.
    unknown: bool,
    /// Where, and how many bytes; 0: not known.
    at: Option<(u64, u64)>,
    what: String,
    /// What stands sound before and behind it, by the log's own reader.
    between: Option<String>,
}

/// The records nearest to a damage in words. Of a fact the number is that which the next statement was to get then.
fn between(d: &Damage) -> Option<String> {
    let facts = d.file.starts_with("own-");
    let say = |n: Option<Neighbour>, none: &str| match n {
        None => none.to_owned(),
        Some(Neighbour { number, first_held: Some(held) }) => format!("statement {number}, first held {held}"),
        Some(Neighbour { number, first_held: None }) if facts => {
            format!("a fact written when {} statements had come", number.saturating_sub(1))
        }
        Some(Neighbour { number, .. }) => format!("statement {number}"),
    };
    let Between { before, after } = d.between;
    (before.is_some() || after.is_some())
        .then(|| format!("sound before it: {}; behind it: {}", say(before, "none"), say(after, "none")))
}

#[derive(Default)]
struct Faults(Vec<Fault>);

impl Faults {
    fn add(&mut self, file: &str, at: Option<(u64, u64)>, what: impl Into<String>) {
        self.0.push(Fault { file: file.into(), unknown: false, at, what: line(&what.into()), between: None });
    }

    /// A sound record of a kind that a newer program wrote. The log of this version tells of it as damage.
    fn add_unknown(&mut self, file: &str, at: (u64, u64), kind: u8) {
        let what = format!("a sound record of kind {kind}, which this tool does not know. A newer one may");
        self.0.push(Fault { file: file.into(), unknown: true, at: Some(at), what, between: None });
    }

    /// Add what an open found and wrote down, unless the log finds it still: what is one loss the store says, and `found` is what
    /// the log's reader found now. Of one that is there twice the last word says most.
    fn add_told(&mut self, all: &[Damage], found: &[Damage]) {
        for (i, d) in all.iter().enumerate() {
            if !all.iter().skip(i + 1).chain(found).any(|other| is_one_loss(d, other)) {
                let before = self.0.len();
                self.add_new(d);
                if let Some(new) = self.0.get_mut(before) {
                    new.what.insert_str(0, "found by an open, see the note on not-told: ");
                }
            }
        }
    }

    /// Add what the log's own reader says, unless it is said already.
    fn add_new(&mut self, d: &Damage) {
        // that a log is lost is said already, and that it was is in the notes
        if d.kind == Harm::BegunAnew {
            return;
        }
        let known = self.0.iter_mut().find(|f| f.file == d.file && f.at.is_some_and(|(at, _)| at == d.at));
        if let Some(known) = known {
            known.between = known.between.take().or_else(|| between(d));
            return;
        }
        let what = match (&d.statement, d.at) {
            _ if [OWN_FIRST.0, LOG_FIRST.0].contains(&&*d.file) => {
                "it does not say which segment of its log is the first: what is there says it".into()
            }
            _ if d.file == "confirmed" => {
                format!("no sound word of how far this log goes, so it may have lost its end ({NO_SYNCS})")
            }
            _ if d.file == TIDYING.0 => "no sound note of the last tidying, and a segment with two files".into(),
            _ if NEWEST.iter().any(|n| n.0 == d.file) => {
                format!("no sound note of the newest segment of this log ({NO_SYNCS})")
            }
            _ if d.kind == Harm::LastWord => {
                // its key may tell too much to print it
                let space = d.fact.as_ref().map(|f| format!(" in space {}", f.0)).unwrap_or_default();
                format!("a fact{space} was overwritten here because something newer came for its key, and that is lost")
            }
            (Some(id), _) => format!("statement {} does not match its checksum", hex(id)),
            (None, 0) if d.len == 0 => "the file is missing".into(),
            (None, _) => "bytes that are missing or do not match their checksum".into(),
        };
        self.add(&d.file, Some((d.at, d.len)), what);
        if let Some(new) = self.0.last_mut() {
            new.between = between(d);
        }
    }

    fn add_error(&mut self, e: Error, or: &str) -> Result<(), Stop> {
        match e {
            Error::Damaged { file, at } => {
                let (kind, between) = (Harm::Record, Default::default());
                self.add_new(&Damage { kind, file, at, len: 0, statement: None, fact: None, between })
            }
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
    words(view, &mut faults, out)?;
    reserve(view, out)?;
    two_files(view, &mut faults)?;
    if let Some(e) = &view.trouble {
        let e = match e {
            Error::Damaged { file, at } => Error::Damaged { file: file.clone(), at: *at },
            _ => Error::Invalid("the log does not open"),
        };
        faults.add_error(e, "log")?;
    }
    // the log as it reads itself, into an index in memory
    let mut anew = Anew::of(&view.log, None);
    match anew.broke_off.take() {
        Some(Error::Damaged { file, at }) => {
            faults.add_error(Error::Damaged { file, at }, "log")?;
            anew.broke_off = Some(Error::Invalid("damaged"));
        }
        Some(Error::Invalid(what)) => {
            faults.add("log", None, what);
            anew.broke_off = Some(Error::Invalid(what));
        }
        Some(e) => return Err(e.into()),
        None => {}
    }
    anew.damage.iter().for_each(|d| faults.add_new(d));
    let mut found = anew.damage.clone();
    for d in view.lost_since_closed()? {
        if !found.iter().any(|other| is_one_loss(&d, other)) {
            faults.add_new(&d);
            found.push(d);
        }
    }
    faults.add_told(&view.not_told.damage, &found);

    pieces(view, &anew.index, &mut faults, out)?;
    index(view, &anew, &mut faults, out)?;

    writeln!(out, "not checked: signatures, and whether an id is the hash of its bytes")?;
    view.notes(Some(&anew.index), out)?;
    if view.changes.iter().any(|(name, c)| is_cut(c) && Segment::of_name(name).is_some()) {
        let what =
            "a power cut leaves such an end of a log. Damage to its last commits looks the same if the word that \
                    they were confirmed did not arrive";
        writeln!(out, "note: {what}")?;
    }
    for Fault { file, unknown, at, what, between } in &faults.0 {
        let word = if *unknown { "NOT KNOWN" } else { "DAMAGED" };
        match at {
            Some((at, 0)) => writeln!(out, "{word} {file} at {at}: {what}")?,
            Some((at, len)) => writeln!(out, "{word} {file} at {at}, {len} bytes: {what}")?,
            None => writeln!(out, "{word} {file}: {what}")?,
        }
        if let Some(between) = between {
            writeln!(out, "  {between}")?;
        }
    }
    let before = match (view.has_said(STATEMENTS_LOST)?, view.facts_lost()?.is_some()) {
        (true, true) => Some("statements and facts were"),
        (false, true) => Some("facts were"),
        _ if view.was_lost().next().is_some() => Some("a log was"),
        (true, false) => Some("statements were"),
        (false, false) => None,
    };
    match faults.0.len() {
        0 if matches!(view.index, Found::OtherFormat(_)) => {
            writeln!(out, "what was checked is sound. The index was not checked")?;
        }
        0 => match before {
            Some(what) => writeln!(out, "what was checked is sound. But {what} lost before, see above")?,
            None => writeln!(out, "what was checked is sound")?,
        },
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
    voices: usize,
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
        // where each record since the last end of a commit is, and the last hole among them
        let (mut since, mut last_hole) = (vec![], None);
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
                Item::Garbage { hole, .. } => {
                    // a store writes over what it cannot read, where that may be what is to go
                    fault(match hole {
                        Hole::Unreadable => "no record can be read here. A store that reads this writes over it",
                        Hole::Zeros => {
                            "no record, only zeros, and no store says that it wrote them: what was here is lost"
                        }
                        Hole::WrittenOver => {
                            "nothing can be read here. What was here was damaged or erased, and a store wrote over it"
                        }
                    });
                    last_hole = Some(at);
                    continue;
                }
            };
            n.records += 1;
            n.overwritten += usize::from(matches!(r.body, Body::Erased { .. }));
            if r.mark_damaged {
                fault("the mark that says whether the body is overwritten is damaged");
            }
            body(&r).iter().for_each(|what| fault(what));
            if let What::Other(k) = r.what {
                faults.add_unknown(&segment.name, (at.into(), len.into()), k);
            }
            let mut fault = |what: &str| faults.add(&segment.name, Some((at.into(), len.into())), what);
            match r.what {
                What::Statement { number, .. } => {
                    n.statements += 1;
                    if number <= last {
                        fault("a statement whose number is not after the one before it");
                    }
                    last = last.max(number);
                }
                What::Erase { .. } => n.erasures += 1,
                What::EraseVoice { .. } => n.voices += 1,
                What::End { start, records } => {
                    let found = since.iter().filter(|at| **at >= start).count();
                    // a hole may have been one of them, or none. One before the beginning took the end of another commit
                    let right = match last_hole {
                        Some(hole) if hole >= start => found <= records as usize,
                        Some(_) => found == records as usize,
                        None => found == records as usize && found == since.len(),
                    };
                    if !right {
                        fault("the end of a commit that had another number of records");
                    }
                    (since, last_hole) = (vec![], None);
                    continue;
                }
                _ => {}
            }
            since.push(at);
        }
        Ok(())
    })?;
    let Counts { segments, records, statements, overwritten, erasures, voices } = n;
    let voices = if voices > 0 { format!(", and {voices} erasures of one voice") } else { String::new() };
    match kind {
        Kind::Statements => writeln!(
            out,
            "log of statements: {segments} segments, {records} records, of them {statements} statements \
             ({overwritten} overwritten) and {erasures} erasures{voices}"
        )?,
        Kind::Own => {
            writeln!(out, "log of own facts: {segments} segments, {records} records, {overwritten} overwritten")?
        }
    }
    Ok(())
}

/// What is wrong with a record's body.
fn body(r: &Record) -> Vec<String> {
    let mut all = vec![];
    if let Body::Whole | Body::Erased { sound: true, .. } = r.body {
    } else {
        all.push(match (&r.what, r.body) {
            (What::Statement { number, statement, .. }, Body::Damaged) => {
                format!("the text of statement {number}, {}", hex(statement))
            }
            (What::Statement { number, .. }, _) => format!("what was kept of the erased statement {number}"),
            // the key may tell too much to print it
            (What::Put { space }, _) => format!("the value of a fact in space {space}"),
            (What::Erase { row }, _) => format!("the list of places in the erasure of row {}", hex(row)),
            (What::EraseVoice { number, row }, _) => {
                format!("the place in the erasure of number {number}, a voice of row {}", hex(row))
            }
            _ => "a record's body".into(),
        });
    }
    if let Body::Erased { left: true, .. } = r.body {
        all.push(match r.what {
            What::Statement { number, .. } => {
                format!("statement {number} is erased, and a part of its text is still there")
            }
            _ => "this was overwritten, and a part of it is still there".into(),
        });
    }
    all
}

/// The files that say which segment of a log is the first and which the newest.
fn small(view: &View, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    for file in [OWN_FIRST, LOG_FIRST, NEWEST[0], NEWEST[1]] {
        let name = file.0;
        let Some(note) = note(&view.look, file)? else { continue };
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
        let noted = note(&view.look, file)?.and_then(|n| n.sound.into_iter().map(|n| n.1).max());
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

/// Up to where each log says that it was confirmed. An open cuts nothing off before that, and nothing at all if no word is
/// there. The words are written behind each commit without a sync, so a power cut tears or loses some, never all.
fn words(view: &View, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    for kind in [Kind::Statements, Kind::Own] {
        let (log, found) = (kind.words(), confirmed(&view.look, kind)?);
        let salt = view.salt(kind, AsIt::Lies)?;
        let is_its_own = |word: &&(u64, u32, u32)| salt.is_none_or(|salt| word.0 == salt);
        let up_to = found.words.iter().filter(is_its_own).map(|w| (w.1, w.2)).max();
        let others = found.words.iter().filter(|w| !is_its_own(w)).count();
        match up_to {
            Some((n, at)) => {
                let places = found.words.iter().filter(|w| is_its_own(w) && (w.1, w.2) == (n, at)).count();
                let end = view.end(kind);
                let behind = match (end.segment, end.offset) == (n, at) {
                    true => String::new(),
                    false => {
                        format!(". It goes on up to {} in segment {}, as after a power cut", end.offset, end.segment)
                    }
                };
                writeln!(
                    out,
                    "{log} is confirmed up to {at} in segment {n}, as noted in {places} of 3 places{behind}"
                )?;
            }
            None => writeln!(out, "{log}: no word of how far it is confirmed. So an open cuts nothing off its end")?,
        }
        if others > 0 {
            writeln!(out, "note: {others} words in {CONFIRMED} are of another log than {log}, and count for nothing")?;
        }
        match (up_to, found.torn) {
            (_, 0) => {}
            (Some(_), n) => {
                writeln!(out, "note: {CONFIRMED} has {n} torn words of {log}, as a power cut may leave it")?
            }
            (None, _) => {
                let at = (kind as u64 * 1536, 1536);
                faults.add(CONFIRMED, Some(at), format!("every word of how far {log} is confirmed"));
            }
        }
    }
    Ok(())
}

/// How much is left of what is kept for erasing on a full disk. Any length of it is right, and so is none.
fn reserve(view: &View, out: &mut dyn Write) -> Result<(), Stop> {
    let (name, whole) = RESERVE;
    let left = view.look.on_disk(name)?.map(|f| f.metadata()).transpose().map_err(Error::Io)?.map_or(0, |m| m.len());
    let left = left.min(whole);
    let less = if left < whole {
        ". The store fills it before it takes anything new, and refuses that while the disk has no room"
    } else {
        ""
    };
    writeln!(out, "kept for erasures on a full disk: {left} of {whole} bytes{less}")?;
    Ok(())
}

/// A segment with two files that the next open leaves there.
///
/// The open settles the segment that its note `tidying` names, and without a sound note it looks at every segment
/// and tells of damage where one has two files ([`Faults::add_new`] says it here). With a sound note it does not look
/// at the others. No tidying leaves two files there, but whoever copies files into a store can, and what
/// is in the file that does not count is reached by no erasure.
fn two_files(view: &View, faults: &mut Faults) -> Result<(), Stop> {
    for n in first(&view.look, Kind::Statements)?..=view.log.segments() {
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

    let unrecorded = view.unrecorded(model)?;
    if !unrecorded.is_empty() {
        let bytes = unrecorded.iter().fold(0u64, |n, f| n.saturating_add(f.1));
        let n = unrecorded.len();
        writeln!(out, "note: {n} files of bytes, together {bytes} bytes, that no record names. See list --pieces")?;
        let named = view.named_by_index(&unrecorded).iter().filter(|named| **named).count();
        if named > 0 {
            writeln!(out, "  {named} of them the index still names: they are pieces whose record is lost")?;
        }
        // what is damaged there, or was, is told already
        let is_told = faults.0.iter().any(|f| f.file.starts_with("own-") || f.file == NEWEST[1].0);
        if !is_told && view.facts_lost()?.is_none() {
            let file = piece_file(&unrecorded[0].0);
            let what =
                "no record names it, or any other that list --pieces shows so. A store makes such a file only when \
                        its record is safe, so records of facts are lost, unless somebody put it here";
            faults.add(&file, None, what);
        }
    }
    let strays = strays(&view.look).map_err(Error::Io)?;
    if strays > 0 {
        writeln!(out, "note: {strays} files with something in them under bytes/ whose names are none of a store's")?;
    }
    Ok(())
}

/// Files that are not named as that of a piece is.
fn strays(look: &super::look::Look) -> std::io::Result<usize> {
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
            let hash = super::say::unhex(&file.file_name().to_string_lossy()).and_then(|h| Id::try_from(&h[..]).ok());
            let is_a_piece = hash.is_some_and(|h| file.path() == look.root().join(piece_file(&h)));
            let what = file.metadata()?;
            n += usize::from(!is_a_piece && what.is_file() && what.len() > 0);
        }
    }
    Ok(n)
}

fn is_cut(c: &Change) -> bool {
    matches!(c, Change::Cut { .. })
}

/// Compare the index with one made again from the log. The library does it, here without the rule.
fn index(view: &View, anew: &Anew, faults: &mut Faults, out: &mut dyn Write) -> Result<(), Stop> {
    let index = match &view.index {
        // it is a cache, and one that is not there costs seconds
        Found::Missing => return Ok(writeln!(out, "index: there is none, so nothing was compared")?),
        Found::OtherFormat(f) => {
            return Ok(writeln!(
                out,
                "index: it has format {f}, which this tool does not know, so it was not checked"
            )?);
        }
        Found::Unusable(why) => {
            let why = why.as_ref().map(|why| format!(" ({why})")).unwrap_or_default();
            faults.add("index", None, format!("it does not open{why}: damaged, or the power went when it was begun"));
            return Ok(writeln!(out, "index: it does not open, so nothing was compared")?);
        }
        Found::OfAnotherStore => {
            faults.add("index", None, "it was made from the log of another store, or of logs that were lost since");
            return Ok(writeln!(out, "index: it is of another log, so nothing was compared")?);
        }
        // it is not the index's fault, and the log tells of what is lost
        Found::OfAnotherLog if !anew.damage.is_empty() || !view.lost.is_empty() => {
            return Ok(writeln!(out, "index: it covers more than is left of the log, so nothing was compared")?);
        }
        Found::OfAnotherLog => {
            faults.add("index", None, "it covers more than this log has: the log lost its end");
            return Ok(writeln!(out, "index: it does not fit the log, so nothing was compared")?);
        }
        Found::There(index) => index,
    };
    if anew.broke_off.is_some() {
        return Ok(writeln!(out, "index: the log could not be read to its end, so nothing was compared")?);
    }
    let (a, b, version) = view.covers;
    let mut answer = Answer::default();
    // it is written to in memory only
    let mut index = index.borrow_mut();
    let done = guarded(|| {
        view.log.walk((a, b), &NoRule, &mut |commit| index.add(&commit))?;
        anew.compare(&**index, &mut answer);
        Ok(())
    });
    writeln!(out, "index: made under version {version} of the rule, compared with the log. This tool has no rule")?;
    let names = |is: fn(&How) -> bool| {
        answer.parts.iter().filter(move |p| is(&p.1)).map(|p| p.0.to_string()).collect::<Vec<_>>()
    };
    writeln!(out, "  in full: {}", names(|h| matches!(h, How::Full)).join("; "))?;
    for (name, how) in &answer.parts {
        match how {
            How::Full => {}
            How::Partly(so_far) => writeln!(out, "  {name}: {so_far}")?,
            How::No(why) => writeln!(out, "  {name}: not compared, for {why}")?,
        }
    }
    if answer.left_out > 0 {
        let n = answer.left_out;
        writeln!(out, "  {n} statements are damaged in the log: of what they say the index was not checked")?;
    }
    let files: Vec<u32> = view.files(Kind::Own)?.into_iter().map(|f| f.0).collect();
    let given_up = view.has_said(FACTS_INDEXED)?;
    let before = answer.differences.len();
    // That index is right: the log gave the segment up in which these were damaged. If its file is gone and the log misses
    // it, that is damage, and the comparison has left these out. Or an index that was made again took the name along from
    // the one before it: then its place has no length
    answer.differences.retain(|d| match (&d.entry, &d.wrong) {
        (Some(Line::Fact(space, key, at)), Wrong::TooMany)
            if given_up && (at.len == 0 || !files.contains(&at.segment)) =>
        {
            !matches!(anew.index.fact(*space, key), Ok(None))
        }
        _ => true,
    });
    if before > answer.differences.len() {
        let n = before - answer.differences.len();
        writeln!(out, "  {n} facts are lost in the log, and only this index still has their keys")?;
    }
    answer.differences.iter().take(TOLD).for_each(|d| faults.add("index", None, d.to_string()));
    if answer.differences.len() > TOLD {
        faults.add("index", None, format!("and {} more differences", answer.differences.len() - TOLD));
    }
    if let Some(e) = done.err().or(answer.broke_off) {
        writeln!(out, "  and what is not named here was not compared, for the index could not be read to its end")?;
        writeln!(
            out,
            "  a store that meets this makes its index again from the log, and the proofs in it are gone then"
        )?;
        match e {
            Error::Damaged { file, at } => {
                faults.add(&file, Some((at, 0)), "a block that does not match its checksum, or an entry that is none");
            }
            e => faults.add("index", None, e.to_string()),
        }
    }
    Ok(())
}
