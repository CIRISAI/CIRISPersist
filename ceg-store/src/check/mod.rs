//! Does an index say what the log says? For tests and for the tool `ceg-store`, behind the feature `check`.
//!
//! The log is read from its beginning into an index in memory ([`Anew`]), and the index in question is compared with
//! that one, table by table and entry by entry. Then every list of it is asked for as a caller would ask, and has to
//! give what its table has.
//!
//! With the rule the index was made under, all it keeps is compared but the proofs, of which the log knows nothing.
//! Without it nobody can say what a statement names, its keys and its room, so those tables are looked at only as far
//! as [`How::Partly`] says. The answer says of each table how it was compared, and only of those that were:
//! **no difference in a table that is not named there means nothing.**
//!
//! # What damage in the log changes
//!
//! An index that was kept knows more of a damaged statement than one made again, for it was made while the statement
//! could be read. That is no difference. So for those statements ([`Answer::left_out`]) a list may have more than
//! the log says, and a row that was lost may be waited for or not.
//!
//! # What an erasure changes
//!
//! Of an erased statement the log keeps the names, keys and room, as far as there was room for them, and not the keys of
//! `Reading::by_row`. An index has to have what is kept, and may have more.
use crate::{
    files::Files,
    index::{Index, Line, MemoryIndex, Table, Walk},
    log::{Damage, Log},
    types::{At, Entry, Held, Id, Number, Reading, Rule},
    Error, Result,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// What the log says, read from its beginning.
pub struct Anew {
    /// An index made of it.
    pub index: MemoryIndex,
    /// What is damaged in the log.
    pub damage: Vec<Damage>,
    /// Whether the walk through the log ended before its end, and why. Nothing is compared then.
    pub broke_off: Option<Error>,
    /// What there is in the log of what the rule read: of every statement with a rule, of the erased ones without.
    read: Vec<(Number, Reading)>,
    /// The version of the rule, if there was one.
    rule: Option<u64>,
}

/// How a part of an index was compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It has all the log says and no more.
    Full,
    /// Only so far.
    Partly(&'static str),
    /// Not at all, and why.
    No(&'static str),
}

/// What a comparison found, as far as it came.
#[derive(Debug, Default)]
pub struct Answer {
    /// Each part of the index that was looked at to its end, and how it was compared. A part that is not here was not
    /// compared.
    pub parts: Vec<(&'static str, How)>,
    /// What is not as it should be, in words. Ids and numbers are in them, and no text, no key of a fact and no proof.
    pub differences: Vec<String>,
    /// So many statements are damaged in the log and known to the index: see "What damage in the log changes".
    pub left_out: usize,
    /// Whether there was a rule, and the one the index was made under. If not, names, keys, rooms, rows in order and who
    /// waits are compared in part only.
    pub by_rule: bool,
    /// The index gave an error, and the comparison ended there.
    pub broke_off: Option<Error>,
}

/// Nobody's rule.
struct NoRule;

impl Rule for NoRule {
    fn version(&self) -> u64 {
        0
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether something is damaged where this record is.
fn is_damaged(damage: &[Damage], log: &str, at: At) -> bool {
    let (name, from) = (format!("{log}-{:08}", at.segment), u64::from(at.offset));
    damage.iter().filter(|d| d.file.strip_suffix("-b").unwrap_or(&d.file) == name).any(|d| {
        // no length: all of the segment is missing
        d.len == 0 || d.at < from + u64::from(at.len) && from < d.at + d.len
    })
}

impl Anew {
    /// Read all of the log. `rule` is the one the index in question was made under; without it less can be compared.
    pub fn of<F: Files>(log: &Log<F>, rule: Option<&dyn Rule>) -> Anew {
        let version = rule.map(Rule::version);
        let mut anew = Anew { index: MemoryIndex::new(), damage: vec![], broke_off: None, read: vec![], rule: version };
        let Anew { index, read, .. } = &mut anew;
        let walked = log.walk(Default::default(), rule.unwrap_or(&NoRule), &mut |commit| {
            let some = commit.entries.iter().filter(|e| e.reading != Reading::default());
            read.extend(some.map(|Entry { number, reading, .. }| (*number, reading.clone())));
            index.add(&commit)
        });
        match walked {
            Ok(damage) => anew.damage = damage,
            Err(e) => anew.broke_off = Some(e),
        }
        anew
    }

    /// Compare an index with it. The index must cover all of the log: walk the log into it first, with the rule. What
    /// was found is in `answer` also when the index's engine panics.
    pub fn compare(&self, index: &dyn Index, answer: &mut Answer) {
        let done = match &self.broke_off {
            Some(_) => Err(Error::Invalid("the log could not be read to its end")),
            None => Comparison::of(self, index, answer).and_then(|mut c| c.all()),
        };
        answer.broke_off = done.err();
    }
}

fn feed(index: &dyn Index) -> Result<BTreeMap<Number, Held>> {
    let mut all = BTreeMap::new();
    index.feed(0, &mut |held| {
        all.insert(held.number, held);
        Walk::On
    })?;
    Ok(all)
}

/// A table without the bytes of its proofs.
fn table(index: &dyn Index, table: Table) -> Result<Vec<Line>> {
    let mut all = vec![];
    index.lines(table, &mut |line| {
        all.push(match line {
            Line::Proof(n, rules, _) => Line::Proof(n, rules, vec![]),
            line => line,
        });
        Walk::On
    })?;
    Ok(all)
}

/// The numbers of a list, in its order.
fn numbers(walk: impl FnOnce(&mut dyn FnMut(Held) -> Walk) -> Result<()>) -> Result<Vec<Number>> {
    let mut all = vec![];
    walk(&mut |held| {
        all.push(held.number);
        Walk::On
    })?;
    Ok(all)
}

fn ids(walk: impl FnOnce(&mut dyn FnMut(&Id) -> Walk) -> Result<()>) -> Result<Vec<Id>> {
    let mut all = vec![];
    walk(&mut |id| {
        all.push(*id);
        Walk::On
    })?;
    Ok(all)
}

fn begins(row: &Id) -> u64 {
    row[..8].iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// The number at the end of a line.
fn number(line: &Line) -> Option<Number> {
    match line {
        Line::Voice(_, n) | Line::Statement(_, n) | Line::Name(_, n) | Line::Waiting(_, n) => Some(*n),
        Line::Key(_, n) | Line::ByRow(_, _, n) | Line::Room(_, _, n) | Line::Proof(n, _, _) => Some(*n),
        Line::Fact(..) => None,
    }
}

/// A line in words.
fn words(line: &Line) -> String {
    match line {
        Line::Voice(row, n) => format!("number {n} among the voices of row {}", hex(row)),
        Line::Statement(id, n) => format!("number {n} for statement {}", hex(id)),
        Line::Name(row, n) => format!("number {n} among those who name row {}", hex(row)),
        Line::Key(key, n) => format!("number {n} under key {}", hex(key)),
        Line::ByRow(key, _, n) => format!("number {n} under key {}, in order of the row's id", hex(key)),
        Line::Room(room, family, n) => format!("number {n} in room {}, family {family}", hex(room)),
        Line::Waiting(row, n) => format!("number {n} waiting for row {}", hex(row)),
        Line::Proof(n, rules, _) => format!("a proof of number {n} under rules {rules}"),
        // the key may tell too much to print it
        Line::Fact(space, _, at) => format!("a fact in space {space} at {} of segment {}", at.offset, at.segment),
    }
}

/// How a table is called in an answer.
fn name(table: Table) -> &'static str {
    match table {
        Table::Voices => "the voices of a row",
        Table::Statements => "statements by their id",
        Table::Names => "names",
        Table::Keys => "keys",
        Table::ByRow => "rows in order of their id",
        Table::Rooms => "rooms",
        Table::Waiting => "who waits for a row",
        Table::Proofs => "proofs",
        Table::Facts => "own facts",
    }
}

struct Comparison<'a> {
    anew: &'a Anew,
    index: &'a dyn Index,
    answer: &'a mut Answer,
    has: BTreeMap<Number, Held>,
    should: BTreeMap<Number, Held>,
    /// The index knows these, and in the log they are lost.
    lost: HashSet<Number>,
    /// Lost, or their text is damaged: what the rule read from them only the index knows.
    hurt: HashSet<Number>,
    /// The rule is the one the index was made under.
    by_rule: bool,
}

impl<'a> Comparison<'a> {
    fn of(anew: &'a Anew, index: &'a dyn Index, answer: &'a mut Answer) -> Result<Self> {
        let (has, should) = (feed(index)?, feed(&anew.index)?);
        let hurt = has.values().chain(should.values()).filter(|h| is_damaged(&anew.damage, "log", h.at));
        let hurt: HashSet<Number> = hurt.map(|h| h.number).filter(|n| has.contains_key(n)).collect();
        let lost = hurt.iter().filter(|n| !should.contains_key(n)).copied().collect();
        answer.left_out = hurt.len();
        let by_rule = anew.rule == Some(index.covers().2);
        answer.by_rule = by_rule;
        Ok(Comparison { anew, index, answer, has, should, lost, hurt, by_rule })
    }

    fn differs(&mut self, what: String) {
        self.answer.differences.push(what);
    }

    fn part(&mut self, name: &'static str, how: How) {
        self.answer.parts.push((name, how));
    }

    fn all(&mut self) -> Result<()> {
        let (index, anew) = (self.index.covers(), self.anew.index.covers());
        if (index.0, index.1) != (anew.0, anew.1) {
            self.differs("it does not end where the log does".into());
        }
        self.numbers();
        let mut tables = vec![];
        let before = self.answer.differences.len();
        for t in Table::ALL {
            let lines = table(self.index, t)?;
            self.shape(t, &lines);
            tables.push((t, lines));
        }
        // An index that looks up a number that is not there stops, and answers nothing more
        let whole = self.answer.differences.len() == before;
        for (t, lines) in &tables {
            let how = self.table(*t, lines)?;
            self.part(name(*t), how);
        }
        if !whole {
            self.part("each list as a caller asks for it", How::No("its tables point to what is not there"));
            return Ok(());
        }
        self.ends(&tables)?;
        for (t, lines) in &tables {
            self.asked(*t, lines)?;
        }
        self.part("each list as a caller asks for it", How::Partly("it gives what its table has"));
        Ok(())
    }

    /// The rows themselves: number, place, ids, first held, erased.
    fn numbers(&mut self) {
        let mut found = vec![];
        for (n, h) in &self.has {
            match self.should.get(n) {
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
                    found.push(format!("number {n} has another {} than in the log", parts.join(", ")));
                }
                None if self.lost.contains(n) => {}
                None => found.push(format!("number {n} is not in the log: it was lost there, or the index is wrong")),
            }
        }
        found
            .extend(self.should.keys().filter(|n| !self.has.contains_key(n)).map(|n| format!("number {n} is missing")));
        self.answer.differences.extend(found);
        self.part("numbers with their place, ids, time and erasure", How::Full);
    }

    /// What must be so in a table whatever the log says: it is in order, and each number is held and is of that row or
    /// statement.
    fn shape(&mut self, table: Table, lines: &[Line]) {
        if !lines.is_sorted_by(|a, b| a < b) {
            self.differs(format!("{} are not in order, or one is there twice", name(table)));
        }
        for line in lines {
            let Some(n) = number(line) else { continue };
            let right = match (self.has.get(&n), line) {
                (None, _) => {
                    self.differs(format!("{}, and there is no such number", words(line)));
                    continue;
                }
                (Some(h), Line::Voice(row, _)) => h.row == *row,
                (Some(h), Line::Statement(id, _)) => h.statement == *id,
                (Some(h), Line::ByRow(_, b, _)) => begins(&h.row) == *b,
                (Some(h), Line::Proof(..)) => !h.erased,
                _ => true,
            };
            if !right {
                let what = if table == Table::Proofs { "it is erased" } else { "that number is another's" };
                self.differs(format!("{}, and {what}", words(line)));
            }
        }
    }

    /// Compare a table with what the log says.
    fn table(&mut self, table: Table, lines: &[Line]) -> Result<How> {
        let how = match table {
            Table::Proofs => return Ok(How::No("the log knows nothing of proofs")),
            Table::Names | Table::Keys | Table::Rooms if !self.by_rule => {
                self.kept(table, lines);
                return Ok(How::Partly(
                    "only that what the log keeps of erased statements is there. For the rest it needs the rule",
                ));
            }
            Table::ByRow if !self.by_rule => {
                return Ok(How::Partly("only that each is a row that is held. For the rest it needs the rule"));
            }
            Table::Waiting if !self.by_rule => {
                self.waits_for_nothing_held(lines);
                return Ok(How::Partly("only that the row is missing. For the rest it needs the rule"));
            }
            Table::ByRow => How::Partly("in full where a statement is not erased. The log keeps nothing of the others"),
            _ => How::Full,
        };
        let should = self::table(&self.anew.index, table)?;
        let (has, should): (BTreeSet<&Line>, BTreeSet<&Line>) = (lines.iter().collect(), should.iter().collect());
        let more: Vec<&Line> = has.difference(&should).copied().filter(|l| !self.may_be_more(l)).collect();
        let less: Vec<&Line> = should.difference(&has).copied().filter(|l| !self.may_be_missing(l, lines)).collect();
        for (these, what) in [(more, "and the log does not say so"), (less, "is missing")] {
            these.iter().for_each(|l| self.differs(format!("{}: {}, {what}", name(table), words(l))));
        }
        Ok(how)
    }

    /// The index may have this, though the log does not say it.
    fn may_be_more(&self, line: &Line) -> bool {
        let is = |set: &HashSet<Number>, n: &Number| set.contains(n);
        let erased = |n: &Number| self.has.get(n).is_some_and(|h| h.erased);
        match line {
            Line::Voice(_, n) | Line::Statement(_, n) => is(&self.lost, n),
            Line::Name(_, n) | Line::Key(_, n) | Line::ByRow(_, _, n) | Line::Room(_, _, n) | Line::Waiting(_, n) => {
                is(&self.hurt, n) || erased(n)
            }
            Line::Fact(_, _, at) => is_damaged(&self.anew.damage, "own", *at),
            Line::Proof(..) => true,
        }
    }

    /// The log says this, and the index may be without it.
    fn may_be_missing(&self, line: &Line, has: &[Line]) -> bool {
        match line {
            // it knows an earlier copy of the statement, which is lost
            Line::Statement(id, _) => {
                let first = has.get(has.partition_point(|l| *l < Line::Statement(*id, 0)));
                matches!(first, Some(Line::Statement(i, n)) if i == id && self.lost.contains(n))
            }
            // the row was held, and is lost
            Line::Waiting(row, _) => self.lost.iter().any(|n| self.has.get(n).is_some_and(|h| h.row == *row)),
            _ => false,
        }
    }

    /// Without the rule: what the log kept of erased statements is in the index.
    fn kept(&mut self, table: Table, lines: &[Line]) {
        let has: BTreeSet<&Line> = lines.iter().collect();
        let mut missing = vec![];
        for (n, reading) in &self.anew.read {
            let lines: Vec<Line> = match table {
                Table::Names => reading.names.iter().map(|r| Line::Name(*r, *n)).collect(),
                Table::Keys => reading.keys.iter().map(|k| Line::Key(*k, *n)).collect(),
                Table::Rooms => reading.room.iter().map(|(room, family)| Line::Room(*room, *family, *n)).collect(),
                _ => vec![],
            };
            missing.extend(lines.iter().filter(|l| !has.contains(l)).map(words));
        }
        missing.iter().for_each(|l| self.differs(format!("{}: {l}, is missing", name(table))));
    }

    fn waits_for_nothing_held(&mut self, lines: &[Line]) {
        let held: HashSet<Id> = self.has.values().map(|h| h.row).collect();
        for line in lines {
            if matches!(line, Line::Waiting(row, _) if held.contains(row)) {
                self.differs(format!("{}, and that row is held", words(line)));
            }
        }
    }

    /// The reads that go through all: they have to give what the rows and tables have, which are compared by now.
    fn ends(&mut self, tables: &[(Table, Vec<Line>)]) -> Result<()> {
        let newest = self.index.newest()?;
        if newest.as_ref() != self.has.values().last() {
            let number = newest.map_or("none".into(), |h| format!("number {}", h.number));
            self.differs(format!("it says that the newest is {number}, and that is another one"));
        }
        let rows: BTreeSet<Id> = self.has.values().map(|h| h.row).collect();
        if !ids(|f| self.index.rows_from(&[0; 32], f))?.iter().eq(&rows) {
            self.differs("the list of all rows is not that of the voices".into());
        }
        let live: BTreeSet<Id> = self.has.values().filter(|h| !h.erased).map(|h| h.statement).collect();
        if !ids(|f| self.index.statements_from(&[0; 32], f))?.iter().eq(&live) {
            self.differs("the list of all statements that are not erased is not that of the numbers".into());
        }
        let mut proofs: BTreeMap<u64, Vec<Number>> = BTreeMap::new();
        for line in tables.iter().flat_map(|t| &t.1) {
            if let Line::Proof(n, rules, _) = line {
                proofs.entry(*rules).or_default().push(*n);
            }
        }
        for (rules, should) in proofs {
            if numbers(|f| self.index.proofs_under(rules, 0, f))? != should {
                self.differs(format!("the list of proofs under rules {rules} is not that of the proofs"));
            }
        }
        Ok(())
    }

    /// Ask for each list of a table by itself.
    fn asked(&mut self, table: Table, lines: &[Line]) -> Result<()> {
        // lines that are one list
        let list = |a: &Line, b: &Line| match (a, b) {
            (Line::Voice(a, _), Line::Voice(b, _)) => a == b,
            (Line::Name(a, _), Line::Name(b, _)) => a == b,
            (Line::Waiting(a, _), Line::Waiting(b, _)) => a == b,
            (Line::Key(a, _), Line::Key(b, _)) => a == b,
            (Line::ByRow(a, ..), Line::ByRow(b, ..)) => a == b,
            (Line::Room(a, x, _), Line::Room(b, y, _)) => (a, x) == (b, y),
            (Line::Fact(a, ..), Line::Fact(b, ..)) => a == b,
            _ => false,
        };
        for lines in lines.chunk_by(list) {
            let mut should: Vec<Number> = lines.iter().filter_map(number).collect();
            let index = self.index;
            let right = match &lines[0] {
                Line::Voice(row, _) => numbers(|f| index.voices(row, f))? == should,
                Line::Waiting(row, _) => numbers(|f| index.waiting(row, f))? == should,
                Line::Room(room, family, _) => numbers(|f| index.room(room, &[*family], f))? == should,
                // newest first
                Line::Name(row, _) => {
                    should.reverse();
                    numbers(|f| index.namers(row, f))? == should
                }
                Line::Key(key, _) => {
                    should.reverse();
                    numbers(|f| index.under(key, f))? == should
                }
                Line::ByRow(key, ..) => {
                    let live = should.iter().filter_map(|n| self.has.get(n)).filter(|h| !h.erased);
                    let rows: BTreeSet<Id> = live.map(|h| h.row).collect();
                    ids(|f| index.rows_under(&[*key], None, f))?.iter().eq(&rows)
                }
                Line::Statement(id, n) => index.statement(id)?.map(|h| h.number) == Some(*n),
                Line::Proof(n, rules, _) => index.proof(*n)?.map(|p| p.0) == Some(*rules),
                Line::Fact(space, ..) => {
                    let mut all = vec![];
                    index.facts(*space, &[], &mut |key, at| {
                        all.push(Line::Fact(*space, key.to_vec(), at));
                        Walk::On
                    })?;
                    let mut one_by_one = true;
                    for line in lines {
                        if let Line::Fact(space, key, at) = line {
                            one_by_one &= index.fact(*space, key)? == Some(*at);
                        }
                    }
                    all == lines && one_by_one
                }
            };
            if !right {
                self.differs(format!(
                    "{}: asked for the list with {}, it gives another one",
                    name(table),
                    words(&lines[0])
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
