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
//!
//! # What the caller has to do
//!
//! - The index covers all of the log: walk the rest of the log into it first.
//! - Nothing is written between [`Anew::of`] and the end of [`Anew::compare`]. Others may read.
//! - **An index whose file may be wrong under a right checksum can panic and end the process.** The index's own layer gives
//!   its engine no block with a wrong checksum, so damage on a disk is an error here and no panic. But a file that was
//!   written wrong, or altered on purpose, gets through: then the engine may panic in the comparison, and once more
//!   while the index is dropped, and a panic during a panic ends the process. Who must live through that catches the
//!   panic (`std::panic::catch_unwind`) and never drops the index (`std::mem::ManuallyDrop`), as the tool does.
use crate::{
    files::Files,
    index::{Index, Line, MemoryIndex, Table, Walk},
    log::{Damage, Log},
    types::{At, Entry, Held, Id, Number, Reading, Rule},
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
};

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

/// A part of an index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The rows themselves: number, place, ids, first held, erased.
    Numbers,
    /// One table.
    Table(Table),
    /// Each list and each entry, asked for as a caller does: the answers against the tables.
    Asked,
}

/// Something that is not as it should be, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// In which part. For [`Part::Asked`] the entry says of which table.
    pub part: Part,
    /// Whose number, if it is of one.
    pub number: Option<Number>,
    /// The entry, if it is of one. Of a proof its bytes are not there, and of a fact the key is: it may be secret.
    pub entry: Option<Line>,
    /// What is wrong.
    pub wrong: Wrong,
}

/// What can be wrong in an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// It covers another part of the log than all of it.
    End,
    /// The log says it, and the index does not have it.
    Missing,
    /// The index has it, and the log does not say so.
    TooMany,
    /// A number with something else than in the log.
    Other(Vec<&'static str>),
    /// An entry with a number that is not there.
    NoSuchNumber,
    /// An entry with a number that is of another row or statement.
    OfAnother,
    /// A proof of a statement that is erased.
    Erased,
    /// Somebody waits for a row that is held.
    Held,
    /// The entries of a table are not in order, or one is there twice.
    Order,
    /// Asked for this entry, or for the list that begins with it, the index gives something else than its table has.
    Asked,
    /// The newest is not the one with the highest number.
    Newest,
    /// The list of all rows is not that of the rows held.
    AllRows,
    /// The list of all statements is not that of those that are not erased.
    AllStatements,
    /// The list of proofs under these rules is not that of the proofs.
    ProofsUnder(u64),
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Part::Numbers => "numbers with their place, ids, time and erasure",
            Part::Table(table) => name(*table),
            Part::Asked => "each list as a caller asks for it",
        })
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Part::Table(table) = self.part {
            write!(f, "{}: ", name(table))?;
        }
        match (&self.entry, self.number) {
            (Some(line), _) => write!(f, "{}, ", words(line))?,
            (None, Some(n)) => write!(f, "number {n} ")?,
            (None, None) => {}
        }
        f.write_str(match &self.wrong {
            Wrong::End => "it does not end where the log does",
            Wrong::Missing => "is missing",
            Wrong::TooMany if self.entry.is_none() => "is not in the log: it was lost there, or the index is wrong",
            Wrong::TooMany => "and the log does not say so",
            Wrong::Other(what) => return write!(f, "has another {} than in the log", what.join(", ")),
            Wrong::NoSuchNumber => "and there is no such number",
            Wrong::OfAnother => "and that number is another's",
            Wrong::Erased => "and it is erased",
            Wrong::Held => "and that row is held",
            Wrong::Order => "they are not in order, or one is there twice",
            Wrong::Asked => "and asked for that, or for the list it begins, it gives something else",
            Wrong::Newest => "is said to be the newest, or none is, and that is another one",
            Wrong::AllRows => "the list of all rows is not that of the rows held",
            Wrong::AllStatements => "the list of all statements that are not erased is another one",
            Wrong::ProofsUnder(rules) => return write!(f, "the list of proofs under rules {rules} is another one"),
        })
    }
}

/// What a comparison found, as far as it came.
#[derive(Debug, Default)]
pub struct Answer {
    /// Each part of the index that was looked at to its end, and how it was compared. A part that is not here was not
    /// compared.
    pub parts: Vec<(Part, How)>,
    /// What is not as it should be. In words (`to_string`) it has ids, keys of statements and numbers in it, and no
    /// text, no key of a fact and no proof.
    pub differences: Vec<Difference>,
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
    // that a log was begun anew says nothing of a place in the new one
    let damage = damage.iter().filter(|d| d.kind != crate::log::Harm::BegunAnew);
    damage.filter(|d| d.file.strip_suffix("-b").unwrap_or(&d.file) == name).any(|d| {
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
        let walked = log.look_through(Default::default(), rule.unwrap_or(&NoRule), &mut |commit| {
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
            None => Comparison::of(self, index, answer).and_then(|c| c.map_or(Ok(()), |mut c| c.all())),
        };
        answer.broke_off = done.err();
    }
}

// A block of the index that points back to one before it, under a checksum that is right, would make a walk that never
// ends. Nobody has seen one. Every walk here ends where its entries do not rise any more, all the same.

/// All numbers. `None`: they are not in order.
fn feed(index: &dyn Index) -> Result<Option<BTreeMap<Number, Held>>> {
    let (mut all, mut rises) = (BTreeMap::new(), true);
    index.feed(0, &mut |held| {
        rises = all.last_key_value().is_none_or(|(n, _)| held.number > *n);
        if !rises {
            return Walk::Stop;
        }
        all.insert(held.number, held);
        Walk::On
    })?;
    Ok(rises.then_some(all))
}

/// Entries for as long as they rise, and whether that was to the end.
fn rising<T: PartialOrd>(walk: impl FnOnce(&mut dyn FnMut(T) -> Walk) -> Result<()>) -> Result<(Vec<T>, bool)> {
    let (mut all, mut rises) = (vec![], true);
    walk(&mut |it| {
        rises = all.last().is_none_or(|last| it > *last);
        if !rises {
            return Walk::Stop;
        }
        all.push(it);
        Walk::On
    })?;
    Ok((all, rises))
}

/// A table without the bytes of its proofs.
fn table(index: &dyn Index, table: Table) -> Result<(Vec<Line>, bool)> {
    rising(|f| {
        index.lines(table, &mut |line| {
            f(match line {
                Line::Proof(n, rules, _) => Line::Proof(n, rules, vec![]),
                line => line,
            })
        })
    })
}

/// The numbers of a list, in its order, up to one that was there already.
fn numbers(walk: impl FnOnce(&mut dyn FnMut(Held) -> Walk) -> Result<()>) -> Result<Vec<Number>> {
    let (mut all, mut seen) = (vec![], HashSet::new());
    walk(&mut |held| {
        all.push(held.number);
        if seen.insert(held.number) {
            Walk::On
        } else {
            Walk::Stop
        }
    })?;
    Ok(all)
}

/// Ids for as long as they rise. `None`: that was not to the end.
fn ids(walk: impl FnOnce(&mut dyn FnMut(&Id) -> Walk) -> Result<()>) -> Result<Option<Vec<Id>>> {
    let (all, rises) = rising(|f| walk(&mut |id| f(*id)))?;
    Ok(rises.then_some(all))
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
    fn of(anew: &'a Anew, index: &'a dyn Index, answer: &'a mut Answer) -> Result<Option<Self>> {
        let (Some(has), Some(should)) = (feed(index)?, feed(&anew.index)?) else {
            // nothing else can be compared without them
            answer.differences.push(Difference { part: Part::Numbers, number: None, entry: None, wrong: Wrong::Order });
            return Ok(None);
        };
        let hurt = has.values().chain(should.values()).filter(|h| is_damaged(&anew.damage, "log", h.at));
        let hurt: HashSet<Number> = hurt.map(|h| h.number).filter(|n| has.contains_key(n)).collect();
        let lost = hurt.iter().filter(|n| !should.contains_key(n)).copied().collect();
        answer.left_out = hurt.len();
        let by_rule = anew.rule == Some(index.covers().2);
        answer.by_rule = by_rule;
        Ok(Some(Comparison { anew, index, answer, has, should, lost, hurt, by_rule }))
    }

    fn differs(&mut self, part: Part, entry: Option<&Line>, wrong: Wrong) {
        let number = entry.and_then(number);
        self.answer.differences.push(Difference { part, number, entry: entry.cloned(), wrong });
    }

    fn part(&mut self, part: Part, how: How) {
        self.answer.parts.push((part, how));
    }

    fn all(&mut self) -> Result<()> {
        let (index, anew) = (self.index.covers(), self.anew.index.covers());
        if (index.0, index.1) != (anew.0, anew.1) {
            self.differs(Part::Numbers, None, Wrong::End);
        }
        self.numbers();
        let mut tables = vec![];
        let before = self.answer.differences.len();
        for t in Table::ALL {
            let (lines, rises) = table(self.index, t)?;
            if !rises {
                self.differs(Part::Table(t), None, Wrong::Order);
                self.part(Part::Table(t), How::No("its entries are not in order, and were read only so far"));
                continue;
            }
            self.shape(t, &lines);
            tables.push((t, lines));
        }
        // An index that looks up a number that is not there stops, and answers nothing more
        let whole = self.answer.differences.len() == before;
        for (t, lines) in &tables {
            let how = self.table(*t, lines)?;
            self.part(Part::Table(*t), how);
        }
        if !whole {
            self.part(Part::Asked, How::No("its tables point to what is not there"));
            return Ok(());
        }
        self.ends(&tables)?;
        for (_, lines) in &tables {
            self.asked(lines)?;
        }
        self.part(Part::Asked, How::Partly("it gives what its table has"));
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
                    found.push((*n, Wrong::Other(parts)));
                }
                None if self.lost.contains(n) => {}
                None => found.push((*n, Wrong::TooMany)),
            }
        }
        found.extend(self.should.keys().filter(|n| !self.has.contains_key(n)).map(|n| (*n, Wrong::Missing)));
        let of = |(n, wrong)| Difference { part: Part::Numbers, number: Some(n), entry: None, wrong };
        self.answer.differences.extend(found.into_iter().map(of));
        self.part(Part::Numbers, How::Full);
    }

    /// What must be so in a table whatever the log says: it is in order, and each number is held and is of that row or
    /// statement.
    fn shape(&mut self, table: Table, lines: &[Line]) {
        for line in lines {
            let Some(n) = number(line) else { continue };
            let right = match (self.has.get(&n), line) {
                (None, _) => {
                    self.differs(Part::Table(table), Some(line), Wrong::NoSuchNumber);
                    continue;
                }
                (Some(h), Line::Voice(row, _)) => h.row == *row,
                (Some(h), Line::Statement(id, _)) => h.statement == *id,
                (Some(h), Line::ByRow(_, b, _)) => begins(&h.row) == *b,
                (Some(h), Line::Proof(..)) => !h.erased,
                _ => true,
            };
            if !right {
                let wrong = if table == Table::Proofs { Wrong::Erased } else { Wrong::OfAnother };
                self.differs(Part::Table(table), Some(line), wrong);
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
        let should = self::table(&self.anew.index, table)?.0;
        let (has, should): (BTreeSet<&Line>, BTreeSet<&Line>) = (lines.iter().collect(), should.iter().collect());
        let more: Vec<&Line> = has.difference(&should).copied().filter(|l| !self.may_be_more(l)).collect();
        let less: Vec<&Line> = should.difference(&has).copied().filter(|l| !self.may_be_missing(l, lines)).collect();
        for (these, wrong) in [(more, Wrong::TooMany), (less, Wrong::Missing)] {
            these.iter().for_each(|l| self.differs(Part::Table(table), Some(l), wrong.clone()));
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
            missing.extend(lines.into_iter().filter(|l| !has.contains(l)));
        }
        missing.iter().for_each(|l| self.differs(Part::Table(table), Some(l), Wrong::Missing));
    }

    fn waits_for_nothing_held(&mut self, lines: &[Line]) {
        let held: HashSet<Id> = self.has.values().map(|h| h.row).collect();
        for line in lines {
            if matches!(line, Line::Waiting(row, _) if held.contains(row)) {
                self.differs(Part::Table(Table::Waiting), Some(line), Wrong::Held);
            }
        }
    }

    /// The reads that go through all: they have to give what the rows and tables have, which are compared by now.
    fn ends(&mut self, tables: &[(Table, Vec<Line>)]) -> Result<()> {
        let newest = self.index.newest()?;
        if newest.as_ref() != self.has.values().last() {
            let number = newest.map(|h| h.number);
            self.answer.differences.push(Difference { part: Part::Asked, number, entry: None, wrong: Wrong::Newest });
        }
        let rows: BTreeSet<Id> = self.has.values().map(|h| h.row).collect();
        if !ids(|f| self.index.rows_from(&[0; 32], f))?.is_some_and(|all| all.iter().eq(&rows)) {
            self.differs(Part::Asked, None, Wrong::AllRows);
        }
        let live: BTreeSet<Id> = self.has.values().filter(|h| !h.erased).map(|h| h.statement).collect();
        if !ids(|f| self.index.statements_from(&[0; 32], f))?.is_some_and(|all| all.iter().eq(&live)) {
            self.differs(Part::Asked, None, Wrong::AllStatements);
        }
        let mut proofs: BTreeMap<u64, Vec<Number>> = BTreeMap::new();
        for line in tables.iter().flat_map(|t| &t.1) {
            if let Line::Proof(n, rules, _) = line {
                proofs.entry(*rules).or_default().push(*n);
            }
        }
        for (rules, should) in proofs {
            if numbers(|f| self.index.proofs_under(rules, 0, f))? != should {
                self.differs(Part::Asked, None, Wrong::ProofsUnder(rules));
            }
        }
        Ok(())
    }

    /// Ask for each list of a table by itself.
    fn asked(&mut self, lines: &[Line]) -> Result<()> {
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
                    ids(|f| index.rows_under(&[*key], None, f))?.is_some_and(|all| all.iter().eq(&rows))
                }
                Line::Statement(id, n) => index.statement(id)?.map(|h| h.number) == Some(*n),
                Line::Proof(n, rules, _) => index.proof(*n)?.map(|p| p.0) == Some(*rules),
                Line::Fact(space, ..) => {
                    let (all, _) =
                        rising(|f| index.facts(*space, &[], &mut |key, at| f(Line::Fact(*space, key.to_vec(), at))))?;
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
                self.differs(Part::Asked, Some(&lines[0]), Wrong::Asked);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
