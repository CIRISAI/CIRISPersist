use super::*;
use crate::log::Harm;
use crate::{
    index::{Commit, Fact},
    types::{Key, Position, Space},
};

/// What an index can say that is not so.
#[derive(Clone, Debug, PartialEq)]
enum Lie {
    None,
    /// The table is without the last of its lines.
    Lacks(Table),
    /// It has one more.
    Has(Table, Line),
    /// It has its lines the other way round.
    TurnedRound(Table),
    /// A list, asked for by itself, is without its first entry.
    Gives(Table),
    AllRows,
    AllStatements,
    NoNewest,
    ProofsUnder,
    /// The numbers have another first held.
    OtherTime,
    NumberGone,
    /// A walk through the table, or through all numbers, comes back to its beginning again and again.
    GoesRound(Table),
    AllGoRound,
    /// Reading the table gives an error.
    Breaks(Table),
}

/// The model, but for one lie.
struct Lying(MemoryIndex, Lie);

type Each<'a> = &'a mut dyn FnMut(Held) -> Walk;

impl Lying {
    fn list(&self, lie: Lie, f: Each, walk: impl FnOnce(Each) -> Result<()>) -> Result<()> {
        let mut first = self.1 == lie;
        walk(&mut |h| if std::mem::take(&mut first) { Walk::On } else { f(h) })
    }

    fn ids(&self, lie: Lie, f: &mut dyn FnMut(&Id) -> Walk, all: Vec<Id>) -> Result<()> {
        all.iter().skip(usize::from(self.1 == lie)).for_each(|id| _ = f(id));
        Ok(())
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
    fn tied_to(&self) -> u64 {
        self.0.tied_to()
    }
    fn tie(&mut self, log: u64) -> Result<()> {
        self.0.tie(log)
    }
    fn reset(&mut self, rule: u64) -> Result<()> {
        self.0.reset(rule)
    }
    fn feed(&self, after: Number, f: Each) -> Result<()> {
        let mut stopped = false;
        while self.1 == Lie::AllGoRound && !stopped {
            self.0.feed(after, &mut |h| {
                let walk = f(h);
                stopped = walk == Walk::Stop;
                walk
            })?;
        }
        self.0.feed(after, &mut |h| match self.1 {
            Lie::OtherTime => f(Held { first_held: 9, ..h }),
            Lie::NumberGone if h.number == 4 => Walk::On,
            _ => f(h),
        })
    }
    fn voices(&self, row: &Id, f: Each) -> Result<()> {
        self.list(Lie::Gives(Table::Voices), f, |f| self.0.voices(row, f))
    }
    fn rows_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.ids(Lie::AllRows, f, ids(|f| self.0.rows_from(from, f))?.unwrap())
    }
    fn statement(&self, id: &Id) -> Result<Option<Held>> {
        match self.1 {
            Lie::Gives(Table::Statements) => Ok(None),
            _ => self.0.statement(id),
        }
    }
    fn statements_from(&self, from: &Id, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.ids(Lie::AllStatements, f, ids(|f| self.0.statements_from(from, f))?.unwrap())
    }
    fn newest(&self) -> Result<Option<Held>> {
        match self.1 {
            Lie::NoNewest => Ok(None),
            Lie::OtherTime => Ok(self.0.newest()?.map(|h| Held { first_held: 9, ..h })),
            _ => self.0.newest(),
        }
    }
    fn namers(&self, named: &Id, f: Each) -> Result<()> {
        self.list(Lie::Gives(Table::Names), f, |f| self.0.namers(named, f))
    }
    fn under(&self, key: &Key, f: Each) -> Result<()> {
        self.list(Lie::Gives(Table::Keys), f, |f| self.0.under(key, f))
    }
    fn rows_under(&self, k: &[Key], after: Option<&Id>, f: &mut dyn FnMut(&Id) -> Walk) -> Result<()> {
        self.ids(Lie::Gives(Table::ByRow), f, ids(|f| self.0.rows_under(k, after, f))?.unwrap())
    }
    fn room(&self, room: &Key, families: &[u16], f: Each) -> Result<()> {
        self.list(Lie::Gives(Table::Rooms), f, |f| self.0.room(room, families, f))
    }
    fn waiting(&self, missing: &Id, f: Each) -> Result<()> {
        self.list(Lie::Gives(Table::Waiting), f, |f| self.0.waiting(missing, f))
    }
    fn proof(&self, n: Number) -> Result<Option<(u64, Vec<u8>)>> {
        match self.1 {
            Lie::Gives(Table::Proofs) => Ok(Some((8, vec![]))),
            _ => self.0.proof(n),
        }
    }
    fn set_proofs(&mut self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        self.0.set_proofs(proofs)
    }
    fn proofs_under(&self, rules: u64, after: Number, f: Each) -> Result<()> {
        self.list(Lie::ProofsUnder, f, |f| self.0.proofs_under(rules, after, f))
    }
    fn fact(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        match self.1 {
            Lie::Gives(Table::Facts) => Ok(None),
            _ => self.0.fact(space, key),
        }
    }
    fn facts(&self, space: Space, from: &[u8], f: &mut dyn FnMut(&[u8], At) -> Walk) -> Result<()> {
        self.0.facts(space, from, f)
    }
    fn lines(&self, table: Table, f: &mut dyn FnMut(Line) -> Walk) -> Result<()> {
        let mut all = vec![];
        self.0.lines(table, &mut |l| {
            all.push(l);
            Walk::On
        })?;
        match &self.1 {
            Lie::Lacks(t) if *t == table => _ = all.pop(),
            Lie::Has(t, line) if *t == table => {
                all.push(line.clone());
                all.sort();
            }
            Lie::TurnedRound(t) if *t == table => all.reverse(),
            Lie::Breaks(t) if *t == table => return Err(Error::Damaged { file: "index".into(), at: 7 }),
            _ => {}
        }
        if self.1 == Lie::GoesRound(table) {
            // it ends only when the caller says so
            all.iter().cycle().take_while(|l| f((*l).clone()) == Walk::On).for_each(drop);
            return Ok(());
        }
        all.into_iter().all(|l| f(l) == Walk::On);
        Ok(())
    }
}

fn at(n: u8) -> At {
    At { segment: 1, offset: 1024 * u32::from(n), len: 200 }
}

/// Statement n is of row 10 + n, but 3 is of row 12 too. 1 is erased. All name row 30, are under key 5 in both
/// lists, and in room 6. Numbers 2 and 3 have a proof.
fn model(damage: Vec<Damage>, rule: Option<u64>) -> (MemoryIndex, Anew) {
    let reading =
        Reading { names: vec![[30; 32]], keys: vec![[5; 16]], by_row: vec![[5; 16]], room: Some(([6; 16], 1)) };
    let entry = |n: u8, reading| Entry {
        number: n.into(),
        statement: [n; 32],
        row: [if n == 3 { 12 } else { 10 + n }; 32],
        first_held: 1,
        at: at(n),
        reading,
    };
    let all = |with: &dyn Fn(u8) -> Reading| Commit {
        entries: (1..=4).map(|n| entry(n, with(n))).collect(),
        erased: vec![[11; 32]],
        facts: vec![Fact::Put(1, b"a".to_vec(), at(9)), Fact::Put(1, b"b".to_vec(), at(10))],
        ..Commit::default()
    };
    let kept = Reading { by_row: vec![], ..reading.clone() };
    let (mut index, mut anew) = (MemoryIndex::new(), MemoryIndex::new());
    index.add(&all(&|_| reading.clone())).unwrap();
    index.set_proofs(&[(2, 7, b"a"), (3, 7, b"b")]).unwrap();
    // as the log gives them: of an erased one what is kept, of the others by the rule or nothing
    let read = |n| match (n, rule) {
        (1, _) => kept.clone(),
        (_, Some(_)) => reading.clone(),
        _ => Reading::default(),
    };
    anew.add(&all(&read)).unwrap();
    let read = (1..=4u8).map(|n| (n.into(), read(n))).filter(|r| r.1 != Reading::default()).collect();
    (index, Anew { index: anew, damage, broke_off: None, read, rule })
}

fn words_of(answer: &Answer) -> Vec<String> {
    answer.differences.iter().map(Difference::to_string).collect()
}

fn compare(lie: Lie, rule: Option<u64>) -> Answer {
    let (index, anew) = model(vec![], rule);
    let mut answer = Answer::default();
    anew.compare(&Lying(index, lie), &mut answer);
    answer
}

/// With the rule: 0 is the version `MemoryIndex` begins with.
const RULE: Option<u64> = Some(0);

#[test]
fn an_index_that_is_right() {
    for (rule, full) in [(RULE, 8), (None, 4), (Some(1), 4)] {
        let answer = compare(Lie::None, rule);
        assert_eq!(answer.differences, Vec::<Difference>::new());
        assert!(answer.broke_off.is_none() && answer.left_out == 0);
        assert_eq!(answer.by_rule, rule == RULE);
        assert_eq!(answer.parts.iter().filter(|p| p.1 == How::Full).count(), full, "{:?}", answer.parts);
        // every table, the numbers and the lists by themselves
        assert_eq!(answer.parts.len(), Table::ALL.len() + 2);
        let how = |t| answer.parts.iter().find(|p| p.0 == Part::Table(t)).unwrap().1;
        assert!(matches!(how(Table::Proofs), How::No(_)));
        assert!(matches!(how(Table::ByRow), How::Partly(_)));
        assert_eq!(how(Table::Names) == How::Full, rule == RULE);
    }
}

/// Every table, with one line too few, one too many, out of order, and asked list by list.
#[test]
fn each_lie_is_told_with_the_rule() {
    let more = |t| match t {
        Table::Voices => Line::Voice([11; 32], 4),
        Table::Statements => Line::Statement([9; 32], 4),
        Table::Names => Line::Name([31; 32], 2),
        Table::Keys => Line::Key([4; 16], 2),
        Table::ByRow => Line::ByRow([4; 16], begins(&[12; 32]), 2),
        Table::Rooms => Line::Room([6; 16], 2, 2),
        Table::Waiting => Line::Waiting([31; 32], 2),
        Table::Proofs => Line::Proof(1, 7, vec![]),
        Table::Facts => Line::Fact(2, vec![], at(9)),
    };
    for t in Table::ALL {
        // the log knows nothing of proofs, and none can be missed
        let lacks = (t != Table::Proofs).then_some(Lie::Lacks(t));
        for lie in [Lie::Has(t, more(t)), Lie::TurnedRound(t), Lie::Gives(t)].into_iter().chain(lacks) {
            let answer = compare(lie.clone(), RULE);
            assert!(answer.broke_off.is_none());
            // the part, the entry and the kind, as others' tests will ask for them
            let wrong = |d: &Difference| match &lie {
                Lie::Lacks(_) => d.wrong == Wrong::Missing && d.entry.is_some(),
                Lie::Has(_, l) if t == Table::Proofs => d.wrong == Wrong::Erased && d.entry.as_ref() == Some(l),
                Lie::Has(_, l) => d.wrong == Wrong::TooMany && d.entry.as_ref() == Some(l) && d.number == number(l),
                Lie::TurnedRound(_) => d.wrong == Wrong::Order,
                _ => d.wrong == Wrong::Asked && d.entry.is_some(),
            };
            let part = if lie == Lie::Gives(t) { Part::Asked } else { Part::Table(t) };
            assert!(answer.differences.iter().any(|d| d.part == part && wrong(d)), "{lie:?}: {answer:?}");
        }
    }
    for (lie, told) in [
        (Lie::AllRows, "the list of all rows"),
        (Lie::AllStatements, "the list of all statements that are not erased"),
        (Lie::NoNewest, "is said to be the newest, or none is"),
        (Lie::ProofsUnder, "the list of proofs under rules 7"),
        (Lie::OtherTime, "number 2 has another word on when it was first held"),
        (Lie::NumberGone, "number 4 is missing"),
        (Lie::NumberGone, "number 4 under key 05050505050505050505050505050505, and there is no such number"),
    ] {
        let answer = compare(lie.clone(), RULE);
        assert!(words_of(&answer).iter().any(|d| d.contains(told)), "{lie:?}: {:?}", answer.differences);
    }
}

/// A walk that never ends by itself is ended, and told.
#[test]
fn a_table_that_goes_round() {
    for t in Table::ALL {
        let answer = compare(Lie::GoesRound(t), RULE);
        let order = |d: &Difference| d.part == Part::Table(t) && d.wrong == Wrong::Order;
        assert!(answer.differences.iter().any(order), "{t:?}: {:?}", answer.differences);
        let how = answer.parts.iter().find(|p| p.0 == Part::Table(t)).unwrap().1;
        assert!(matches!(how, How::No(_)));
    }
    let answer = compare(Lie::AllGoRound, RULE);
    assert!(answer.parts.is_empty() && answer.differences.len() == 1, "{answer:?}");
}

/// An entry whose number is not there: an engine that looks it up stops, so it is not asked.
#[test]
fn a_number_that_is_not_there_ends_the_asking() {
    let answer = compare(Lie::NumberGone, RULE);
    assert!(matches!(answer.parts.last(), Some((_, How::No(_)))), "{:?}", answer.parts);
}

/// The record of a statement is lost and it was put again. The kept index finds it under its first number.
#[test]
fn a_lost_statement_that_was_put_again() {
    let (mut index, mut anew) = model(vec![], RULE);
    let again = Commit {
        entries: vec![Entry {
            number: 5,
            statement: [4; 32],
            row: [14; 32],
            first_held: 1,
            at: at(5),
            reading: Reading::default(),
        }],
        ..Commit::default()
    };
    index.add(&again).unwrap();
    let mut without = MemoryIndex::new();
    let left = (1..=3u8).map(|n| {
        let Held { number, statement, row, first_held, at, .. } = anew.index.statement(&[n; 32]).unwrap().unwrap();
        let reading = anew.read.iter().find(|r| r.0 == number).map(|r| r.1.clone()).unwrap_or_default();
        Entry { number, statement, row, first_held, at, reading }
    });
    let facts = vec![Fact::Put(1, b"a".to_vec(), at(9)), Fact::Put(1, b"b".to_vec(), at(10))];
    without.add(&Commit { entries: left.collect(), erased: vec![[11; 32]], facts, ..Default::default() }).unwrap();
    without.add(&again).unwrap();
    anew.index = without;
    for damaged in [true, false] {
        anew.damage = vec![Damage {
            kind: Harm::Record,
            file: "log-00000001".into(),
            at: 4096,
            len: 200,
            statement: None,
            fact: None,
            between: Default::default(),
        }];
        anew.damage.truncate(damaged.into());
        let mut answer = Answer::default();
        anew.compare(&index, &mut answer);
        assert_eq!(answer.differences.is_empty(), damaged, "{answer:?}");
    }
}

/// Without the rule what is wrong can be passed over, and the answer does not say `Full` there.
#[test]
fn without_the_rule() {
    // told: the erased one's, a number that is not there, a row that is held, another row's
    for (t, line) in [
        (Table::Names, Line::Name([30; 32], 77)),
        (Table::Keys, Line::Key([4; 16], 77)),
        (Table::Rooms, Line::Room([6; 16], 2, 77)),
        (Table::ByRow, Line::ByRow([5; 16], 1, 2)),
        (Table::Waiting, Line::Waiting([12; 32], 4)),
    ] {
        assert!(!compare(Lie::Has(t, line), None).differences.is_empty(), "{t:?}");
    }
    let (_, anew) = model(vec![], None);
    let mut answer = Answer::default();
    // an index in which nothing was read from any statement lacks what the log kept of the erased one
    let mut empty = MemoryIndex::new();
    let entries = [1, 2, 3, 4u8].map(|n| {
        let h = anew.index.statement(&[n; 32]).unwrap().unwrap();
        let Held { number, statement, row, first_held, at, .. } = h;
        Entry { number, statement, row, first_held, at, reading: Reading::default() }
    });
    let facts = vec![Fact::Put(1, b"a".to_vec(), at(9)), Fact::Put(1, b"b".to_vec(), at(10))];
    empty.add(&Commit { entries: entries.to_vec(), erased: vec![[11; 32]], facts, ..Default::default() }).unwrap();
    anew.compare(&empty, &mut answer);
    for t in [Table::Names, Table::Keys, Table::Rooms] {
        assert!(words_of(&answer).iter().any(|d| d.starts_with(name(t)) && d.contains("missing")), "{answer:?}");
    }
    // not told, and not claimed: a live statement that is under another name in all of the index
    let (mut wrong, _) = model(vec![], RULE);
    let reading = Reading { names: vec![[31; 32]], ..Reading::default() };
    let more = |reading| Commit {
        entries: vec![Entry { number: 5, statement: [5; 32], row: [15; 32], first_held: 1, at: at(5), reading }],
        ..Commit::default()
    };
    wrong.add(&more(reading)).unwrap();
    for (rule, differences) in [(None, 0), (RULE, 2)] {
        let (_, mut anew) = model(vec![], rule);
        anew.index.add(&more(Reading::default())).unwrap();
        let mut answer = Answer::default();
        anew.compare(&wrong, &mut answer);
        // with the rule: the name, and who waits for that row
        assert_eq!(answer.differences.len(), differences, "{answer:?}");
    }
    let answer = compare(Lie::None, None);
    let how = answer.parts.iter().find(|p| p.0 == Part::Table(Table::Names)).unwrap().1;
    assert!(matches!(how, How::Partly(_)), "{how:?}");
}

/// The words of a difference go to a terminal: no key of a fact is in them, for it may be secret.
#[test]
fn words_without_the_key_of_a_fact() {
    let fact = Line::Fact(3, b"secret".to_vec(), at(9));
    let answer = compare(Lie::Has(Table::Facts, fact.clone()), RULE);
    let of = |d: &&Difference| d.wrong == Wrong::TooMany;
    let d = answer.differences.iter().find(of).unwrap();
    assert_eq!(d.entry, Some(fact));
    assert_eq!(d.to_string(), "own facts: a fact in space 3 at 9216 of segment 1, and the log does not say so");
    assert!(words_of(&answer).iter().all(|w| !w.contains("secret") && !w.contains(&hex(b"secret"))));
}

/// Damage in the log: the kept index knows more of that statement, and only of that one.
#[test]
fn a_damaged_statement_is_left_out() {
    let hurt = Damage {
        kind: Harm::Record,
        file: "log-00000001".into(),
        at: 2048 + 150,
        len: 8,
        statement: Some([2; 32]),
        fact: None,
        between: Default::default(),
    };
    let (index, _) = model(vec![], RULE);
    // the log gives no reading of it
    let (_, mut anew) = model(vec![hurt], RULE);
    let without = |n: Number| {
        let mut m = MemoryIndex::new();
        let entries = (1..=4u8).filter(|x| Number::from(*x) != n || n == 2).map(|x| {
            let h = index.statement(&[x; 32]).unwrap().unwrap();
            let Held { number, statement, row, first_held, at, .. } = h;
            let reading = anew.read.iter().find(|r| r.0 == number && number != n).map(|r| r.1.clone());
            Entry { number, statement, row, first_held, at, reading: reading.unwrap_or_default() }
        });
        let facts = vec![Fact::Put(1, b"a".to_vec(), at(9)), Fact::Put(1, b"b".to_vec(), at(10))];
        m.add(&Commit { entries: entries.collect(), erased: vec![[11; 32]], facts, ..Default::default() }).unwrap();
        m
    };
    let (text_gone, all_gone) = (without(2), without(4));
    anew.index = text_gone;
    let mut answer = Answer::default();
    anew.compare(&index, &mut answer);
    assert_eq!((answer.differences.len(), answer.left_out), (0, 1), "{answer:?}");
    // the same with the record of number 4 lost whole, and the damage there
    anew.index = all_gone;
    anew.damage = vec![Damage {
        kind: Harm::Record,
        file: "log-00000001-b".into(),
        at: 4096,
        len: 200,
        statement: None,
        fact: None,
        between: Default::default(),
    }];
    let mut answer = Answer::default();
    anew.compare(&index, &mut answer);
    assert_eq!((answer.differences.len(), answer.left_out), (0, 1), "{answer:?}");
    // without that damage it is a difference in every table
    anew.damage.clear();
    let mut answer = Answer::default();
    anew.compare(&index, &mut answer);
    for t in [Table::Voices, Table::Statements, Table::Names, Table::Keys, Table::ByRow, Table::Rooms, Table::Waiting] {
        assert!(words_of(&answer).iter().any(|d| d.starts_with(name(t))), "{t:?}: {answer:?}");
    }
    // and a log that was not read to its end is compared with nothing
    anew.broke_off = Some(Error::Stopped);
    let mut answer = Answer::default();
    anew.compare(&index, &mut answer);
    assert!(answer.parts.is_empty() && answer.broke_off.is_some());
}

/// A table that cannot be read ends the comparison, and nothing is said of what was not looked at.
#[test]
fn an_index_that_breaks_off() {
    for t in Table::ALL {
        let answer = compare(Lie::Breaks(t), RULE);
        assert!(matches!(answer.broke_off, Some(Error::Damaged { at: 7, .. })));
        assert_eq!(answer.parts.len(), 1, "only the numbers: {:?}", answer.parts);
    }
}

/// `Lying` has only the trait's own `all_facts`, which asks for each space. It must say what the model says in one walk.
#[test]
fn all_facts_by_asking_for_every_space() {
    let mut index = MemoryIndex::default();
    let spaces = [0, 1, 1, 256, Space::MAX, Space::MAX];
    let put = |(n, space): (u32, Space)| Fact::Put(space, vec![9 - n as u8], At { segment: 1, offset: n, len: 1 });
    index.add(&Commit { facts: (0..).zip(spaces).map(put).collect(), ..Commit::default() }).unwrap();
    let asked = |index: &dyn Index, limit: usize| {
        let mut all = vec![];
        index
            .all_facts(&mut |space, key, at| {
                all.push((space, key.to_vec(), at));
                if all.len() < limit {
                    Walk::On
                } else {
                    Walk::Stop
                }
            })
            .unwrap();
        all
    };
    let all: Vec<_> = (1..=7).map(|limit| asked(&index, limit)).collect();
    assert_eq!(all[6].len(), 6);
    assert!(all[6].is_sorted());
    let lying = Lying(index, Lie::None);
    (1..=7).zip(&all).for_each(|(limit, of_it)| assert_eq!(&asked(&lying, limit), of_it));
}
