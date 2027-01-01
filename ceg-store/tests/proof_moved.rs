//! A store was closed in order where syncs are not kept, and its folder is then on a volume that keeps them: it was moved. The word of that close
//! is there, so the open does not trust the index and deletes it. The power goes in that open, at each of its operations.
//!
//! Where a deletion is safe when it returns, as `SystemFiles` makes it on Unix, the next open tells the same as one that nothing disturbed.
//! Where it is not, and that is so on Windows, for there `SystemFiles` syncs no folder, the index can be back. Then the next open knows more: the
//! names of what is lost. That is asked of the truth, all that the store held when it was closed, and of the bytes: it never knows less, each name
//! more is of something that was there and is in no file any more, and that nothing is lost is said only if nothing is missing without a name.
//!
//! One thing it says is not true, and it is a limit that is known: it can count one loss more. The open that was cut marked the lost end of a log, and this
//! one marks the same end again, because the index that is back has seen more than the log has.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, Files},
    log::{Change, Damage},
    sim::{Disk, SimFile, SimFiles},
    store::{Opening, Store, Text},
    types::Put,
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use store_common::*;

/// A volume that says this of its syncs.
#[derive(Clone)]
struct Says(SimFiles, Durability);

impl Files for Says {
    type File = SimFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<SimFile>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.1
    }
}

type Moved = Store<Says, ceg_store::index::RedbIndex<SimFiles>, ByBytes>;

fn open_on(files: &SimFiles, version: u64, says: Durability) -> Result<(Moved, Opening)> {
    let mut set = settings();
    set.log.begin_lost_anew = true;
    let on = Arc::new(Says(files.clone(), says));
    Store::open(on, || set.open_index(files.clone()), ByBytes(version), set)
}

/// What the store says of each thing that was in it when it was closed.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum Said {
    Whole,
    /// It names it, and says that it is damaged.
    Damaged,
    /// "Not there."
    Nothing,
}

struct Seen {
    opening: Opening,
    facts: BTreeMap<Vec<u8>, Said>,
    statements: BTreeMap<Vec<u8>, Said>,
    content: Names,
    lists: String,
    /// The losses of facts that are written down: what kind, and in which segment.
    marks: Vec<(u64, u64)>,
}

/// All that is there and all that is lost, each asked for by its name. An answer that is wrong ends the test.
fn see(files: &SimFiles, version: u64, truth: &Truth, place: &str) -> Seen {
    let (s, opening) = open_on(files, version, Durability::Synced).unwrap_or_else(|e| panic!("{place}: {e}"));
    let mut facts = BTreeMap::new();
    for ((space, key), value) in &truth.facts {
        let says = match s.fact(*space, key) {
            Ok(Some(v)) if v == *value => Said::Whole,
            Err(Error::Damaged { .. }) => Said::Damaged,
            Ok(None) => Said::Nothing,
            other => panic!("{place}: a fact reads {other:?}"),
        };
        facts.insert(fact_name(*space, key), says);
    }
    let mut statements = BTreeMap::new();
    for (id, (_, text)) in &truth.voices {
        let says = match (s.statement(id).unwrap().map(|v| v.text), text) {
            (Some(Text::Whole(b)), Some(t)) if b == *t => Said::Whole,
            (Some(Text::Erased), None) => Said::Whole,
            (Some(Text::Damaged), _) => Said::Damaged,
            (None, _) => Said::Nothing,
            (other, _) => panic!("{place}: a statement reads {other:?}"),
        };
        statements.insert(voice_name(id), says);
    }
    let (content, lists) = (content(&s).unwrap(), lists(&s).unwrap());
    drop(s);
    let marks = files.disk().0.get("facts-lost").map_or(vec![], |b| {
        let all = b[24.min(b.len())..].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap()));
        // Zeros are no marks: a write whose length arrived and whose bytes did not. And a note without any says one loss, of which nobody knows the place.
        let all: Vec<_> = all.filter(|m| *m != 0).map(|m| (m >> 60, m >> 32 & 0xFFF_FFFF)).collect();
        if all.is_empty() {
            vec![(0, 0)]
        } else {
            all
        }
    });
    Seen { opening, facts, statements, content, lists, marks }
}

/// Something that was there at the close is not there, it has no name, and the open does not say that something is lost; or it counts otherwise than
/// is written down. Asked of every open, for one that
/// is silent as the one that nothing disturbed is no better.
fn silent(seen: &Seen) -> Option<String> {
    let nameless = |all: &BTreeMap<Vec<u8>, Said>| all.values().filter(|s| **s == Said::Nothing).count();
    let (facts, statements) = (nameless(&seen.facts), nameless(&seen.statements));
    let (o, counts) = (&seen.opening, seen.opening.counts);
    if counts.facts != seen.marks.len() {
        return Some(format!("{} losses of facts are written down and {} counted", seen.marks.len(), counts.facts));
    }
    let is = facts > 0 && (!o.facts_lost || counts.facts == 0)
        || statements > 0 && (!o.statements_lost || counts.statements == 0);
    is.then(|| format!("{facts} facts and {statements} statements are missing and nothing says so"))
}

/// The kinds of a mark in `facts-lost`: the end of a segment is cut off, a segment is gone, the log ends before what the index has seen.
const END: u64 = 2;
const SEGMENT: u64 = 3;
const BEHIND: u64 = 8;
const ONE_END_TWICE: &str = "KNOWN: the lost end of the log is counted once more";

/// Why the later open is wrong, if it is. `None`: what it tells otherwise is more, and true.
fn wrong(once: &Seen, then: &Seen, truth: &Truth, left: &Disk) -> Option<String> {
    let same = |a: &Damage, b: &Damage| (a.kind, &a.file, a.at, a.len) == (b.kind, &b.file, b.at, b.len);
    let lacks = |a: &Opening, b: &Opening| a.damage.iter().any(|d| !b.damage.iter().any(|e| same(d, e)));
    if lacks(&once.opening, &then.opening) || then.opening.cut < once.opening.cut {
        return Some("a damage or a cut is not told".to_owned());
    }
    if lacks(&then.opening, &once.opening) || then.opening.cut > once.opening.cut {
        return Some("a damage or a cut that was not there".to_owned());
    }
    if once.content != then.content {
        return Some("a value".to_owned());
    }
    let mut knows_more = 0;
    let both = [(&once.facts, &then.facts), (&once.statements, &then.statements)];
    for (name, was, is) in both.iter().flat_map(|(a, b)| a.iter().map(|(n, was)| (n, *was, b[n]))) {
        match (was, is) {
            (a, b) if a == b => {}
            // it was there when the store was closed, for it is of the truth; and it is lost, for it is in no file
            (Said::Nothing, Said::Damaged) => {
                let value = truth.names().get(name).cloned();
                let there = matches!(&value, Some(ceg_store::sim::harness::Found::Value(b)) if b.len() >= 16
                    && left.0.values().any(|f| f.windows(b.len()).any(|w| w == &b[..])));
                if there {
                    return Some(format!("{name:?} is called damaged and its value is in a file"));
                }
                knows_more += 1;
            }
            (was, is) => return Some(format!("{name:?} was {was:?} and is {is:?}")),
        }
    }
    for (says, was, log) in [
        (then.opening.facts_lost, once.opening.facts_lost, "facts"),
        (then.opening.statements_lost, once.opening.statements_lost, "statements"),
    ] {
        if says && !was {
            return Some(format!("{log} are said to be lost, and at once they were not"));
        }
    }
    // Every line of the lists that is not the same is of a name that is known now
    let before: BTreeSet<&str> = once.lists.lines().collect();
    if knows_more == 0 && then.lists.lines().any(|l| !before.contains(l)) {
        return Some("another list, and no name more".to_owned());
    }
    let (a, b) = (once.opening.counts, then.opening.counts);
    if (b.facts < a.facts || b.statements < a.statements) && knows_more == 0 {
        return Some(format!("fewer losses counted, and no name more: {a:?}, {b:?}"));
    }
    // exactly that: one loss of facts more, its mark is that the log ends before what the index has seen, and in that very segment the lost end is
    // marked already. That no damage is left out and that what is read is the same was asked above.
    let more: Vec<_> = then.marks.iter().filter(|m| !once.marks.contains(m)).collect();
    if let (true, true, [(BEHIND, of)]) = (b.facts == a.facts + 1, b.statements == a.statements, &more[..]) {
        let gone = |m: &(u64, u64)| [END, SEGMENT].contains(&m.0) && m.1 == *of;
        if then.opening.facts_lost && once.opening.facts_lost && once.marks.iter().any(gone) && knows_more > 0 {
            return Some(ONE_END_TWICE.to_owned());
        }
    }
    if b.facts > a.facts || b.statements > a.statements {
        return Some(format!("more losses counted: {a:?}, {b:?}"));
    }
    None
}

/// So many power cuts, after so many of them it is the same, more and true, one end counted twice; and the first of each other kind.
#[derive(Default, Debug)]
struct Tally {
    cuts: u64,
    /// Of these, where the cut lost something.
    lost: u64,
    same: u64,
    more: u64,
    twice: u64,
    red: BTreeMap<String, (u64, String)>,
}

fn cut_everywhere(deletes_are_safe: bool) -> Tally {
    let full = std::env::var("FULL").is_ok();
    let files = SimFiles::new();
    let seed = 1 + std::env::var("SHIFT").map_or(0, |s| s.parse::<u64>().unwrap() * 1_000_003);
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    (0..2 * KINDS.len() + 6).for_each(|_| run.step().unwrap());
    let mut truth = run.truth.clone();
    drop(run);
    let files = SimFiles::from_disk(files.disk(), false);
    let (s, _) = open_on(&files, 1, Durability::BestEffort).unwrap();
    let older = files.disk().0["confirmed"].clone();
    for n in 0..5u8 {
        s.put(&[Put { statement: [n + 200; 32], row: [n + 200; 32], first_held: 1, bytes: &[n; 300] }]).unwrap();
        truth.voices.insert([n + 200; 32], ([n + 200; 32], Some(vec![n; 300])));
        s.change(&[Change { space: 1, key: &[b'c', n], value: Some(&[n + 100; 200]) }]).unwrap();
        truth.facts.insert((1, vec![b'c', n]), vec![n + 100; 200]);
    }
    s.close().unwrap();
    let closed = files.disk();
    assert!(closed.0.contains_key("closed"));
    let mut with_older = closed.clone();
    with_older.0.insert("confirmed".to_owned(), older);
    let mut no_reserve = with_older.clone();
    no_reserve.0.remove("reserve");
    let disks = [("closed", closed), ("an older word", with_older), ("an older word, no reserve", no_reserve)];

    let (mut t, mut more) = (Tally::default(), BTreeMap::<String, (u64, String)>::new());
    let ends = ["", "log-0 cut", "own-0 cut", "log-0 gone", "own-0 gone", "confirmed zeros"];
    for ((of, whole), hurt) in disks.iter().flat_map(|d| ends.map(|h| (d, h))) {
        let mut disk = whole.clone();
        if let Some((log, how)) = hurt.split_once(' ') {
            let name = disk.0.keys().rfind(|n| n.starts_with(log)).unwrap().clone();
            let b = Arc::make_mut(disk.0.get_mut(&name).unwrap());
            match how {
                "cut" => b.truncate(b.len() * 2 / 3),
                "zeros" => b.fill(0),
                _ => _ = disk.0.remove(&name),
            }
        }
        for (index, version, room) in
            [("kept", 1), ("kept", 2), ("gone", 1)].into_iter().flat_map(|(i, v)| [(i, v, true), (i, v, false)])
        {
            let disk = if index == "gone" { without_index(disk.clone()).disk() } else { disk.clone() };
            let place = format!("{of}, {hurt}, index {index}, rule {version}, room {room}");
            let once = see(&SimFiles::from_disk(disk.clone(), false), version, &truth, &place);
            let files = SimFiles::from_disk(disk, true);
            let files = if deletes_are_safe { files.deletes_are_safe() } else { files };
            if !room {
                files.set_free(Some(0));
            }
            let opened = open_on(&files, version, Durability::Synced);
            let record = files.record();
            drop(opened);
            for (after, variant) in (0..record.len()).flat_map(|a| (0..if full { 6 } else { 2 }).map(move |v| (a, v))) {
                let left = record.disk(after, variant, &mut seeded(after as u64));
                let at = format!("{place}, cut after {after} of {}, disk {variant}", record.len());
                let then = see(&SimFiles::from_disk(left.clone(), false), version, &truth, &at);
                t.cuts += 1;
                t.lost += u64::from(left != record.disk(after, 1, &mut ceg_store::sim::Rng(0)));
                if let Some(why) = silent(&then) {
                    t.red.entry(why).or_insert((0, at)).0 += 1;
                    continue;
                }
                let told = |s: &Seen| {
                    let mut damage: Vec<String> =
                        s.opening.damage.iter().map(|d| format!("{:?}{}{}", d.kind, d.file, d.at)).collect();
                    damage.sort();
                    (damage, s.opening.cut, s.opening.counts, s.opening.facts_lost, s.opening.statements_lost)
                };
                if told(&once) == told(&then) && once.content == then.content && once.lists == then.lists {
                    t.same += 1;
                    continue;
                }
                match wrong(&once, &then, &truth, &left) {
                    Some(why) if why == ONE_END_TWICE => t.twice += 1,
                    Some(why) => t.red.entry(why).or_insert((0, at)).0 += 1,
                    None => {
                        let names = |s: &Seen| {
                            s.facts.values().chain(s.statements.values()).filter(|s| **s == Said::Damaged).count()
                        };
                        let (a, b) = (&once.opening, &then.opening);
                        let what = format!(
                            "{} names more, facts_lost {} -> {}, losses of facts counted {} -> {}",
                            names(&then) - names(&once),
                            a.facts_lost,
                            b.facts_lost,
                            a.counts.facts,
                            b.counts.facts
                        );
                        more.entry(what).or_insert((0, at)).0 += 1;
                    }
                }
            }
        }
    }
    t.more = more.values().map(|m| m.0).sum();
    println!(
        "a deletion is safe: {deletes_are_safe}. {} power cuts, {} lost something: {} the same, {} told more and it is true, {} counted one lost end twice, {} wrong",
        t.cuts, t.lost, t.same, t.more, t.twice, t.red.values().map(|r| r.0).sum::<u64>()
    );
    more.iter().for_each(|(what, (n, first))| println!("{n:6} MORE {what} | first: {first}"));
    t.red.iter().for_each(|(what, (n, first))| println!("{n:6} RED {what} | first: {first}"));
    t
}

#[test]
fn where_a_deletion_is_safe_the_next_open_tells_the_same() {
    let t = cut_everywhere(true);
    assert!(t.cuts > 10_000 && t.lost > 3000 && t.same == t.cuts, "{t:?}");
}

#[test]
fn where_a_deletion_can_come_back_it_never_tells_less() {
    let t = cut_everywhere(false);
    assert!(t.cuts > 10_000 && t.lost > 3000 && t.red.is_empty(), "{t:?}");
    // Measured on 90f5ab74: with SHIFT 0 to 3 342 to 346 told more, and 24 times one end counted twice in each; with FULL 838 and 80.
    let (more, twice) = if std::env::var("FULL").is_ok() { (600, 100) } else { (250, 30) };
    assert!(t.more > more && t.twice <= twice, "{t:?}");
}
