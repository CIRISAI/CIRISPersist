//! An open is the same the second time. Whatever a disk went through, the second open shows what the first one
//! showed, cuts nothing off, and tells of the damage that still is there.
mod log_common;
use ceg_store::{
    files::{Durability, Files},
    log::{Change, Damage, Harm, Log, Settings, LOOSE, PIECES},
    types::{Id, Put},
    Error,
};
use log_common::*;
use std::{collections::BTreeMap, sync::Arc};

/// The tests' disk, and what it says of its syncs.
#[derive(Clone)]
struct Disk1(Mem, Durability);

impl Files for Disk1 {
    type File = <Mem as Files>::File;
    fn open(&self, name: &str, create: bool) -> ceg_store::Result<Option<Self::File>> {
        self.0.open(name, create)
    }
    fn delete(&self, name: &str) -> ceg_store::Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> ceg_store::Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> ceg_store::Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        self.1
    }
}

/// What an open shows: of each thing its bytes, or that it is erased, or damaged.
#[derive(Clone, Debug, PartialEq)]
enum Is {
    Whole(Vec<u8>),
    Erased,
    Damaged,
}

struct Shown {
    things: BTreeMap<String, Is>,
    damage: Vec<Damage>,
    cut: u64,
    index: Model,
}

fn look(files: &Disk1, m: Model) -> Result<Shown, Error> {
    look_as(files, m, SETTINGS)
}

fn look_as(files: &Disk1, mut m: Model, settings: Settings) -> Result<Shown, Error> {
    let (mut log, found) = Log::open(Arc::new(files.clone()), settings, m.covers)?;
    if !found.index_fits {
        m = Model::default();
    }
    let walked = log.walk(m.covers, &TestRule, &mut |c| {
        m.add(&c);
        Ok(())
    });
    let mut damage = match walked {
        // as the store does it: an index that cannot be brought up to date is made again
        Err(_) if m.covers != Default::default() => {
            m = Model::default();
            log.walk(m.covers, &TestRule, &mut |c| {
                m.add(&c);
                Ok(())
            })?
        }
        walked => walked?,
    };
    let loose: Vec<Vec<u8>> = m.facts.keys().filter(|k| k.0 == LOOSE).map(|k| k.1.clone()).collect();
    let some = !loose.is_empty();
    for key in loose {
        if let Ok(hash) = Id::try_from(&key[..]) {
            let c = log.remove_piece(&hash, &|s, k| m.fact(s, k))?;
            m.add(&c);
        }
    }
    if some {
        // what was overwritten just now is damaged no more
        let still = log.walk(Default::default(), &TestRule, &mut |_| Ok(()))?;
        damage.retain(|d| has(&still, d));
    }
    let mut things = BTreeMap::new();
    let mut say = |name: String, is| match is {
        Ok(is) => _ = things.insert(name, is),
        Err(Error::Damaged { .. }) => _ = things.insert(name, Is::Damaged),
        Err(e) => panic!("{name}: {e}"),
    };
    for (n, e) in &m.rows {
        say(format!("row {n}"), log.statement(e.at, &e.statement).map(|s| s.bytes.map_or(Is::Erased, Is::Whole)));
    }
    for ((space, key), at) in &m.facts {
        match Id::try_from(&key[..]) {
            Ok(hash) if *space == PIECES => {
                let piece = log.piece_len(*at, &hash).and_then(|len| log.read_piece(*at, &hash, 0, len as usize));
                say(format!("piece {hash:?}"), piece.map(Is::Whole));
            }
            _ => say(format!("fact {space} {key:?}"), log.fact(*at, *space, key).map(Is::Whole)),
        }
    }
    Ok(Shown { things, damage, cut: found.cut, index: m })
}

/// Whether this is told of too. What stands next to it depends on where the reading began.
fn has(told: &[Damage], d: &Damage) -> bool {
    let what = |d: &Damage| (d.kind, d.file.clone(), d.at, d.len, d.statement);
    told.iter().any(|t| what(t) == what(d))
}

/// These are mended by the open that tells of them: the next one has nothing to tell.
fn is_mended(d: &Damage) -> bool {
    ["tidying", "own-first", "confirmed"].contains(&&*d.file)
}

/// What is not there any more, and that nothing on the disk says, is told once, by the open that sees it: a chain
/// that was lost whole and is begun anew, and what only the index knew of.
fn is_told_once(d: &Damage, before: &Image, bare: &Option<Shown>, now: &Image, told: &[Damage]) -> bool {
    // a file that is no longer than a header and has none is no segment
    let is_empty = |f: &[u8]| {
        f.len() <= 1024 && [0, 512].iter().all(|at| f.get(*at..).is_none_or(|b| !b.starts_with(b"cegstor1")))
    };
    let nothing_there =
        before.get(&d.file).is_none_or(|f| d.at >= f.len() as u64 || d.kind == Harm::Segment && is_empty(f));
    let begun_anew = matches!(d.kind, Harm::BegunAnew | Harm::Note) && now.contains_key(&d.file);
    // the first segment of the own facts is lost, and nothing sound says where they begin: the next open says that
    let begins_later =
        d.file == "own-00000001" && (d.at, d.len) == (0, 0) && told.iter().any(|t| t.file == "own-first");
    begun_anew || begins_later || nothing_there && bare.as_ref().is_none_or(|b| !has(&b.damage, d))
}

fn twice(image: &Image, durability: Durability, index: &Model, what: &str) -> Option<bool> {
    let bare = look(&Disk1(Mem::from(image.clone()), durability), Model::default()).ok();
    let files = Disk1(Mem::from(image.clone()), durability);
    let why = |s: Result<Shown, Error>| s.err().map(|e| format!("{e:?}"));
    // with an index or with none, both open or both refuse, but where nothing but the index is left
    let left = image.iter().any(|(n, f)| match &n[..] {
        // where syncs are not kept, the notes of a first open may arrive alone
        // and it says nothing of the other log, if its own one is there
        "newest-log" | "newest-own" => {
            let own = if n == "newest-log" { "log-" } else { "own-0" };
            let begun = |f: &(&String, &Vec<u8>)| f.0.starts_with(own) && f.1.starts_with(b"cegstor1");
            noted(f) > u32::from(durability == Durability::BestEffort) && !image.iter().any(|f| begun(&f))
        }
        n if n.starts_with("log-") || n.starts_with("own-0") => f.len() > 1024,
        // the word of a log that is just begun says nothing either
        "confirmed" => {
            f.chunks(512).any(|w| w.starts_with(b"cegsures") && w.len() >= 32 && w[12..20] != [1, 0, 0, 0, 0, 4, 0, 0])
        }
        // what is in the reserve says nothing
        "reserve" => false,
        n => !n.starts_with("bytes") && !f.is_empty(),
    });
    let bare_why = bare.is_none().then(|| why(look(&Disk1(Mem::from(image.clone()), durability), Model::default())));
    // a new log's salt is another one: what cannot be read stays so
    let word = Settings { begin_lost_anew: true, salt: Some(0x77), ..SETTINGS };
    let mut refused = false;
    let first = match look(&files, index.clone()) {
        Ok(first) => {
            assert!(bare.is_some(), "{what}: with the index it opens, with none {bare_why:?}");
            first
        }
        Err(e) => {
            // a refusal says the same each time, until somebody says to go on
            let e = Some(format!("{e:?}"));
            assert_eq!(why(look(&files, index.clone())), e, "{what}: another answer the second time");
            if left || std::env::var("STRICT").is_ok() {
                assert_eq!(
                    bare_why,
                    Some(e.clone()),
                    "{what}: with none ({bare_why:?}) another answer than with the index ({e:?})"
                );
            }
            refused = true;
            let first = look_as(&files, index.clone(), word);
            let first = first.unwrap_or_else(|e| panic!("{what}: does not open with the word: {e}"));
            assert!(!first.damage.is_empty(), "{what}: begun anew and not told of: {e:?}");
            first
        }
    };
    let now = files.0.image();
    let whole = |s: &Shown| -> BTreeMap<String, Is> {
        s.things.iter().filter(|t| *t.1 != Is::Damaged).map(|t| (t.0.clone(), t.1.clone())).collect()
    };
    for m in [first.index.clone(), Model::default()] {
        all_can_go(&Disk1(Mem::from(files.0.image()), durability), m.clone(), what);
        goes_on(&Disk1(Mem::from(files.0.image()), durability), m, what);
    }
    let begun_at = index.covers;
    for keep in [true, false] {
        let index = if keep { first.index.clone() } else { Model::default() };
        let files = Disk1(Mem::from(files.0.image()), durability);
        let what = format!("{what}, second open, index kept {keep}");
        let second = look(&files, index).unwrap_or_else(|e| panic!("{what}: does not open: {e}"));
        let (a, mut b) = (whole(&first), whole(&second));
        if !keep {
            // an index can be older than a file that was put in the place of another: from nothing more is found
            b.retain(|name, _| first.things.get(name) != Some(&Is::Damaged));
        }
        if a != b {
            let gone: Vec<_> = a.iter().filter(|t| b.get(t.0) != Some(t.1)).map(|t| t.0).collect();
            let new: Vec<_> = b.iter().filter(|t| a.get(t.0) != Some(t.1)).map(|t| t.0).collect();
            panic!(
                "{what}: gone or other {gone:?}, new or other {new:?}; first told {:?}, second {:?} and cut {}",
                first.damage, second.damage, second.cut
            );
        }
        assert_eq!(second.cut, 0, "{what}: it cuts something off");
        // An open from nothing does the last commit once more: what an erasure had overwritten only half, and
        // was damaged for that, is whole then.
        let after = files.0.image();
        let place = |i: &Image, d: &Damage| {
            let f = i.get(&d.file).cloned().unwrap_or_default();
            f.into_iter().skip(d.at as usize).take(d.len as usize).collect::<Vec<u8>>()
        };
        if !keep {
            // from nothing the walk goes over all of the log
            // the files of a log that was begun anew are removed, and that is told by the open that did it
            let removed = |d: &Damage| refused && (d.at, d.len) == (0, 0) && !now.contains_key(&d.file);
            // The place of the index can lie in a hole: from there only the rest of it is seen, and from nothing all of it. So the first one
            // lies in one that is told now, in the same file.
            let in_a_hole = |d: &Damage| {
                let holds = |t: &&Damage| t.file == d.file && t.at < d.at && t.at + t.len >= d.at + d.len;
                d.kind == Harm::Hole
                    && d.at == u64::from(if d.file.starts_with("own") { begun_at.1.offset } else { begun_at.0.offset })
                    && second.damage.iter().filter(|t| t.kind == Harm::Hole).any(|t| holds(&t))
            };
            // a record that was overwritten only half is told of by the open that does it once more
            let mended = |d: &Damage| place(image, d) != place(&now, d) && place(&now, d).first() == Some(&0xCE);
            let missing: Vec<_> = first
                .damage
                .iter()
                .filter(|d| {
                    !is_mended(d)
                        && !removed(d)
                        && !mended(d)
                        && !has(&second.damage, d)
                        && !in_a_hole(d)
                        && !is_told_once(d, image, &bare, &now, &second.damage)
                        && place(&now, d) == place(&after, d)
                })
                .collect();
            assert!(missing.is_empty(), "{what}: told the first time only: {missing:?}; now {:?}", second.damage);
        }
    }
    (!refused).then_some(!first.damage.is_empty())
}

/// Which segment is the newest, by a note.
fn noted(f: &[u8]) -> u32 {
    let one = |at: usize| {
        let b = f.get(at..at + 20)?;
        let number = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        (crc32fast::hash(&b[..16]) == number(16)).then(|| number(12))
    };
    one(0).max(one(512)).unwrap_or(0)
}

/// When every row is erased and every fact deleted, no text is in any file of the logs, whatever was damaged.
fn all_can_go(files: &Disk1, m: Model, what: &str) {
    let what = format!("{what}, then all goes, from {:?}", m.covers);
    let mut s = open(files, SETTINGS, m).unwrap_or_else(|e| panic!("{what}: {e}")).0;
    let before = files.0.image();
    let (log, m) = &mut s;
    for row in m.rows.values().map(|e| e.row).collect::<std::collections::BTreeSet<_>>() {
        m.add(&log.erase(&row, &m.voices(&row), &TestRule).unwrap_or_else(|e| panic!("{what}: {e}")));
    }
    for (space, key) in m.facts.keys().filter(|k| k.0 < LOOSE).cloned().collect::<Vec<_>>() {
        let c = log.change(&[Change { space, key: &key, value: None }], &|s, k| m.fact(s, k));
        m.add(&c.unwrap_or_else(|e| panic!("{what}: {e}")));
    }
    let now = files.0.image();
    assert!(s.0.aside().iter().all(|a| now[&a.file] == before[&a.file]), "{what}: a file set aside has changed");
    for (name, f) in now {
        // the files of a lost log are set aside, and no erasure reaches them
        let aside = s.0.aside().iter().any(|a| a.file == name);
        if (name.starts_with("log-") || name.starts_with("own-")) && !aside {
            let text = tags(&f).next().map(String::from_utf8_lossy);
            assert!(text.is_none(), "{what}: {text:?} is left in {name}");
        }
    }
}

/// After the open every kind of change is taken, and a third open, from nothing, shows what was written.
fn goes_on(files: &Disk1, m: Model, what: &str) {
    let what = format!("{what}, then goes on from {:?}", m.covers);
    let mut s = open(files, SETTINGS, m).unwrap_or_else(|e| panic!("{what}: {e}")).0;
    let (log, m) = &mut s;
    let last = m.rows.keys().max().copied().unwrap_or(0);
    let text = |i: u8| [vec![0; 11], vec![i; 50]].concat();
    let (rows, keys): (Vec<Id>, Vec<_>) = (m.rows.values().map(|e| e.row).collect(), m.facts.keys().cloned().collect());
    for i in 1..=2u8 {
        let bytes = text(i);
        let put = Put { statement: [i; 32], row: [i; 32], first_held: 1, bytes: &bytes };
        let c = log.put(&[put], &TestRule).unwrap_or_else(|e| panic!("{what}: a put: {e}"));
        assert!(c.entries[0].number > last, "{what}: a number that was given: {} and {last}", c.entries[0].number);
        m.add(&c);
    }
    // each fact, and pieces
    for (space, key) in &keys {
        let done = match Id::try_from(&key[..]) {
            Ok(hash) if *space >= LOOSE => log.remove_piece(&hash, &|s, k| m.fact(s, k)),
            _ => log.change(&[Change { space: *space, key, value: Some(b"new") }], &|s, k| m.fact(s, k)),
        };
        m.add(&done.unwrap_or_else(|e| panic!("{what}: a change of {space} {key:?}: {e}")));
    }
    let c = log.change(&[Change { space: 7, key: b"new", value: Some(b"new") }], &|s, k| m.fact(s, k));
    m.add(&c.unwrap_or_else(|e| panic!("{what}: a new fact: {e}")));
    let piece = [5; 3000];
    let c = log.put_whole(&[9; 32], piece.len() as u64, &mut &piece[..], &|s, k| m.fact(s, k));
    m.add(&c.unwrap_or_else(|e| panic!("{what}: a piece: {e}")));
    // every second row that was there, and one of the new ones
    let gone: Vec<Id> = rows.into_iter().step_by(2).chain([[1; 32]]).collect();
    for row in &gone {
        let c = log.erase(row, &m.voices(row), &TestRule);
        m.add(&c.unwrap_or_else(|e| panic!("{what}: an erasure: {e}")));
    }
    drop(s);
    let (log, m) = open(files, SETTINGS, Model::default()).unwrap_or_else(|e| panic!("{what}: the third open: {e}")).0;
    let new = m.rows.values().find(|e| e.statement == [2; 32]).unwrap_or_else(|| panic!("{what}: the new row is gone"));
    assert_eq!(log.statement(new.at, &[2; 32]).unwrap().bytes, Some(text(2)), "{what}");
    for (space, key) in keys.iter().filter(|k| k.0 < LOOSE).chain([&(7, b"new".to_vec())]) {
        let at = m.fact(*space, key).unwrap().unwrap_or_else(|| panic!("{what}: a fact is gone"));
        assert_eq!(log.fact(at, *space, key).unwrap(), b"new", "{what}");
    }
    let at = m.fact(PIECES, &[9; 32]).unwrap().unwrap_or_else(|| panic!("{what}: the piece is gone"));
    assert_eq!(log.read_piece(at, &[9; 32], 0, 3000).unwrap(), piece, "{what}");
    for e in m.rows.values().filter(|e| gone.contains(&e.row)) {
        let read = log.statement(e.at, &e.statement);
        assert!(!matches!(read, Ok(s) if s.bytes.is_some()), "{what}: an erased row is served");
        assert!(m.erased.contains(&e.number), "{what}: an erasure is forgotten");
    }
}

/// Something that can happen to a file from outside, or on a disk that keeps no syncs.
fn hurt(image: &mut Image, rng: &mut Rng) -> String {
    let names: Vec<String> = image.keys().cloned().collect();
    // mostly the last segments: there an open cuts off and mends
    let ends: Vec<String> = ["log-", "own-0"]
        .iter()
        .filter_map(|p| names.iter().rfind(|n| n.starts_with(p) && !n.ends_with("-b")).cloned())
        .collect();
    let name =
        if rng.coin() && !ends.is_empty() { &ends[rng.below(ends.len())] } else { &names[rng.below(names.len())] };
    let f = image.get_mut(name).unwrap();
    let at = rng.below(f.len() + 1);
    let kind = rng.below(8);
    match kind {
        0 | 1 => {
            if let Some(b) = f.get_mut(at) {
                *b ^= 1 << rng.below(8);
            }
        }
        2 => f.truncate(at),
        // sectors that never arrived
        3 => f.iter_mut().skip(at / 512 * 512).take(512 * (1 + rng.below(3))).for_each(|b| *b = 0),
        4 => f.fill(0),
        5 => f.iter_mut().take(1024).for_each(|b| *b = 0),
        6 => f.iter_mut().skip(at).take(100).for_each(|b| *b = rng.next() as u8),
        _ => _ = image.remove(name),
    }
    format!("{name} at {at} kind {kind}")
}

/// Every disk a power cut leaves, and the same with one to three things that happened to it beside.
#[test]
fn an_open_is_the_same_the_second_time() {
    let want: u64 = std::env::var("CUTS").map_or(6_000, |c| c.parse().unwrap());
    let one: Option<u64> = std::env::var("ONE").ok().map(|n| n.parse().unwrap());
    let from: u64 = std::env::var("SEED").map_or(0, |n| n.parse().unwrap());
    let (mut tried, mut seed, mut told, mut refused) = (0, from, 0, 0);
    let mut wrong: BTreeMap<String, (u32, String)> = BTreeMap::new();
    while tried < want {
        seed += 1;
        let mut w = Work::new(Mem::default(), SETTINGS, seed);
        for _ in 0..60 {
            w.step().unwrap();
        }
        let (trace, mut disk, mut rng) = (w.files.trace(), Disk::default(), Rng(seed ^ 0x2));
        for n in 0..=trace.len() {
            if n > 0 {
                disk.run(&trace[n - 1]);
            }
            let k = w.marks.iter().rposition(|m| m.op <= n).unwrap();
            for variant in 0..4 {
                tried += 1;
                let mut image = disk.image([Cut::All, Cut::None, Cut::Torn, Cut::Torn][variant], &mut rng);
                let mut what = format!("no. {tried}, seed {seed}, after {n}, disk {variant}");
                if !image.is_empty() {
                    for _ in 0..rng.below(4) {
                        what += ", ";
                        what += &hurt(&mut image, &mut rng);
                        if image.is_empty() {
                            break;
                        }
                    }
                }
                let durability = if rng.coin() { Durability::Synced } else { Durability::BestEffort };
                let index = if rng.coin() { Model::default() } else { w.marks[k].model.clone() };
                if one.is_some_and(|o| o != tried) {
                    continue;
                }
                let what = format!("{what}, {durability:?}, index {:?}", index.covers);
                let done = std::panic::catch_unwind(|| twice(&image, durability, &index, &what));
                match done {
                    Ok(Some(t)) => told += u32::from(t),
                    Ok(None) => refused += 1,
                    Err(e) => {
                        let e = e.downcast_ref::<String>().cloned().unwrap_or_default();
                        let kind =
                            e.split("index kept").nth(1).unwrap_or(&e).split(['[', '{']).next().unwrap().to_owned();
                        let it = wrong.entry(kind).or_insert((0, e));
                        it.0 += 1;
                    }
                }
            }
        }
    }
    println!("{tried} disks, {told} with damage told, {refused} do not open");
    for (kind, (n, first)) in &wrong {
        println!("WRONG {n} times:{kind}\n   {first}");
    }
    assert!(wrong.is_empty());
    assert!(one.is_some() || told > tried as u32 / 4);
}

/// Many files in a row are lost, in the middle of a log or at its end, and maybe the note of how far it goes. With the
/// note each of them is told of, also without the index, and no number is given again.
#[test]
fn many_segments_lost_in_a_row() {
    let small = Settings { statements: 1800, facts: 1300, ..SETTINGS };
    let want: u64 = std::env::var("CUTS").map_or(600, |c| c.parse().unwrap());
    let (mut tried, mut seed, mut long) = (0, 0, 0);
    while tried < want {
        seed += 1;
        let mut w = Work::new(Mem::default(), small, seed);
        for _ in 0..90 {
            w.step().unwrap();
        }
        let (whole, m) = (w.files.image(), w.marks.last().unwrap().model.clone());
        let mut rng = Rng(seed);
        for _ in 0..12 {
            tried += 1;
            let log = ["log-", "own-0"][rng.below(2)];
            let mut numbers: Vec<u32> = whole
                .iter()
                .filter(|f| f.0.starts_with(log) && f.1.len() >= 1024)
                .map(|f| f.0[4..12].parse().unwrap())
                .collect();
            numbers.dedup();
            // never all of them: that is another test
            let n = 1 + rng.below((numbers.len() - 1).clamp(1, 20));
            let from = if rng.coin() { numbers.len() - n } else { rng.below(numbers.len() - n + 1) };
            let lost = &numbers[from..from + n];
            if n == numbers.len() {
                continue;
            }
            long += u32::from(n >= 8);
            let mut image = whole.clone();
            image.retain(|name, _| !lost.iter().any(|n| name.starts_with(&format!("{}{n:08}", &log[..4]))));
            let note = rng.below(4) > 0;
            if !note {
                image.remove(if log == "log-" { "newest-log" } else { "newest-own" }).unwrap();
            }
            let index = if rng.coin() { m.clone() } else { Model::default() };
            let what = format!("no. {tried}, seed {seed}, {log} {lost:?} of {numbers:?} lost, note {note}");
            if note {
                let files = Disk1(Mem::from(image.clone()), Durability::Synced);
                let ((mut log_, _), damage) = open(&files, SETTINGS, Model::default()).unwrap();
                // where `own-first` is not there yet, the first ones that are lost look as if they were given up
                let begin = numbers[0] == 1 && log != "log-" && lost[0] == 1;
                for n in lost.iter().filter(|_| !begin) {
                    let name = format!("{}{n:08}", &log[..4]);
                    assert!(
                        damage.iter().any(|d| d.file.starts_with(&name)),
                        "{what}: {name} is not told of: {damage:?}"
                    );
                }
                assert!(!damage.is_empty(), "{what}");
                let put = Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &[0; 40] };
                let number = log_.put(&[put], &TestRule).unwrap().entries[0].number;
                assert!(m.rows.keys().all(|n| *n < number), "{what}: {number} was given before");
                twice(&image, Durability::Synced, &index, &what);
            } else if n < 8 {
                twice(&image, Durability::Synced, &index, &what);
            }
        }
    }
    println!("{tried} disks, {long} with 8 or more in a row");
    assert!(long > tried as u32 / 20);
}
