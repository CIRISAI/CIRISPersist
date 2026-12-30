//! The index in redb says what the model says, after every one of many random steps.
#![cfg(feature = "redb")]
mod index_common;
use ceg_store::index::{Commit, Index, MemoryIndex, RedbIndex};
use index_common::*;

const IDS: u64 = 40;

/// `steps` random steps on both, with the reads compared after each. How often it did each kind.
fn compare<F: ceg_store::files::Files + Clone>(files: F, seed: u64, steps: u64, cache: usize) -> [u32; 6] {
    let mut m = Maker::new(seed, IDS);
    let mut real = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
    let mut model = MemoryIndex::new();
    let mut count = [0; 6];
    for step in 0..steps {
        let kind = match m.rng.to(400) {
            0 if m.last > 300 => 0,
            1..=4 => 1,
            5..=60 => 2,
            61..=100 => 3,
            101..=105 => 4,
            _ => 5,
        };
        count[kind] += 1;
        match kind {
            0 => {
                let version = m.rng.next();
                real.reset(version).unwrap();
                model.reset(version).unwrap();
                m.empty();
            }
            1 => {
                // closed and opened: nothing is lost by it, flushed or not
                let want = everything(&model, IDS).unwrap();
                same(&everything(&real, IDS).unwrap(), &want, format!("step {step}"));
                drop(real);
                real = RedbIndex::open_with_cache(files.clone(), cache).unwrap();
                same(&everything(&real, IDS).unwrap(), &want, format!("reopened, {step}"));
                #[cfg(feature = "check")]
                assert_eq!(lines(&real).unwrap(), lines(&model).unwrap(), "every entry, reopened, {step}");
            }
            2 => real.flush().unwrap(),
            3 => {
                // one or several in one commit, and none of them if one number is not there
                let of = |m: &mut Maker| (m.rng.to(m.last + 2), m.rng.to(4), vec![7; m.rng.to(300) as usize]);
                let proofs: Vec<_> = (0..[0, 1, 1, 2, 5][m.rng.to(5) as usize]).map(|_| of(&mut m)).collect();
                let proofs: Vec<_> = proofs.iter().map(|p| (p.0, p.1, &p.2[..])).collect();
                let (a, b) = (real.set_proofs(&proofs), model.set_proofs(&proofs));
                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                assert_eq!(a.is_ok(), proofs.iter().all(|p| m.has(p.0)));
            }
            4 => {
                // refused whole, and the index goes on
                let before = m.clone();
                let (mut bad, mut e) = (m.commit(), m.entry());
                e.number = before.last.max(bad.entries.last().map_or(0, |e| e.number)) - m.rng.to(2).min(before.last);
                bad.entries.push(e);
                m = Maker::asking(m.rng.next(), &before);
                assert!(matches!(real.add(&bad), Err(ceg_store::Error::Invalid(_))));
                assert!(matches!(model.add(&bad), Err(ceg_store::Error::Invalid(_))));
            }
            _ => {
                let commit = m.commit();
                real.add(&commit).unwrap();
                model.add(&commit).unwrap();
            }
        }
        // the same questions to both
        let mut ask = Maker::asking(m.rng.next(), &m);
        let a = some_reads(&real, &mut ask.clone()).unwrap();
        let b = some_reads(&model, &mut ask).unwrap();
        same(&a, &b, format!("seed {seed}, step {step}"));
    }
    same(&everything(&real, IDS).unwrap(), &everything(&model, IDS).unwrap(), "at the end");
    #[cfg(feature = "check")]
    assert_eq!(lines(&real).unwrap(), lines(&model).unwrap(), "every entry, those of erased statements too");
    println!("seed {seed}: resets, reopened, flushes, proofs, refused, commits: {count:?}");
    assert!(steps < 5000 || count.iter().all(|c| *c > 5));
    count
}

/// `STEPS` in all, in four threads. 100,000 are asked of it once for each change of the index; the 40,000 of a plain
/// run are fewer of each kind of step and none of them left out: some 370 opens and 50 resets are in them.
#[test]
fn says_what_the_model_says() {
    let steps = env("STEPS", 40_000) / 4;
    std::thread::scope(|s| {
        for seed in 0..4 {
            // a cache of nothing sends every page through the file layer
            s.spawn(move || _ = compare(MemFiles::default(), seed, steps, if seed % 2 == 0 { 0 } else { 8 << 20 }));
        }
    });
}

#[test]
fn says_it_over_the_systems_files_too() {
    let files = StdFiles::new("model");
    let count = compare(files.clone(), 77, 1000, 8 << 20);
    assert!(count[1] > 4 && count[2] > 4, "opened and flushed on real files");
    std::fs::remove_dir_all(files.dir).unwrap();
}

/// The points of the two versions' common rules, by hand, so that both cannot be wrong alike.
#[test]
fn does_what_it_promises() {
    promises(&mut MemoryIndex::new());
    promises(&mut RedbIndex::open(MemFiles::default()).unwrap());
}

/// A flush with nothing new behind it writes nothing and syncs nothing: a store that is idle leaves the disk alone.
#[test]
fn a_flush_with_nothing_new_is_none() {
    let files = ceg_store::sim::SimFiles::new();
    let mut i = RedbIndex::open(files.clone()).unwrap();
    let mut m = Maker::new(6, 50);
    for _ in 0..3 {
        i.add(&m.commit()).unwrap();
        i.flush().unwrap();
        let before = files.operations();
        i.flush().unwrap();
        i.flush().unwrap();
        assert_eq!(files.operations(), before);
    }
}

fn promises(i: &mut dyn Index) {
    use ceg_store::{
        index::Walk,
        types::{At, Entry, Position, Reading},
    };
    let at = |offset| At { segment: 1, offset, len: 10 };
    let entry = |number, statement: u8, row: u8, names: &[u8], room| Entry {
        number,
        statement: [statement; 32],
        row: [row; 32],
        first_held: 5,
        at: at(u32::from(statement)),
        reading: Reading {
            names: names.iter().map(|n| [*n; 32]).collect(),
            keys: vec![[1; 16], [1; 16]],
            by_row: vec![[2; 16], [2; 16], [row; 16]],
            room: Some(([9; 16], room)),
        },
    };
    fn numbers(walk: impl FnOnce(&mut dyn FnMut(ceg_store::types::Held) -> Walk) -> ceg_store::Result<()>) -> Vec<u64> {
        let mut v = vec![];
        walk(&mut |h| {
            v.push(h.number);
            Walk::On
        })
        .unwrap();
        v
    }
    assert_eq!(i.covers(), (Position::default(), Position::default(), 0));
    i.add(&Commit {
        // 1 names a row that is missing, one that comes later in the same commit, and itself
        entries: vec![
            entry(1, 1, 10, &[50, 11, 10, 50], 3),
            entry(2, 2, 11, &[10], 1),
            // 3 is missing
            entry(4, 1, 10, &[], 3),
            entry(5, 11, 12, &[50], 2),
        ],
        covers: Position { segment: 1, offset: 40 },
        ..Commit::default()
    })
    .unwrap();
    assert_eq!(i.covers().0, Position { segment: 1, offset: 40 });
    assert_eq!(numbers(|f| i.feed(1, f)), [2, 4, 5]);
    assert_eq!(numbers(|f| i.voices(&[10; 32], f)), [1, 4]);
    assert_eq!(numbers(|f| i.namers(&[50; 32], f)), [5, 1], "newest first, and once");
    assert_eq!(numbers(|f| i.under(&[1; 16], f)), [5, 4, 2, 1]);
    assert_eq!(numbers(|f| i.room(&[9; 16], &[3, 1, 3], f)), [1, 2, 4], "in order of arrival, and once");
    assert_eq!(numbers(|f| i.waiting(&[50; 32], f)), [1, 5]);
    assert_eq!(numbers(|f| i.waiting(&[11; 32], f)), [0; 0]);
    assert_eq!(numbers(|f| i.waiting(&[10; 32], f)), [0; 0]);
    assert_eq!(i.statement(&[1; 32]).unwrap().unwrap().number, 1, "the first of two");

    i.set_proof(1, 7, b"proof").unwrap();
    i.set_proof(2, 7, b"proof").unwrap();
    i.add(&Commit {
        entries: vec![entry(8, 5, 50, &[], 3)],
        erased: vec![[10; 32], [99; 32]],
        // 2 is there already, and there is no 3, no 6 and no 99
        moved: vec![(4, at(77)), (2, at(2)), (3, at(70)), (8, at(78)), (6, at(71)), (99, at(72))],
        ..Commit::default()
    })
    .unwrap();
    i.set_proof(4, 7, b"proof").unwrap();
    for n in [0, 3, 9] {
        assert!(matches!(i.set_proof(n, 7, b"proof"), Err(ceg_store::Error::Invalid(_))));
    }
    assert_eq!(numbers(|f| i.waiting(&[50; 32], f)), [0; 0], "it came");
    assert_eq!(numbers(|f| i.namers(&[50; 32], f)), [5, 1], "and is named still");
    assert_eq!([1, 2, 4].map(|n| i.proof(n).unwrap().is_some()), [false, true, false], "erased rows have none");
    assert_eq!(i.proof(2).unwrap().unwrap(), (7, b"proof".to_vec()));
    i.add(&Commit { entries: vec![entry(9, 6, 10, &[99], 3)], ..Commit::default() }).unwrap();
    // one voice of a row that has another, one twice, and numbers there are not
    i.set_proof(8, 7, b"proof").unwrap();
    i.set_proof(9, 7, b"proof").unwrap();
    i.add(&Commit { erased_voices: vec![2, 8, 8, 3, 99], ..Commit::default() }).unwrap();
    assert_eq!([2, 8, 9].map(|n| i.proof(n).unwrap().is_some()), [false, false, true]);
    i.set_proof(8, 7, b"again").unwrap();
    assert!(i.proof(8).unwrap().is_none());
    assert_eq!(i.statement(&[5; 32]).unwrap().map(|h| (h.number, h.erased)), Some((8, true)));
    // 9 came after its row was erased; now it goes alone and one that comes later stays
    i.add(&Commit { entries: vec![entry(10, 6, 10, &[], 6)], erased_voices: vec![9], ..Commit::default() }).unwrap();
    let mut voices = vec![];
    i.voices(&[10; 32], &mut |h| {
        voices.push((h.number, h.erased));
        Walk::On
    })
    .unwrap();
    assert_eq!(voices, [(1, true), (4, true), (9, true), (10, false)], "its row is found by the others");

    // a number that does not rise, from the last commit or in this one: nothing of it is applied
    for bad in [vec![entry(9, 7, 60, &[], 3)], vec![entry(12, 7, 60, &[], 3), entry(11, 8, 60, &[], 3)]] {
        assert!(matches!(i.add(&Commit { entries: bad, ..Commit::default() }), Err(ceg_store::Error::Invalid(_))));
        assert_eq!(numbers(|f| i.voices(&[60; 32], f)), [0; 0]);
    }
    let mut said = vec![];
    i.feed(0, &mut |h| {
        said.push((h.erased, h.at.offset));
        Walk::On
    })
    .unwrap();
    assert_eq!(said, [(true, 1), (true, 2), (true, 77), (false, 11), (true, 78), (true, 6), (false, 6)]);
    assert_eq!(numbers(|f| i.room(&[9; 16], &[3], f)), [1, 4, 8, 9], "erased rows keep their places");
    assert_eq!(numbers(|f| i.waiting(&[99; 32], f)), [9], "erasing what is not held does not hold it");

    lists_in_order(i);

    // numbers of every length stay in order, in every list, up to the last there is
    let mut large: Vec<u64> = (1..8).flat_map(|bytes| [(1 << (8 * bytes)) - 1, 1 << (8 * bytes)]).collect();
    large.extend([u64::MAX - 1, u64::MAX]);
    let entries = large.iter().map(|n| entry(*n, 200, 70, &[98], 7)).collect();
    i.add(&Commit { entries, ..Commit::default() }).unwrap();
    assert_eq!(numbers(|f| i.feed(18, f)), large);
    assert_eq!(numbers(|f| i.feed(u64::MAX - 1, f)), [u64::MAX]);
    assert_eq!(numbers(|f| i.voices(&[70; 32], f)), large);
    assert_eq!(numbers(|f| i.waiting(&[98; 32], f)), large);
    assert_eq!(numbers(|f| i.room(&[9; 16], &[7], f)), large);
    i.set_proof(u64::MAX, 1, b"last").unwrap();
    assert_eq!(i.proof(u64::MAX).unwrap().unwrap().1, b"last");
    i.add(&Commit { erased: vec![[70; 32]], moved: vec![(1 << 32, at(5))], ..Commit::default() }).unwrap();
    assert!(i.proof(u64::MAX).unwrap().is_none());
    let mut told = vec![];
    i.voices(&[70; 32], &mut |h| {
        told.push((h.erased, h.at.offset == 5));
        Walk::On
    })
    .unwrap();
    assert!(told.iter().all(|t| t.0) && told.iter().filter(|t| t.1).count() == 1);
    let newest: Vec<u64> = large.iter().rev().copied().collect();
    assert_eq!(numbers(|f| i.namers(&[98; 32], f)), newest);
    assert_eq!(numbers(|f| i.under(&[1; 16], f))[..large.len()], newest);
}

/// The reads of a page: rows under keys in order of their id, statements in order of hash, the newest, and proofs
/// by their rules. The rows here: 10 has voices 1, 4, 9 (erased) and 10; 12 has 5; 11 and 50 are erased.
fn lists_in_order(i: &mut dyn Index) {
    use ceg_store::{
        index::Walk,
        types::{Entry, Id, Reading},
    };
    type Ids<'a> = &'a mut dyn FnMut(&Id) -> Walk;
    fn first(limit: usize, walk: impl FnOnce(Ids) -> ceg_store::Result<()>) -> Vec<u8> {
        let mut v = vec![];
        walk(&mut |id| {
            v.push(id[0]);
            [Walk::Stop, Walk::On][usize::from(v.len() < limit)]
        })
        .unwrap();
        v
    }
    let (all, both) = (usize::MAX, [[2; 16], [10; 16]]);
    assert_eq!(first(all, |f| i.rows_under(&both, None, f)), [10, 12], "each once, and none that is erased");
    assert_eq!(first(all, |f| i.rows_under(&[[50; 16]], None, f)), [0; 0]);
    assert_eq!(first(all, |f| i.rows_under(&[], None, f)), [0; 0]);
    assert_eq!(first(1, |f| i.rows_under(&both, Some(&[9; 32]), f)), [10]);
    assert_eq!(first(all, |f| i.rows_under(&both, Some(&[10; 32]), f)), [12], "after, not from");

    // 6 was erased as 9 and is there again as 10; 1, 2 and 5 are erased
    assert_eq!(first(all, |f| i.statements_from(&[0; 32], f)), [6, 11]);
    assert_eq!(first(all, |f| i.statements_from(&[11; 32], f)), [11], "from, not after");
    assert_eq!(first(1, |f| i.statements_from(&[0; 32], f)), [6]);
    assert_eq!(i.newest().unwrap().unwrap().number, 10);

    // rows whose ids begin alike and arrive in no order: only the whole id says which is first
    let alike = |last: u8| {
        let mut id = [77; 32];
        (id[0], id[31]) = (last, last);
        id[1..8].fill(77);
        id
    };
    let same_begin = |last: u8| {
        let mut id = [78; 32];
        id[31] = last;
        id
    };
    let entry = |number, row| Entry {
        number,
        statement: [number as u8; 32],
        row,
        first_held: 0,
        at: ceg_store::types::At { segment: 1, offset: 0, len: 0 },
        reading: Reading { by_row: vec![[3 + (number % 2) as u8; 16]], ..Reading::default() },
    };
    let rows =
        [same_begin(9), alike(200), same_begin(3), same_begin(0xFF), same_begin(3), alike(1), [0xFF; 32], [0; 32]];
    let entries = (11..).zip(rows).map(|(n, row)| entry(n, row)).collect();
    i.add(&Commit { entries, erased_voices: vec![13], ..Commit::default() }).unwrap();
    let mut sorted = rows.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let keys = [[3; 16], [4; 16]];
    // in pages of every size, each from where the last one ended
    for size in 1..=8 {
        let (mut got, mut after) = (vec![], None);
        loop {
            let mut page = vec![];
            i.rows_under(&keys, after.as_ref(), &mut |r| {
                page.push(*r);
                [Walk::Stop, Walk::On][usize::from(page.len() < size)]
            })
            .unwrap();
            let Some(last) = page.last() else { break };
            after = Some(*last);
            got.extend(page);
        }
        assert_eq!(got, sorted, "pages of {size}");
    }

    let proofs: [(u64, u64, &[u8]); 4] = [(5, 1, b"a"), (10, 2, b"b"), (11, 1, b"c"), (9, 1, b"of an erased one")];
    i.set_proofs(&proofs).unwrap();
    assert!(i.set_proofs(&[(12, 1, b"d"), (999, 1, b"e")]).is_err() && i.proof(12).unwrap().is_none(), "all or none");
    let under = |rules, after| {
        let mut v = vec![];
        i.proofs_under(rules, after, &mut |h| {
            v.push(h.number);
            Walk::On
        })
        .unwrap();
        v
    };
    assert_eq!([under(1, 0), under(1, 5), under(2, 0), under(3, 0)], [vec![5, 11], vec![11], vec![10], vec![]]);
    assert_eq!(under(1, u64::MAX), [0; 0]);
}

/// A walk over whole tables, by hand: every entry, also those of erased statements, and nothing else.
#[test]
#[cfg(all(feature = "redb", feature = "check"))]
fn whole_tables() {
    use ceg_store::{
        index::{Fact, Line, Table},
        types::{At, Entry, Reading},
    };
    let at = At { segment: 1, offset: 2, len: 3 };
    let entry =
        |number, row, reading| Entry { number, statement: [row; 32], row: [row; 32], first_held: 0, at, reading };
    // 300 is behind 7 in number and in the file, though its first byte is less
    let reading = Reading {
        names: vec![[9; 32], [7; 32]],
        keys: vec![[2; 16], [1; 16]],
        by_row: vec![[3; 16]],
        room: Some(([4; 16], 0x0102)),
    };
    let commit = Commit {
        entries: vec![entry(7, 7, reading.clone()), entry(300, 8, reading)],
        erased: vec![[8; 32]],
        facts: vec![Fact::Put(5, b"k".to_vec(), at), Fact::Put(5, vec![], at), Fact::Put(1, vec![0xFF], at)],
        ..Commit::default()
    };
    let both = |k| [(k, 7), (k, 300)];
    let want = [
        vec![Line::Voice([7; 32], 7), Line::Voice([8; 32], 300)],
        vec![Line::Statement([7; 32], 7), Line::Statement([8; 32], 300)],
        both([7; 32]).into_iter().chain(both([9; 32])).map(|(k, n)| Line::Name(k, n)).collect(),
        both([1; 32]).into_iter().chain(both([2; 32])).map(|(k, n)| Line::Key([k[0]; 16], n)).collect(),
        vec![Line::ByRow([3; 16], 0x0707_0707_0707_0707, 7), Line::ByRow([3; 16], 0x0808_0808_0808_0808, 300)],
        both([4; 32]).map(|(k, n)| Line::Room([k[0]; 16], 0x0102, n)).to_vec(),
        // 7 names itself, and 300 comes when 7 is there
        both([9; 32]).map(|(k, n)| Line::Waiting(k, n)).to_vec(),
        vec![Line::Proof(7, 6, b"proof".to_vec())],
        vec![Line::Fact(1, vec![0xFF], at), Line::Fact(5, vec![], at), Line::Fact(5, b"k".to_vec(), at)],
    ];
    let mut real = RedbIndex::open(MemFiles::default()).unwrap();
    let mut model = MemoryIndex::new();
    for i in [&mut real as &mut dyn Index, &mut model] {
        i.add(&commit).unwrap();
        i.set_proof(7, 6, b"proof").unwrap();
        for (table, want) in Table::ALL.into_iter().zip(&want) {
            let mut got = vec![];
            i.lines(table, &mut |line| {
                got.push(line);
                ceg_store::index::Walk::On
            })
            .unwrap();
            assert_eq!(got, *want, "{table:?}");
        }
    }
}

/// An index whose file says another format is not read: a new one begins in its place.
#[test]
#[cfg(feature = "redb")]
fn another_format_is_thrown_away() {
    let files = MemFiles::default();
    let mut m = Maker::new(5, IDS);
    let mut i = RedbIndex::open(files.clone()).unwrap();
    for _ in 0..10 {
        i.add(&m.commit()).unwrap();
    }
    let said = everything(&i, IDS).unwrap();
    drop(i);
    let now = files.disk().files["index"].clone();
    // the format is the last byte of the magic number, at the beginning of both heads, and the checksum is right
    let with = |format: u8| {
        let mut b = now.clone();
        for head in [0, 4096] {
            let h = &mut b[head..head + 512];
            h[7] = format;
            let mut sum = crc32fast::Hasher::new();
            sum.update(&h[..24]);
            sum.update(&h[28..]);
            h[24..28].copy_from_slice(&sum.finalize().to_le_bytes());
        }
        MemFiles::with([("index".to_string(), b)].into())
    };
    let format = now[7];
    assert_eq!(format, ceg_store::index::FORMAT);
    same(&everything(&RedbIndex::open(with(format)).unwrap(), IDS).unwrap(), &said, "this format");
    let nothing = everything(&MemoryIndex::new(), IDS).unwrap();
    for other in [format - 1, format + 1] {
        let files = with(other);
        let mut i = RedbIndex::open(files.clone()).unwrap();
        same(&everything(&i, IDS).unwrap(), &nothing, format!("format {other}"));
        m.empty();
        i.add(&m.commit()).unwrap();
        let after = everything(&i, IDS).unwrap();
        drop(i);
        same(&everything(&RedbIndex::open(files).unwrap(), IDS).unwrap(), &after, "made again");
    }
}
