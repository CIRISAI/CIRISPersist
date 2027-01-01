//! What is left after a power cut.
//!
//! `trace.c` records every write, truncate, rename, delete and sync a store makes, in order, and each
//! confirmation the workload gives. This replays the record and cuts the power after every single operation.
//! A sync makes the earlier writes of its file safe. Every later write may be there, missing, or torn: only its
//! first part arrived, or any of its 512-byte sectors by itself. From each such disk the store is opened again and every row is read.
//!
//! Not modelled: a file whose folder entry was never synced, and a drive that lies about a sync.
use crate::{files, id_of, open, row, text_left, Rng, Row, Store};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

/// Rows erased by the workload, and after how many rows.
const ERASED: [(u64, u64); 4] = [(3, 20), (12, 45), (25, 45), (47, 60)];
const ROWS: u64 = 60;
/// These ten are one commit: after a power cut all of them are there or none.
const TOGETHER: std::ops::Range<u64> = 20..30;

/// Tell the recorder what is confirmed: rows, and erasures.
fn confirm(rows: u64, erased: u64) {
    // SAFETY: `trace_confirm` is the recorder's, with this signature; without the recorder it is not there
    unsafe {
        let f = libc::dlsym(libc::RTLD_DEFAULT, c"trace_confirm".as_ptr());
        if !f.is_null() {
            std::mem::transmute::<*mut libc::c_void, extern "C" fn(u64)>(f)(rows | erased << 32);
        }
    }
}

/// Sixty rows: one by one, ten in one commit, four erasures, a close and an open; and no orderly end.
pub fn workload(kind: &str, d: &Path) {
    fs::create_dir_all(d).unwrap();
    let mut s = open(kind, d);
    let (mut n, mut erased) = (0, 0);
    while n < ROWS {
        let step = if n == TOGETHER.start { TOGETHER.end - n } else { 1 };
        s.put(&(n..n + step).map(row).collect::<Vec<Row>>());
        n += step;
        confirm(n, erased);
        for (r, _) in ERASED.iter().filter(|e| e.1 == n) {
            s.erase(&id_of(*r));
            erased += 1;
            confirm(n, erased);
        }
        if n == 45 {
            s.close();
            s = open(kind, d);
        }
    }
    std::process::exit(0)
}

enum Op {
    Write(u64, Vec<u8>),
    Cut(u64),
}

#[derive(Default)]
struct File {
    /// What a power cut cannot take. None: there is no such file.
    safe: Option<Vec<u8>>,
    pending: Vec<Op>,
    synced: bool,
}

/// Apply one operation; with `torn`, only a write's first part, or only some of its sectors.
fn apply(img: &mut Vec<u8>, op: &Op, torn: Option<&mut Rng>) {
    let (from, bytes) = match op {
        Op::Cut(len) => return img.resize(*len as usize, 0),
        Op::Write(at, b) => (*at as usize, b),
    };
    let to = from + bytes.len();
    if img.len() < to {
        img.resize(to, 0);
    }
    let Some(r) = torn else { return img[from..to].copy_from_slice(bytes) };
    let stops = (r.next() % 2 == 0).then(|| from + (r.next() % bytes.len() as u64) as usize / 512 * 512);
    let mut p = from;
    while p < to {
        let q = ((p / 512 + 1) * 512).min(to);
        if stops.map_or_else(|| r.next() % 2 == 0, |s| q <= s) {
            img[p..q].copy_from_slice(&bytes[p - from..q - from]);
        }
        p = q;
    }
}

#[derive(Default)]
struct Tally {
    cuts: u64,
    does_not_open: u64,
    /// Rows confirmed at the last power cut that left a store that does not open.
    does_not_open_with: u64,
    wrong_bytes: u64,
    missing_before_a_later_one: u64,
    half_a_commit: u64,
    index_wrong: u64,
    takes_no_new_row: u64,
    confirmed_lost: u64,
    most_lost: u64,
    erased_row_readable: u64,
    erased_text_in_a_file: u64,
}

pub fn powercut(kind: &str, trace: &Path, variants: u64) {
    let t = fs::read(trace).unwrap();
    let loud = std::env::var("LOUD").is_ok();
    std::panic::set_hook(Box::new(move |i| {
        if loud {
            eprintln!("{i}")
        }
    }));
    let dir = Path::new("/dev/shm").join(format!("powercut-{}", std::process::id()));
    let (mut disk, mut folders): (BTreeMap<String, File>, Vec<String>) = Default::default();
    let mut names: Vec<String> = vec![];
    let (mut rows, mut erased, mut ops) = (0, 0, 0);
    let (mut y, mut first, mut rng) = (Tally::default(), String::new(), Rng(42));
    let mut p = 0;
    while p < t.len() {
        let num = |i: usize, n: usize| (0..n).fold(0u64, |a, k| a | u64::from(t[p + i + k]) << (8 * k));
        let (op, file, off, len) = (t[p], num(1, 4) as usize, num(5, 8), num(13, 8));
        p += 21;
        let data = if matches!(op, b'w' | b'n' | b'm') { &t[p..p + len as usize] } else { &[] };
        p += data.len();
        match op {
            b'n' => names.push(String::from_utf8(data.to_vec()).unwrap()),
            b'm' => folders.push(String::from_utf8(data.to_vec()).unwrap()),
            b'c' => (rows, erased) = (off & 0xffff_ffff, off >> 32),
            b'r' => {
                let moved = disk.remove(&names[file]).unwrap_or_default();
                disk.insert(names[off as usize].clone(), moved);
            }
            b'd' => drop(disk.remove(&names[file])),
            _ => {
                let f = disk.entry(names[file].clone()).or_default();
                f.safe.get_or_insert_default();
                match op {
                    b'w' => f.pending.push(Op::Write(off, data.to_vec())),
                    b't' => f.pending.push(Op::Cut(len)),
                    b's' => {
                        let img = f.safe.as_mut().unwrap();
                        f.pending.drain(..).for_each(|o| apply(img, &o, None));
                        f.synced = true;
                    }
                    _ => panic!("an unknown record"),
                }
            }
        }
        if matches!(op, b'n' | b'm' | b'c') {
            continue;
        }
        ops += 1;
        for v in 0..variants {
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            folders.iter().for_each(|f| fs::create_dir_all(dir.join(f.trim_start_matches('/'))).unwrap());
            // SQLite's -shm is shared memory, made new at open
            for (name, f) in disk.iter().filter(|(n, _)| !n.ends_with("-shm")) {
                let Some(safe) = &f.safe else { continue };
                if v == 0 && !f.synced {
                    continue;
                }
                let mut img = safe.clone();
                for o in &f.pending {
                    // the first disk has nothing unsynced, the second all of it, the others a mix
                    match (v, rng.next() % 4) {
                        (0, _) => {}
                        (1, _) | (_, 0 | 1) => apply(&mut img, o, None),
                        (_, 2) => apply(&mut img, o, Some(&mut rng)),
                        _ => {}
                    }
                }
                let at = dir.join(name.trim_start_matches('/'));
                fs::create_dir_all(at.parent().unwrap()).unwrap();
                fs::write(at, img).unwrap();
            }
            y.cuts += 1;
            if let (Some(what), true) = (look(kind, &dir, rows, erased as usize, &mut y), first.is_empty()) {
                first = format!(" | first: {what}, after operation {ops}, disk {v}, {rows} rows confirmed");
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
    println!(
        "{kind:18} {} power cuts at {ops} points | does not open {} (the last with {} rows confirmed) | wrong bytes {} | a row missing before a later one {} | half a commit {} | index wrong {} | takes no new row {} | confirmed rows lost {} (most at once {}) | erased row readable {} | erased text in a file {}{first}",
        y.cuts, y.does_not_open,
        y.does_not_open_with, y.wrong_bytes, y.missing_before_a_later_one,
        y.half_a_commit, y.index_wrong, y.takes_no_new_row,
        y.confirmed_lost, y.most_lost, y.erased_row_readable, y.erased_text_in_a_file
    );
}

#[derive(Clone, Copy, PartialEq)]
enum Found {
    Nothing,
    Whole,
    Erased,
    Other,
}

/// Open what the power cut left and count what is wrong with it. The first thing wrong, in words.
fn look(kind: &str, d: &Path, rows: u64, erased: usize, y: &mut Tally) -> Option<&'static str> {
    let ever_erased = |i: u64| ERASED.iter().any(|e| e.0 == i);
    let read = catch_unwind(AssertUnwindSafe(|| {
        let mut s: Box<dyn Store> = open(kind, d);
        let found: Vec<Found> = (0..ROWS)
            .map(|i| match s.get(&id_of(i)) {
                None => Found::Nothing,
                Some(b) if b == row(i).bytes => Found::Whole,
                Some(b) if b.is_empty() && ever_erased(i) => Found::Erased,
                Some(_) => Found::Other,
            })
            .collect();
        // each key lists exactly the rows that are there (an erased one still counts)
        let end = found.iter().rposition(|f| *f != Found::Nothing).map_or(0, |i| i + 1) as u64;
        let mut want: HashMap<_, usize> = HashMap::new();
        for i in (0..end).filter(|i| found[*i as usize] != Found::Nothing || ever_erased(*i)) {
            row(i).keys.iter().for_each(|k| *want.entry(*k).or_default() += 1);
        }
        let index = want.iter().all(|(k, n)| s.graph(k).0 == *n);
        s.put(&[row(1000)]);
        let takes = s.get(&id_of(1000)).is_some_and(|b| b == row(1000).bytes);
        s.close();
        (found, index, takes)
    }));
    let Ok((found, index, takes)) = read else {
        y.does_not_open += 1;
        y.does_not_open_with = rows;
        return Some("does not open");
    };
    let mut what = None;
    let mut note = |bad: bool, n: &mut u64, say: &'static str| {
        if bad {
            *n += 1;
            what = what.or(Some(say));
        }
    };
    note(found.contains(&Found::Other), &mut y.wrong_bytes, "wrong bytes");
    note(!index, &mut y.index_wrong, "the index lists other rows than are there");
    note(!takes, &mut y.takes_no_new_row, "takes no new row");
    let there = |i: u64| found[i as usize] != Found::Nothing || ever_erased(i);
    let last = found.iter().rposition(|f| *f == Found::Whole).unwrap_or(0) as u64;
    note((0..last).any(|i| !there(i)), &mut y.missing_before_a_later_one, "a row is missing before a later one");
    let together = TOGETHER.clone().filter(|i| there(*i)).count();
    // row 25 is erased later on, and counts as there
    let half = found[TOGETHER.start as usize] == Found::Nothing
        && TOGETHER.clone().any(|i| found[i as usize] == Found::Whole)
        || found[TOGETHER.start as usize] == Found::Whole && together < 10;
    note(half, &mut y.half_a_commit, "half a commit is there");
    let lost = (0..rows).filter(|i| !there(*i)).count() as u64;
    note(lost > 0, &mut y.confirmed_lost, "confirmed rows are gone");
    let gone: Vec<u64> = ERASED[..erased].iter().map(|e| e.0).collect();
    let readable = gone.iter().any(|i| found[*i as usize] == Found::Whole);
    note(readable, &mut y.erased_row_readable, "an erased row is back");
    let text = files(d).iter().any(|f| !text_left(f, &gone).is_empty());
    note(text, &mut y.erased_text_in_a_file, "erased text is in a file");
    y.most_lost = y.most_lost.max(lost);
    what
}
