//! The new store, asked the same as `today.rs` asks today's: `new <what> <folder>`, on the store that
//! `proof_million.rs` makes (its rows are `id(2n)`).
use ceg_store::{
    sim::Rng,
    store::{Settings, Store},
    types::{Id, Key, Put, Reading, Rule},
};
use measure_today::*;
use std::{path::Path, time::Instant};

fn id(n: u64) -> Id {
    let mut r = Rng(n);
    let mut id = [0; 32];
    id.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_be_bytes()));
    id
}
fn key(kind: u8, n: u64) -> Key {
    let mut k = [kind; 16];
    k[8..].copy_from_slice(&Rng(n).next().to_be_bytes());
    k
}

/// The shape of `proof_million.rs`, whose store this opens: it must say the same version.
struct TheShape;
impl Rule for TheShape {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, statement: &[u8]) -> Reading {
        let n = u64::from_be_bytes(statement[..8].try_into().unwrap());
        let s = shape(n);
        Reading {
            names: s.names.iter().map(|n| id(2 * n)).collect(),
            keys: vec![key(1, s.family), key(2, s.signer), key(3, s.subject), key(4, s.room << 8 | s.family)],
            room: Some((key(5, s.room), s.family as u16)),
        }
    }
}

fn statement(n: u64, size: u64) -> Vec<u8> {
    let mut r = Rng(!n);
    let mut b = n.to_be_bytes().to_vec();
    while (b.len() as u64) < size {
        b.extend(r.next().to_be_bytes());
    }
    b.truncate(size as usize);
    b
}

/// The open, and the open with the first row read.
fn open(folder: &Path, rows: u64) {
    let first = id(2 * Rng(unused()).below(rows));
    forget_the_most();
    say("before_most_kb", memory()[0]);
    let before = used();
    let t = Instant::now();
    let (s, _) = Store::open_folder(folder, TheShape, Settings::default()).unwrap();
    let opened = t.elapsed();
    let after = used();
    let gap = t.elapsed() - opened;
    let held = s.row(&first).unwrap();
    let read = t.elapsed() - gap;
    assert_eq!(held.len(), 1);
    say("open_us", opened.as_micros());
    say("open_and_first_row_us", read.as_micros());
    say_memory("opened");
    say_used("open", &before, &after);
    if env("LEAVE", 0) > 0 {
        // rows that are not in the index's file when the process dies
        s.flush().unwrap();
        let from = unused() >> 1;
        for n in from..from + env("LEAVE", 0) {
            let (statement, row, bytes) = (id(2 * n + 1), id(2 * n), &statement(n, 4500));
            s.put(&[Put { statement, row, first_held: 1_800_000_000_000, bytes }]).unwrap();
        }
    }
    std::process::exit(0);
}

fn speed(folder: &Path, rows: u64) {
    let (s, _) = Store::open_folder(folder, TheShape, Settings::default()).unwrap();
    let (puts, reads) = (env("PUTS", 8000), env("READS", 100_000));
    let read = |n: u64| assert_eq!(s.row(&id(2 * Rng(n).below(rows))).unwrap().len(), 1);
    threads("(warming)", 4, reads / 2, |t, n| read(t << 32 | n));
    for many in [1, 4] {
        threads("reads by row id, the statement's bytes", many, reads / many, |t, n| read(7 << 40 | t << 32 | n));
    }
    let from = unused() >> 1;
    let all: Vec<_> = (from..from + 2 * puts).map(|n| (n, statement(n, 4500))).collect();
    for (many, all) in [1, 4].into_iter().zip(all.chunks(puts as usize)) {
        let each = puts / many;
        threads("puts, on the disk when they return", many, each, |t, n| {
            let (n, bytes) = &all[(t * each + n) as usize];
            let (statement, row) = (id(2 * n + 1), id(2 * n));
            s.put(&[Put { statement, row, first_held: 1_800_000_000_000, bytes }]).unwrap();
        });
    }
    say_memory("speed");
    s.close().unwrap();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (what, folder) = (args.next().unwrap(), std::path::PathBuf::from(args.next().unwrap()));
    let rows = env("ROWS", 1_000_000);
    match &*what {
        "open" => open(&folder, rows),
        "speed" => speed(&folder, rows),
        _ => panic!("open or speed"),
    }
}
