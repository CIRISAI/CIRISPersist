//! What a read of a piece waits for, on real files: `cargo test --release --test sim_measure -- --ignored --nocapture`.
//! `CEG_FOLDER` is where to do it, else the system's folder for temporary files.
#![cfg(any(unix, windows))]
use ceg_store::{
    files::{File, Files, SystemFiles},
    sim::Rng,
};
use std::{
    fs,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const PIECES: u64 = 5_000;

fn name(what: &str, i: u64) -> String {
    format!("bytes/{:02x}/{what}-{i}", i % 256)
}

/// Two threads read pieces that are there; with `making` a third makes new ones, each synced.
fn reads(files: &SystemFiles, round: u64, making: bool) {
    let (done, time) = (AtomicBool::new(false), Duration::from_secs(4));
    std::thread::scope(|s| {
        let maker = s.spawn(|| {
            let mut n = 0;
            while making && !done.load(Ordering::Relaxed) {
                let f = files.open(&name("new", round * 1_000_000 + n), true).unwrap().unwrap();
                f.write_at(&[1; 4096], 0).unwrap();
                f.sync().unwrap();
                n += 1;
            }
            n
        });
        let readers: Vec<_> = (0..2)
            .map(|t| {
                s.spawn(move || {
                    let (mut r, mut took, begin) = (Rng(round * 10 + t), vec![], Instant::now());
                    let mut b = [0; 4096];
                    while begin.elapsed() < time {
                        let name = name("old", r.below(PIECES));
                        let t = Instant::now();
                        let f = files.open(&name, false).unwrap().unwrap();
                        assert_eq!(f.read_at(&mut b, 0).unwrap(), b.len());
                        took.push(t.elapsed());
                    }
                    took
                })
            })
            .collect();
        let mut took: Vec<_> = readers.into_iter().flat_map(|r| r.join().unwrap()).collect();
        done.store(true, Ordering::Relaxed);
        took.sort();
        let at = |part: f64| took[((took.len() - 1) as f64 * part) as usize];
        println!(
            "{:>7} pieces made | {:>7.0} reads a second | half {:?} | 99.9 % {:?} | longest {:?}",
            maker.join().unwrap(),
            took.len() as f64 / time.as_secs_f64(),
            at(0.5),
            at(0.999),
            at(1.0)
        );
    });
}

#[test]
#[ignore = "a measurement"]
fn reads_beside_a_maker_of_pieces() {
    let dir = std::env::var_os("CEG_FOLDER").map_or_else(std::env::temp_dir, Into::into);
    let dir = dir.join(format!("ceg-reads-{}", std::process::id()));
    let files = SystemFiles::new(&dir).unwrap();
    for i in 0..PIECES {
        files.open(&name("old", i), true).unwrap().unwrap().write_at(&[1; 4096], 0).unwrap();
    }
    for (round, making) in [(0, false), (1, true), (2, true)] {
        reads(&files, round, making);
    }
    // a process that has just begun: each folder is met for the first time
    let files = SystemFiles::new(&dir).unwrap();
    let begin = Instant::now();
    (0..PIECES).for_each(|i| drop(files.open(&name("old", i), false).unwrap().unwrap()));
    println!("the first open of each of {PIECES} pieces: {:?} in all", begin.elapsed());
    let begin = Instant::now();
    let folders = files.names("bytes").unwrap().unwrap();
    let names: usize = folders.iter().map(|f| files.names(&format!("bytes/{f}")).unwrap().unwrap().len()).sum();
    println!("the names of {names} pieces in {} folders: {:?}", folders.len(), begin.elapsed());
    fs::remove_dir_all(&dir).unwrap();
}
