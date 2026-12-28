//! How long the store takes on this machine's disk. Not a test: nothing is asked of the numbers.
//! `ROWS=100000 cargo test --release --test store_measure -- --ignored --nocapture`
#![cfg(all(feature = "redb", any(unix, windows)))]
mod store_common;
use ceg_store::{
    sim::Rng,
    store::{Settings, Store},
    types::Put,
};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use store_common::*;

#[test]
#[ignore = "a measurement"]
fn how_long_it_takes() {
    let rows = env("ROWS", 100_000);
    let folder = std::env::temp_dir().join(format!("ceg-store-measure-{}", std::process::id()));
    let open = || Store::open_folder(&folder, ByBytes(1), Settings::default()).unwrap();
    let mut rng = Rng(1);
    let bytes = |rng: &mut Rng, n: u64| {
        let more = text(rng, 4400);
        statement(&[n as u8, rng.below(256) as u8], &[n as u8 % 50, 60], 1 + n as u8 % 20, n as u8, &more)
    };
    let (s, _) = open();
    let t = Instant::now();
    let mut n = 0;
    while n < rows {
        let all: Vec<_> = (n..rows.min(n + 64)).map(|n| (n, bytes(&mut rng, n))).collect();
        let puts: Vec<_> =
            all.iter().map(|(n, b)| Put { statement: id(1 << 40 | n), row: id(*n), first_held: 1, bytes: b }).collect();
        s.put(&puts).unwrap();
        n += 64;
    }
    println!("{rows} rows in batches of 64: {:?}", t.elapsed());
    let t = Instant::now();
    for n in rows..rows + 500 {
        let b = bytes(&mut rng, n);
        s.put(&[Put { statement: id(1 << 40 | n), row: id(n), first_held: 1, bytes: &b }]).unwrap();
    }
    println!("a row alone: {:?}", t.elapsed() / 500);
    let t = Instant::now();
    (0..1000).for_each(|_| assert_eq!(s.row(&id(rng.below(rows))).unwrap().len(), 1));
    println!("a row by id, with its text: {:?}", t.elapsed() / 1000);
    let t = Instant::now();
    assert!(s.check().unwrap().found_nothing());
    println!("the index compared with the log: {:?}", t.elapsed());
    s.close().unwrap();
    let t = Instant::now();
    let (s, opening) = open();
    println!("opened after a close: {:?}", t.elapsed());
    assert!(!opening.index_made_again);
    drop(s);
    std::fs::remove_file(folder.join("index")).unwrap();
    let t = Instant::now();
    let (s, opening) = open();
    println!("opened with the index made again: {:?}", t.elapsed());
    assert!(opening.index_made_again);
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// What the readers do now; each has its own waits.
const WHAT: [&str; 6] = [
    "puts, a sync each",
    "erasures",
    "tidying: its rows",
    "flushes of the index",
    "tidying: other rows",
    "reads alone",
];
const NOTHING: usize = 9;

/// How long this thread has run, and how long it was ready and waited for a processor. Linux alone says so.
fn processor() -> Option<(Duration, Duration)> {
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let mut n = s.split_whitespace().map(|n| n.parse().map(Duration::from_nanos));
    Some((n.next()?.ok()?, n.next()?.ok()?))
}

/// Four threads read rows by id, with their text, while one changes the store in four ways. How many they read
/// and how long the longest wait was. `ROWS` is how many there are to read: 20,000 fill a segment. `THREADS` is
/// how many read, `BUSY` how many threads want nothing but a processor, and `RATE` how many reads a second each of them makes; 0 is as many as it can.
#[test]
#[ignore = "a measurement"]
fn how_long_a_read_waits() {
    let rows = env("ROWS", 20_000);
    let folder = std::env::temp_dir().join(format!("ceg-store-waits-{}", std::process::id()));
    // flushed only when this says so
    let settings = Settings { flush_every: u32::MAX, ..Settings::default() };
    let (s, _) = Store::open_folder(&folder, ByBytes(1), settings).unwrap();
    let mut rng = Rng(1);
    let bytes: Vec<Vec<u8>> = (0..64).map(|_| statement(&[1], &[2], 1, 1, &text(&mut rng, 4400))).collect();
    let put = |n: u64| Put { statement: id(1 << 40 | n), row: id(n), first_held: 1, bytes: &bytes[n as usize % 64] };
    (0..rows).step_by(64).for_each(|n| _ = s.put(&(n..n + 64).map(put).collect::<Vec<_>>()).unwrap());
    s.flush().unwrap();
    assert!(s.segments() > 1, "nothing to tidy");

    // what is done now, and what was begun last
    let (now, last) = (AtomicUsize::new(NOTHING), AtomicUsize::new(NOTHING));
    // for each kind: what one thread waited, in nanoseconds
    let all: Mutex<[Vec<u32>; 6]> = Mutex::default();
    let mut took = [Duration::ZERO; 6];
    let mut times = [0; 6];
    // what the one who changes the store waited for a put, an erasure and a flush
    let mut changes: [Vec<Duration>; 3] = Default::default();
    std::thread::scope(|scope| {
        // somebody else who wants the processors
        for _ in 0..env("BUSY", 0) {
            scope.spawn(|| {
                while now.load(Ordering::Relaxed) <= NOTHING {
                    std::hint::spin_loop();
                }
            });
        }
        for t in 0..env("THREADS", 4) {
            let (s, now, last, all) = (&s, &now, &last, &all);
            scope.spawn(move || {
                let (mut rng, mut mine) = (Rng(100 + t), <[Vec<u32>; 6]>::default());
                let pause = Duration::from_secs(1).checked_div(env("RATE", 0) as u32);
                loop {
                    if let Some(pause) = pause {
                        std::thread::sleep(pause);
                    }
                    let what = now.load(Ordering::Acquire);
                    if what > NOTHING {
                        break;
                    }
                    let before = last.load(Ordering::Acquire);
                    let begun = Instant::now();
                    let row = rng.below(rows);
                    let voices = s.row(&id(row)).unwrap();
                    let waited = begun.elapsed().as_nanos() as u32;
                    assert_eq!(voices.len(), 1);
                    // one that began before the change and was caught by it is the change's too
                    let after = last.load(Ordering::Acquire);
                    let what = if what == NOTHING && after != before { after } else { what };
                    if let Some(waits) =
                        mine.get_mut(if what % 100 == 2 && voices[0].held.at.segment > 1 { 4 } else { what % 100 })
                    {
                        waits.push(waited);
                    }
                }
                all.lock().unwrap().iter_mut().zip(mine).for_each(|(a, m)| a.extend(m));
            });
        }
        let mut during = |what: usize, f: &mut dyn FnMut()| {
            // whoever waits for what was done before is through by now
            std::thread::sleep(Duration::from_millis(10));
            last.store(100 * (1 + times.iter().sum::<usize>()) + what, Ordering::Release);
            now.store(what, Ordering::Release);
            let begun = Instant::now();
            f();
            took[what] += begun.elapsed();
            times[what] += 1;
            now.store(NOTHING, Ordering::Release);
        };
        during(5, &mut || std::thread::sleep(Duration::from_secs(1)));
        let mut next = rows + 64;
        let begun = Instant::now();
        let first = next;
        let before = processor();
        during(0, &mut || {
            while begun.elapsed() < Duration::from_secs(3) {
                let t = Instant::now();
                s.put(&[put(next)]).unwrap();
                changes[0].push(t.elapsed());
                next += 1;
            }
        });
        let puts = (next - first) as u32;
        println!("{:.0} puts/s", f64::from(puts) / 3.0);
        if let (Some(a), Some(b)) = (before, processor()) {
            println!("of a put: {:?} running, {:?} waiting for a processor", (b.0 - a.0) / puts, (b.1 - a.1) / puts);
        }
        during(1, &mut || {
            for n in 0..500 {
                let t = Instant::now();
                assert_eq!(s.erase(&id(n * 7)).unwrap(), 1);
                changes[1].push(t.elapsed());
            }
        });
        s.flush().unwrap();
        during(2, &mut || assert!(s.tidy(1).unwrap()));
        for _ in 0..20 {
            s.put(&(next..next + 256).map(put).collect::<Vec<_>>()).unwrap();
            next += 256;
            during(3, &mut || {
                let t = Instant::now();
                s.flush().unwrap();
                changes[2].push(t.elapsed());
            });
        }
        now.store(NOTHING + 1, Ordering::Release);
    });
    for (what, mut waits) in ["a put", "an erasure", "a flush"].iter().zip(changes) {
        waits.sort_unstable();
        let at = |part: usize| waits[(waits.len() * part / 1000).min(waits.len() - 1)];
        println!("{what:12} took {:?}, 99.9% within {:?}, the longest {:?}", at(500), at(999), at(1000));
    }
    (took[4], times[4]) = (took[2], times[2]);
    for (what, mut waits) in all.into_inner().unwrap().into_iter().enumerate() {
        waits.sort_unstable();
        let at = |part: f64| waits.get((waits.len() as f64 * part) as usize).map_or(0, |n| n / 1000);
        println!(
            "{:22} {:5} in {:7.1?} | {:8.0} reads/s | half within {:4} us, 99.9% within {:6} us, the longest {:7} us",
            WHAT[what],
            times[what],
            took[what],
            waits.len() as f64 / took[what].as_secs_f64(),
            at(0.5),
            at(0.999),
            waits.last().map_or(0, |n| n / 1000)
        );
    }
    drop(s);
    std::fs::remove_dir_all(&folder).unwrap();
}
