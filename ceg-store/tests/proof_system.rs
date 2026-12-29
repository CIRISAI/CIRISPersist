//! The whole store on the files of this system, short enough for every one of them: the workload of the simulator
//! in a real folder, and a real process killed in the middle of it.
//!
//! `KILLS=500 cargo test --release --test proof_system -- --nocapture` for more. A real full disk needs a small
//! volume: see [`a_volume_that_is_really_full`].
#![cfg(all(feature = "redb", any(unix, windows)))]
mod store_common;
use ceg_store::{
    files::Durability,
    sim::{Disk, Rng, SimFiles},
    store::{Settings, Store, Text},
    types::Put,
    Error,
};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use store_common::*;

/// A new folder, gone at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Self {
        let d = std::env::temp_dir().join(format!("ceg-{what}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What is in a folder, as a simulated disk.
fn copy(folder: &Path) -> SimFiles {
    fn add(disk: &mut Disk, folder: &Path, prefix: &str) {
        for e in fs::read_dir(folder).unwrap() {
            let e = e.unwrap();
            let name = format!("{prefix}{}", e.file_name().into_string().unwrap());
            if e.file_type().unwrap().is_dir() {
                add(disk, &e.path(), &format!("{name}/"));
            } else if name != "lock" {
                disk.0.insert(name, Arc::new(fs::read(e.path()).unwrap()));
            }
        }
    }
    let mut disk = Disk::default();
    add(&mut disk, folder, "");
    SimFiles::from_disk(disk, false)
}

/// Every kind of step, on real files: after each one the store has what the workload says.
#[test]
fn the_workload_in_a_folder_of_the_system() {
    let dir = Dir::new("work");
    for seed in 1..=2 {
        let folder = Folder(dir.0.join(format!("{seed}")));
        let mut run = Run::new(&folder, seed, settings(), None).unwrap();
        for step in 0..2 * KINDS.len() {
            run.step().unwrap_or_else(|e| panic!("seed {seed}, step {step}: {e}"));
            assert_eq!(content(run.store()).unwrap(), run.truth.names(), "seed {seed}, step {step}");
        }
        assert_eq!(run.store().durability(), Durability::Synced);
        assert!(run.store().free_space().unwrap().is_some());
        // one process at a time
        assert!(matches!(Store::open_folder(&folder.0, ByBytes(1), settings()), Err(Error::Locked)));
        // the same work on the simulated disk gives the same answers
        let sim = SimFiles::new();
        let mut same = Run::new(&sim, seed, settings(), None).unwrap();
        (0..2 * KINDS.len()).for_each(|_| same.step().unwrap());
        let said = lists(run.store()).unwrap();
        assert_eq!(said, lists(same.store()).unwrap());
        drop(run);
        // and an index made again from these files
        fs::remove_file(folder.0.join("index")).unwrap();
        let (s, opening) = open_folder(&folder.0, 1, settings()).unwrap();
        assert!(opening.index_made_again);
        assert_eq!(lists(&s).unwrap(), said);
    }
}

/// How far the other process goes if nobody kills it.
const STEPS: usize = 200;

/// Not a test of its own: with the folder given it is the other process. It says each commit that is confirmed.
#[test]
fn the_other_process() {
    let Ok(dir) = std::env::var("CEG_WORK_HERE") else { return };
    let mut run = Run::new(&Folder(dir.into()), env("SEED", 1), settings(), None).unwrap();
    let mut out = std::io::stdout();
    run.confirmed = Some(Box::new(move |_| {
        out.write_all(b"\nconfirmed\n").unwrap();
        out.flush().unwrap();
    }));
    (0..STEPS).for_each(|_| run.step().unwrap());
}

/// What was confirmed is there when the process was killed, whole, and at most the one commit more that it had
/// begun. The system goes on, so this is about the process alone; the power is the simulator's.
#[test]
fn a_process_that_is_killed() {
    let (kills, t) = (env("KILLS", 12), Instant::now());
    let (mut later, mut all, mut in_the_middle) = (0, 0, 0);
    for n in 0..kills {
        let (dir, mut rng) = (Dir::new("killed"), Rng(n));
        let seed = 1 + n % 5;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_other_process", "--nocapture"])
            .env("CEG_WORK_HERE", &dir.0)
            .env("SEED", seed.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
        let wait_for = 1 + rng.below(70);
        let mut confirmed = said.by_ref().filter(|l| l == "confirmed").take(wait_for as usize).count();
        std::thread::sleep(Duration::from_micros(rng.below(3000)));
        child.kill().unwrap();
        child.wait().unwrap();
        // what it had said before it died
        confirmed += said.filter(|l| l == "confirmed").count();
        assert!(confirmed >= wait_for as usize, "it ended by itself");

        // what there is after each commit, by the same work elsewhere
        let mut after: Vec<Names> = vec![Names::new()];
        let elsewhere = SimFiles::new();
        let mut same = Run::new(&elsewhere, seed, settings(), None).unwrap();
        let mut truths = vec![];
        let told = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
        let tell = told.clone();
        same.confirmed = Some(Box::new(move |t: &Truth| tell.borrow_mut().push(t.names())));
        while told.borrow().len() < confirmed + 1 {
            same.step().unwrap();
        }
        truths.append(&mut told.borrow_mut());
        after.extend(truths);

        let files = copy(&dir.0);
        in_the_middle += usize::from(open(&files).unwrap().1.cut > 0);
        let (s, _) = open_folder(&dir.0, 1, settings()).unwrap();
        let found = content(&s).unwrap();
        let at = (confirmed..=confirmed + 1).find(|c| after[*c] == found);
        let at = at.unwrap_or_else(|| panic!("kill {n}, seed {seed}: not as after commit {confirmed} or the next"));
        later += at - confirmed;
        all += confirmed;
        // the index follows: compared with one made from nothing
        assert!(index_is_right(&open(&files).unwrap().0, files.disk(), settings()).unwrap(), "kill {n}");
        let new = Put { statement: id(u64::MAX), row: id(1), first_held: 1, bytes: b"\0\0\0\0new" };
        s.put(&[new]).unwrap();
        s.close().unwrap();
        let (s, _) = open_folder(&dir.0, 1, settings()).unwrap();
        assert_eq!(s.statement(&new.statement).unwrap().unwrap().text, Text::Whole(new.bytes.into()));
    }
    println!(
        "{kills} kills, {all} commits confirmed: all there; {later} times the next one too, {in_the_middle} times \
         half a commit was cut off ({:.0?})",
        t.elapsed()
    );
}

/// A batch of the next test: so many statements of so many bytes, 4 MB together.
const BATCH: u64 = 64;
const LONG: u64 = 64 << 10;

fn long(n: u64) -> Vec<u8> {
    statement(&[], &[], 0, 0, &text(&mut Rng(n), LONG))
}

/// Not a test of its own: the other process, which puts one large batch after another.
#[test]
fn the_other_process_with_large_commits() {
    let Ok(dir) = std::env::var("CEG_LARGE_HERE") else { return };
    let (s, _) = Store::open_folder(dir, ByBytes(1), Settings::default()).unwrap();
    for batch in 0..20 {
        let all: Vec<_> = (0..BATCH).map(|n| (batch * BATCH + n, long(batch * BATCH + n))).collect();
        let puts: Vec<_> =
            all.iter().map(|(n, b)| Put { statement: id(1 + n), row: id(1 + n), first_held: 1, bytes: b }).collect();
        println!("\nbegun");
        s.put(&puts).unwrap();
        println!("\nconfirmed");
    }
}

/// Killed until a commit was cut in its middle: a system lets a write of 4 MB be ended half way, and seldom one of the
/// test before. The kill comes at any moment of a batch, by how long the one before it took. It ends after `KILL_SECONDS`
/// without that too, and says so: then this shows only that a killed process loses nothing.
#[test]
fn a_process_that_is_killed_in_a_large_commit() {
    let (t, limit) = (Instant::now(), Duration::from_secs(env("KILL_SECONDS", 30)));
    let (mut kills, mut cut_off, mut whole) = (0, 0, 0);
    while (cut_off == 0 || kills < env("KILLS", 1)) && t.elapsed() < limit {
        let (dir, mut rng) = (Dir::new("large"), Rng(kills));
        kills += 1;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_other_process_with_large_commits", "--nocapture"])
            .env("CEG_LARGE_HERE", &dir.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
        let wait_for = 1 + rng.below(3);
        let (mut confirmed, mut begun, mut took) = (0, Instant::now(), Duration::ZERO);
        for l in said.by_ref() {
            match l.as_str() {
                "begun" => begun = Instant::now(),
                "confirmed" => (confirmed, took) = (confirmed + 1, begun.elapsed()),
                _ => continue,
            }
            if l == "begun" && confirmed >= wait_for {
                break;
            }
        }
        assert!(confirmed == wait_for, "it ended by itself");
        // Of 600 kills at any moment of a batch 82 cut a commit off, all between 20 % and 60 % of it, here. Where a
        // sync takes longer the write is over sooner.
        let until = if rng.below(4) == 0 { 100 } else { 60 };
        let part = rng.below(until);
        std::thread::sleep(took * part as u32 / 100);
        child.kill().unwrap();
        child.wait().unwrap();
        confirmed += said.filter(|l| l == "confirmed").count() as u64;

        let (s, opening) = open_folder(&dir.0, 1, Settings::default()).unwrap();
        cut_off += usize::from(opening.cut > 0);
        assert!(opening.damage.is_empty(), "kill {kills}: {opening:?}");
        let held = s.feed(0, usize::MAX).unwrap();
        let batches = held.len() as u64 / BATCH;
        assert_eq!(held.len() as u64 % BATCH, 0, "kill {kills}: a part of a batch");
        assert!((confirmed..=confirmed + 1).contains(&batches), "kill {kills}: {batches}, confirmed {confirmed}");
        for (n, h) in held.iter().enumerate() {
            assert!(s.read(h).unwrap().text == Text::Whole(long(n as u64)), "kill {kills}, statement {n}");
        }
        whole += batches;
    }
    println!(
        "{kills} kills, {whole} batches there and whole, {cut_off} times half a commit was cut off ({:.0?})",
        t.elapsed()
    );
    if cut_off == 0 {
        println!("NOT SEEN on this system: a kill in the middle of a commit. Only the simulator shows that here.");
    }
}

/// `FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture really_full`
///
/// The store fills it up: `Error::Full`, as often as it is tried, everything confirmed is there and nothing of what was
/// refused. With room again **the same store** goes on, and nobody opens it again. And a store that was dropped on the full disk
/// opens there, or says that it is full, and loses nothing.
#[test]
#[ignore = "needs a small volume in FULL_DIR; and fails on 7fd41462, where a full disk stops the store"]
fn a_volume_that_is_really_full() {
    let dir = PathBuf::from(std::env::var("FULL_DIR").expect("FULL_DIR"));
    let (ballast, folder) = (dir.join("ballast"), dir.join("store"));
    let _ = fs::remove_dir_all(&folder);
    let rounds = [300usize, 4500, 60_000].into_iter().flat_map(|size| [false, true].map(|again| (size, again)));
    for (round, (size, again)) in rounds.enumerate() {
        fs::write(&ballast, vec![1; 2 << 20]).unwrap();
        let settings = Settings { flush_every: 5, ..Settings::default() };
        let bytes = |n: u64| statement(&[1], &[2], 1, 1, &text(&mut Rng(n), size as u64));
        let (s, _) = open_folder(folder.as_ref(), 1, settings).unwrap();
        let base = 1 << 32 | (round as u64) << 20;
        let mut n = 0;
        let error = loop {
            let b = bytes(n);
            match s.put(&[Put { statement: id(base + n), row: id(base + n), first_held: 1, bytes: &b }]) {
                Ok(_) => n += 1,
                Err(e) => break e,
            }
            assert!(n < 1_000_000, "this volume does not get full");
        };
        assert!(matches!(error, Error::Full), "{error}");
        let all_there = |s: &On<Folder>, n: u64| {
            for i in 0..n {
                let voice = s.statement(&id(base + i)).unwrap().unwrap();
                assert_eq!(voice.text, Text::Whole(bytes(i)), "{i}");
            }
            assert!(s.statement(&id(base + n)).unwrap().is_none(), "what was refused is there");
        };
        let put = |s: &On<Folder>, i: u64| {
            let b = bytes(i);
            s.put(&[Put { statement: id(base + i), row: id(base + i), first_held: 1, bytes: &b }]).map(drop)
        };
        all_there(&s, n);
        for _ in 0..3 {
            let more = put(&s, n);
            assert!(matches!(more, Err(Error::Full)), "{more:?}");
        }
        assert!(!s.is_stopped());
        // still full: it opens or says that it is full, and loses nothing
        let opened_there = |s: On<Folder>| {
            drop(s);
            match Store::open_folder(&folder, ByBytes(1), settings) {
                Ok((s, _)) => {
                    all_there(&s, n);
                    "opened on the full disk: it opens"
                }
                Err(Error::Full) => "opened on the full disk: Error::Full",
                Err(e) => panic!("{e}"),
            }
        };
        // once the same store, once one that is opened on the full disk
        let (s, still) = match again {
            true => {
                let still = opened_there(s);
                fs::remove_file(&ballast).unwrap();
                (open_folder(folder.as_ref(), 1, settings).unwrap().0, still)
            }
            false => {
                fs::remove_file(&ballast).unwrap();
                (s, "the same store goes on")
            }
        };
        all_there(&s, n);
        put(&s, n).unwrap();
        // an erasure needs a little room for its record, and there is some now
        assert_eq!(s.erase(&id(base)).unwrap(), 1);
        s.change(&[ceg_store::log::Change { space: 1, key: b"after", value: Some(b"it") }]).unwrap();
        // and it is all there for the next one
        s.close().unwrap();
        let (s, opening) = open_folder(folder.as_ref(), 1, settings).unwrap();
        assert!(opening.damage.is_empty() && opening.cut == 0, "{opening:?}");
        (1..=n).for_each(|i| assert_eq!(s.statement(&id(base + i)).unwrap().unwrap().text, Text::Whole(bytes(i))));
        assert_eq!(s.statement(&id(base)).unwrap().unwrap().text, Text::Erased);
        assert_eq!(s.fact(1, b"after").unwrap().as_deref(), Some(&b"it"[..]));
        println!("rows of {size} bytes: {n} were kept, then Error::Full; {still}");
        s.close().unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }
}

/// The same on a volume of the system with not one byte free: what erases is taken, and what adds is refused, also if messages keep
/// coming in between. A volume gives whole blocks, so the number of erasures is another one than in the simulator.
/// `FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture erasing_on`
#[test]
#[ignore = "needs a small volume in FULL_DIR"]
fn erasing_on_a_volume_without_a_free_byte() {
    use std::io::Write;
    let dir = PathBuf::from(std::env::var("FULL_DIR").expect("FULL_DIR"));
    let (ballast, folder) = (dir.join("ballast"), dir.join("store"));
    let mut counts = vec![];
    for coming in [None, Some(60), Some(600), Some(4000)] {
        let _ = (fs::remove_dir_all(&folder), fs::remove_file(&ballast));
        let (s, _) = open_folder(folder.as_ref(), 1, Settings::default()).unwrap();
        let put = |n: u64, size: u64| {
            let b = statement(&[1], &[2], 1, 1, &text(&mut Rng(n), size));
            s.put(&[Put { statement: id(n), row: id(n), first_held: 1, bytes: &b }]).map(drop)
        };
        (0..1000).for_each(|n| put(n, 300).unwrap());
        s.note_the_end().unwrap();
        let mut f = fs::File::create(&ballast).unwrap();
        for size in [1 << 16, 1 << 12, 512, 1] {
            while f.write_all(&vec![1; size]).is_ok() {}
        }
        drop(f);
        // the last block of a file may have some room yet, which is nobody's
        let mut more = 1000;
        while put(more, 60).is_ok() {
            more += 1;
        }
        let (mut n, mut taken) = (0, 0);
        let refused = loop {
            match s.erase(&id(n)) {
                Ok(1) if n < 999 => n += 1,
                Ok(_) => break None,
                Err(e) => break Some(e),
            }
            if let Some(size) = coming {
                for _ in 0..2 {
                    match put(1 << 40 | taken, size) {
                        Ok(()) => taken += 1,
                        Err(Error::Full) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
            }
        };
        println!("messages of {coming:?} bytes keep coming: {n} erased without a free byte, {taken} messages taken, then {refused:?}");
        assert!(more < 1050 && matches!(refused, None | Some(Error::Full)) && !s.is_stopped());
        (0..n).for_each(|i| assert_eq!(s.statement(&id(i)).unwrap().unwrap().text, Text::Erased));
        assert!(matches!(s.statement(&id(n)).unwrap().unwrap().text, Text::Whole(_)));
        fs::remove_file(&ballast).unwrap();
        assert_eq!(s.erase(&id(n)).unwrap(), 1);
        put(5000, 300).unwrap();
        s.close().unwrap();
        let (s, opening) = open_folder(folder.as_ref(), 1, Settings::default()).unwrap();
        assert!(opening.damage.is_empty(), "{opening:?}");
        (0..=n).for_each(|i| assert_eq!(s.statement(&id(i)).unwrap().unwrap().text, Text::Erased));
        s.close().unwrap();
        fs::remove_dir_all(&folder).unwrap();
        counts.push((n, taken));
    }
    assert!(counts[0].0 > 100, "{counts:?}");
    // ext4 gives 202 or 220 in place of 256 now and then, also with no message at all: when it hands out freed blocks is its own
    assert!(
        counts.iter().all(|c| c.1 == 0 && c.0 * 4 >= counts[0].0 * 3),
        "messages have taken of the reserve: {counts:?}"
    );
}

/// Disks that a power cut can leave, made by the simulator and laid into a folder of a real volume, which is then filled to its last
/// byte. The store opens there and has everything, or says that there is no room for its index. With room it opens in any case.
/// `FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture after_a_cut`
#[test]
#[ignore = "needs a small volume in FULL_DIR, and part B's 1b6cf9e1"]
fn after_a_cut_it_opens_on_a_volume_without_a_free_byte() {
    use std::io::Write;
    let dir = PathBuf::from(std::env::var("FULL_DIR").expect("FULL_DIR"));
    let (ballast, folder) = (dir.join("ballast"), dir.join("store"));
    let files = ceg_store::sim::SimFiles::new();
    let mut run = Run::new(&files, 1, settings(), None).unwrap();
    // from here on the store is no new one
    (0..6).for_each(|_| run.step().unwrap());
    let begun = files.operations() as usize;
    (0..40).for_each(|_| run.step().unwrap());
    drop(run);
    let (record, mut rng) = (files.record(), seeded(1));
    let (mut opens, mut no_room) = (0, 0);
    for after in (begun..=record.len()).step_by(29) {
        for variant in 0..3 {
            let _ = (fs::remove_dir_all(&folder), fs::remove_file(&ballast));
            let disk = record.disk(after, variant, &mut rng);
            for (name, bytes) in &disk.0 {
                let path = folder.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, &bytes[..]).unwrap();
            }
            let want = {
                let (s, _) = open(&ceg_store::sim::SimFiles::from_disk(disk.clone(), false)).unwrap();
                (content(&s).unwrap(), lists(&s).unwrap())
            };
            // it is a new file for the store, so its lock is there before the disk is full
            fs::write(folder.join("lock"), b"").unwrap();
            let mut f = fs::File::create(&ballast).unwrap();
            for size in [1 << 16, 1 << 12, 512, 1] {
                while f.write_all(&vec![1; size]).is_ok() {}
            }
            drop(f);
            let place = format!("a cut after {after}, disk {variant}");
            let is_right = |s: &On<Folder>, when: &str| {
                assert!((content(s).unwrap(), lists(s).unwrap()) == want, "{place}, {when}: it has something else");
            };
            match open_folder(folder.as_ref(), 1, settings()) {
                Ok((s, _)) => {
                    is_right(&s, "on the full disk");
                    opens += 1;
                }
                Err(e) if format!("{e:?}").starts_with("NoRoomForIndex") => no_room += 1,
                Err(e) => panic!("{place}: {e}"),
            }
            fs::remove_file(&ballast).unwrap();
            is_right(&open_folder(folder.as_ref(), 1, settings()).unwrap().0, "with room");
        }
    }
    let _ = fs::remove_dir_all(&folder);
    println!("{opens} open without a free byte, {no_room} have no room for the index");
    assert!(opens > 50);
}
