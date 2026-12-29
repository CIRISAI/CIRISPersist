//! How fast it is, on real files of this machine. Not a check:
//! `cargo test --release --test log_measure -- --ignored --nocapture`, with ROWS for another number.
#![cfg(unix)]
mod log_common;
use ceg_store::{
    files::{Durability, File, Files},
    log::{Log, Settings},
    types::{Id, Position, Put, Reading, Rule},
    Error, Result,
};
use std::{fs, os::unix::fs::FileExt, path::PathBuf, sync::Arc, time::Instant};

struct Folder(PathBuf);
struct OneFile(fs::File);

impl Files for Folder {
    type File = OneFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<OneFile>> {
        match fs::OpenOptions::new().read(true).write(true).create(create).truncate(false).open(self.0.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            f => Ok(Some(OneFile(f?))),
        }
    }
    fn delete(&self, name: &str) -> Result<()> {
        Ok(fs::remove_file(self.0.join(name))?)
    }
    // no test asks this one
    fn names(&self, _: &str) -> Result<Option<Vec<String>>> {
        Ok(None)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    fn durability(&self) -> Durability {
        Durability::Synced
    }
}

impl File for OneFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match self.0.read_at(&mut buf[n..], at + n as u64)? {
                0 => break,
                m => n += m,
            }
        }
        Ok(n)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_all_at(buf, at).map_err(Error::Io)
    }
    fn sync(&self) -> Result<()> {
        Ok(self.0.sync_data()?)
    }
    fn truncate(&self, len: u64) -> Result<()> {
        Ok(self.0.set_len(len)?)
    }
    fn size(&self) -> Result<u64> {
        Ok(self.0.metadata()?.len())
    }
}

struct NoRule;
impl Rule for NoRule {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, _: &[u8]) -> Reading {
        Reading::default()
    }
}

#[test]
#[ignore = "a measurement, not a check"]
fn measure() {
    let rows: u64 = std::env::var("ROWS").map_or(100_000, |r| r.parse().unwrap());
    let dir = std::env::temp_dir().join(format!("ceg-log-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let files = Arc::new(Folder(dir.clone()));
    let id = |n: u64| {
        let mut id: Id = [0; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        id
    };
    let open = |covers| {
        let t = Instant::now();
        let log = Log::open(files.clone(), Settings::default(), covers).unwrap().0;
        (log, t.elapsed())
    };
    let mut log = open(Default::default()).0;
    let bytes = vec![0x5a; 4500];
    let put = |n| Put { statement: id(n), row: id(n), first_held: n, bytes: &bytes };
    let (t, mut at) = (Instant::now(), vec![]);
    for n in (0..rows).step_by(64) {
        let puts: Vec<_> = (n..rows.min(n + 64)).map(put).collect();
        at.extend(log.put(&puts, &NoRule).unwrap().entries.iter().map(|e| e.at));
    }
    println!("{rows} rows of 4500 bytes, 64 in a commit: {:?}", t.elapsed());
    let (t, from) = (Instant::now(), log.covers().0);
    (0..200).for_each(|n| at.push(log.put(&[put(rows + n)], &NoRule).unwrap().entries[0].at));
    let to = log.covers().0;
    println!("200 rows alone: {:?} each", t.elapsed() / 200);
    if from.segment == to.segment {
        println!("bytes in the log for each: {}", (to.offset - from.offset) / 200);
    }
    let covers = log.covers();
    drop(log);
    println!("open with the index at the end: {:?}", open(covers).1);
    println!("open with the index 200 rows behind: {:?}", open((from, covers.1)).1);
    let (log, took) = open((Position::default(), Position::default()));
    println!("open without an index: {took:?}, {} segments", log.segments());
    let (t, mut n) = (Instant::now(), 0);
    let tell = &mut |c: ceg_store::index::Commit| {
        n += c.entries.len();
        Ok(())
    };
    log.walk((Position::default(), Position::default()), &NoRule, tell).unwrap();
    println!("walk over all {n}: {:?}", t.elapsed());
    let t = Instant::now();
    for i in 0..100_000u64 {
        let n = i * 7919 % rows;
        assert!(log.statement(at[n as usize], &id(n)).unwrap().bytes.is_some());
    }
    println!("one statement by its place: {:?}", t.elapsed() / 100_000);
    fs::remove_dir_all(dir).unwrap();
}

/// What one piece costs as a file of its own, and what the same bytes cost as a statement in the log.
/// Operations are counted on the simulated disk, times and bytes on real files in `TMPDIR`.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_pieces() {
    use ceg_store::{files::SystemFiles, log::PIECES, sim::SimFiles, types::At};
    use log_common::{Mem, Model, Op, Pieces};
    let count = |files: &Mem, from: usize| {
        let ops = files.trace().split_off(from);
        let (mut w, mut s, mut b) = (0, 0, 0);
        for op in &ops {
            match op {
                Op::Write(_, _, x) => (w, b) = (w + 1, b + x.len()),
                Op::Sync(_) => s += 1,
                _ => {}
            }
        }
        format!("{w} writes, {s} syncs of a file, {b} bytes")
    };
    // what the system says this process gave to the disk; Linux only
    let given = || {
        let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
        let line = io.lines().find_map(|l| l.strip_prefix("write_bytes: ")).map(str::to_owned);
        line.and_then(|l| l.parse::<u64>().ok()).unwrap_or(0)
    };
    for len in [4096usize, 1 << 20] {
        println!("--- {len} bytes");
        let bytes: Vec<u8> = (0..len).map(|i| ((i * 7919) >> 5) as u8).collect();
        let files = Mem::default();
        let (mut log, mut m) =
            (Log::open(Arc::new(files.clone()), Settings::default(), Default::default()).unwrap().0, Model::default());
        let from = files.ops();
        m.add(&log.put_whole(&[1; 32], len as u64, &mut &bytes[..], &|s, k| m.fact(s, k)).unwrap());
        println!("a piece, put: {}", count(&files, from));
        let from = files.ops();
        m.add(&log.remove_piece(&[1; 32], &|s, k| m.fact(s, k)).unwrap());
        println!("a piece, removed: {}", count(&files, from));
        let from = files.ops();
        let put = Put { statement: [1; 32], row: [1; 32], first_held: 1, bytes: &bytes };
        log.put(&[put], &NoRule).unwrap();
        println!("in the log, put: {}", count(&files, from));
        // with the syncs of folders, which the disk above does not count
        let sim = SimFiles::new();
        let mut log = Log::open(Arc::new(sim.clone()), Settings::default(), Default::default()).unwrap().0;
        let from = sim.operations();
        log.put_whole(&[1; 32], len as u64, &mut &bytes[..], &|_, _| Ok(None::<At>)).unwrap();
        println!(
            "a piece, put: {} operations with making the file, cutting it and syncing its folder",
            sim.operations() - from
        );

        let dir = std::env::temp_dir().join(format!("ceg-pieces-{}", std::process::id()));
        let mut log =
            Log::open(Arc::new(SystemFiles::new(&dir).unwrap()), Settings::default(), Default::default()).unwrap().0;
        let mut m = Model::default();
        let n = 300u64;
        let id = |i: u64| -> Id {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i * 0x9E37_79B9_7F4A_7C15).to_le_bytes());
            id
        };
        let time = |what: &str, f: &mut dyn FnMut(u64)| {
            let (t, b) = (Instant::now(), given());
            (0..n).for_each(&mut *f);
            println!("{what}: {:?} each, {} bytes to the disk each", t.elapsed() / n as u32, (given() - b) / n);
        };
        time("a piece, put", &mut |i| {
            let c = log.put_whole(&id(i), len as u64, &mut &bytes[..], &|s, k| m.fact(s, k)).unwrap();
            m.add(&c);
        });
        time("a piece, read", &mut |i| {
            let at = m.fact(PIECES, &id(i)).unwrap().unwrap();
            assert_eq!(log.read_piece(at, &id(i), 0, len).unwrap().len(), len);
        });
        time("a piece, removed", &mut |i| {
            let c = log.remove_piece(&id(i), &|s, k| m.fact(s, k)).unwrap();
            m.add(&c);
        });
        let mut at = vec![];
        time("in the log, put", &mut |i| {
            let put = Put { statement: id(i), row: id(i), first_held: 1, bytes: &bytes };
            at.push(log.put(&[put], &NoRule).unwrap().entries[0].at);
        });
        time("in the log, read", &mut |i| assert!(log.statement(at[i as usize], &id(i)).unwrap().bytes.is_some()));
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }
}
