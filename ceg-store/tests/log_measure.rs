//! How fast it is, on real files of this machine. Not a check:
//! `cargo test --release --test log_measure -- --ignored --nocapture`, with ROWS for another number.
#![cfg(unix)]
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
