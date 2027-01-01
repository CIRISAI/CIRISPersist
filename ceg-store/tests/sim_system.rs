//! The system's files and the simulated ones do the same; and one store has one process.
#![cfg(any(unix, windows))]
use ceg_store::{
    files::{check_name, Durability, File, Files, SystemFiles},
    lock::Lock,
    sim::{Rng, SimFiles},
    Error,
};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
};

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

/// The same thousands of steps on both; every answer is compared, and at the end every file.
#[test]
fn the_simulated_files_do_what_the_systems_do() {
    let dir = Dir::new("same");
    let (system, sim) = (SystemFiles::new(&dir.0).unwrap(), SimFiles::new());
    const NAMES: [&str; 5] = ["index", "log/a", "log/b", "bytes/ab/cd", "bytes/ab/ce"];
    let mut open = BTreeMap::new();
    let mut r = Rng(1);
    let mut kinds = [0; 7];
    for step in 0..6_000 {
        let name = NAMES[r.below(5) as usize];
        let kind = r.below(20).min(6) as usize;
        if kind <= 1 {
            let create = kind == 1;
            let (a, b) = (system.open(name, create).unwrap(), sim.open(name, create).unwrap());
            assert_eq!(a.is_some(), b.is_some(), "step {step}: {name}");
            if let (Some(a), Some(b)) = (a, b) {
                kinds[kind] += 1;
                open.insert(name, (a, b));
            }
            continue;
        }
        if kind == 2 {
            // closed first: Windows keeps the name of a deleted file until then
            kinds[2] += usize::from(open.remove(name).is_some());
            system.delete(name).unwrap();
            sim.delete(name).unwrap();
            continue;
        }
        let Some((a, b)) = open.get(name) else { continue };
        kinds[kind] += 1;
        let (at, len) = (r.below(6_000), r.below(3_000) as usize);
        match kind {
            3 => assert_eq!((a.sync().unwrap(), a.size().unwrap()), (b.sync().unwrap(), b.size().unwrap())),
            4 => a.truncate(at).and(b.truncate(at)).unwrap(),
            5 => {
                let bytes: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
                a.write_at(&bytes, at).unwrap();
                b.write_at(&bytes, at).unwrap();
            }
            _ => {
                let (mut x, mut y) = (vec![7; len], vec![7; len]);
                assert_eq!(a.read_at(&mut x, at).unwrap(), b.read_at(&mut y, at).unwrap(), "step {step}");
                assert_eq!(x, y, "step {step}");
            }
        }
        assert_eq!(a.size().unwrap(), b.size().unwrap(), "step {step}");
    }
    assert!(kinds.iter().all(|n| *n > 50), "{kinds:?}");
    // what is listed is the same too, but for folders with nothing in them, which the simulated disk has not
    for folder in ["", "log", "bytes", "bytes/ab", "bytes/none"] {
        let list = |names: Option<Vec<String>>| {
            let mut names = names.unwrap();
            names.retain(|n| {
                let at = format!("{folder}/{n}");
                NAMES
                    .iter()
                    .any(|name| name.starts_with(at.trim_start_matches('/')) && sim.disk().0.contains_key(*name))
            });
            names.sort();
            names
        };
        assert_eq!(list(system.names(folder).unwrap()), list(sim.names(folder).unwrap()), "{folder}");
    }
    let disk = sim.disk();
    for name in NAMES {
        let real = fs::read(dir.0.join(name)).ok();
        assert_eq!(real.as_ref(), disk.0.get(name).map(|c| &**c), "{name}");
    }
}

#[test]
fn a_volume_says_what_is_free_and_that_a_sync_holds() {
    let dir = Dir::new("free");
    let files = SystemFiles::new(&dir.0).unwrap();
    files.open("a", true).unwrap().unwrap().sync().unwrap();
    assert!(files.free_space().unwrap().is_some_and(|n| n > 0));
    assert_eq!(files.durability(), Durability::Synced);
}

#[test]
fn only_names_every_system_can_have() {
    for name in ["lock", "log-00000001", "bytes/ab/cd.x", &"a".repeat(96), "com", "common", "null", ".a"] {
        assert!(check_name(name).is_ok(), "{name}");
    }
    let long = "a".repeat(97);
    for name in
        ["", "/a", "a/", "a//b", "..", "a/../b", ".", "a.", "A", "a b", "a\\b", "a:b", "é", "nul", "x/com1.log", &long]
    {
        assert!(check_name(name).is_err(), "{name}");
        let dir = Dir::new("names");
        assert!(matches!(SystemFiles::new(&dir.0).unwrap().open(name, true), Err(Error::Invalid(_))));
        assert!(matches!(SimFiles::new().open(name, true), Err(Error::Invalid(_))));
    }
}

/// Not a test of its own: with the folder given it is the other process, and holds the lock until it is killed.
#[test]
fn the_other_process() {
    let Ok(dir) = std::env::var("CEG_LOCK_THIS") else { return };
    let _lock = Lock::take(dir.as_ref()).unwrap();
    println!("\nheld");
    std::thread::sleep(std::time::Duration::from_secs(60));
}

fn other_process(dir: &Dir) -> Child {
    let mut c = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_other_process", "--nocapture"])
        .env("CEG_LOCK_THIS", &dir.0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = BufReader::new(c.stdout.take().unwrap());
    assert!(out.lines().any(|l| l.unwrap() == "held"), "the other process did not get the lock");
    c
}

#[test]
fn a_second_process_waits_and_a_dead_one_holds_nothing() {
    let dir = Dir::new("lock");
    let files = SystemFiles::new(&dir.0).unwrap();
    let mut other = other_process(&dir);
    assert!(matches!(files.lock(), Err(Error::Locked)));
    // killed, not ended in order
    other.kill().unwrap();
    other.wait().unwrap();
    let mine = files.lock().unwrap();
    assert!(matches!(files.lock(), Err(Error::Locked)), "the same process took it twice");
    drop(mine);
    files.lock().unwrap();
}

/// `/dev/full` is a file whose disk is always full.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_has_an_error_of_its_own() {
    let f = SystemFiles::new("/dev").unwrap().open("full", false).unwrap().unwrap();
    assert!(matches!(f.write_at(b"x", 0), Err(Error::Full)));
}

#[test]
fn the_names_in_a_folder() {
    let dir = Dir::new("listed");
    let files = SystemFiles::new(&dir.0).unwrap();
    let list = |folder| {
        let mut names = files.names(folder).unwrap().unwrap();
        names.sort();
        names
    };
    for name in ["index", "bytes/ab/one", "bytes/ab/two", "bytes/cd/one"] {
        files.open(name, true).unwrap().unwrap();
    }
    assert_eq!(list(""), ["bytes", "index"]);
    assert_eq!(list("bytes"), ["ab", "cd"]);
    assert_eq!(list("bytes/ab"), ["one", "two"]);
    assert!(list("bytes/ef").is_empty() && list("not/there").is_empty());
    files.delete("bytes/ab/one").unwrap();
    // names that the store cannot have made, and `open` would refuse
    for name in ["Thumbs.db", "a file", &"x".repeat(100)] {
        fs::write(dir.0.join("bytes/ab").join(name), "x").unwrap();
    }
    #[cfg(target_os = "linux")]
    fs::write(dir.0.join("bytes/ab").join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff")), "x")
        .unwrap();
    assert_eq!(list("bytes/ab"), ["two"]);
    // everything listed can be asked for
    files.open("bytes/ab/two", false).unwrap().unwrap();
    for folder in ["..", "/", "bytes/", "Bytes"] {
        assert!(matches!(files.names(folder), Err(Error::Invalid(_))), "{folder}");
        assert!(matches!(SimFiles::new().names(folder), Err(Error::Invalid(_))), "{folder}");
    }
}

/// A deleted file that somebody still has open. On Unix its name is gone at once. On Windows that is so where the
/// system deletes as POSIX has it; elsewhere the name may stay until the file is closed, and opening it is an error
/// and not `None`. The contract allows both. This says which it is, and that nothing is left after the close.
#[test]
fn the_name_of_a_deleted_file_that_is_open() {
    let dir = Dir::new("deleted");
    let files = SystemFiles::new(&dir.0).unwrap();
    let open = files.open("d/a", true).unwrap().unwrap();
    open.write_at(b"x", 0).unwrap();
    let deleted = files.delete("d/a");
    let listed = !files.names("d").unwrap().unwrap().is_empty();
    let again = files.open("d/a", false).map(|f| f.is_some());
    println!("deleted while it is open: {deleted:?}, listed {listed}, opened again: {again:?}");
    if cfg!(unix) {
        assert!(deleted.is_ok() && !listed && matches!(again, Ok(false)));
    }
    assert!(!matches!(again, Ok(true)) || deleted.is_err(), "a deleted file was opened");
    drop(open);
    files.delete("d/a").unwrap();
    assert!(files.names("d").unwrap().unwrap().is_empty());
}
