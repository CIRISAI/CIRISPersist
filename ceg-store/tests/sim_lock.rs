//! The lock of a store that was closed is free at once, whatever else the program does.
//!
//! `LOCK_SECONDS=60 cargo test --release --test sim_lock -- --nocapture` for more than a few seconds of each.
#![cfg(any(unix, windows))]
use ceg_store::{lock::Lock, Error, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// Open what is in a folder and let it go, again and again, while other threads start children. It must never be
/// `Locked`, for nobody else has it. `open` gets the folder and how often it was opened before.
fn beside_children<T>(what: &str, open: impl Fn(&Path, u64) -> Result<T>, let_go: impl Fn(T, u64)) {
    let dir: PathBuf = std::env::temp_dir().join(format!("ceg-children-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let time = Duration::from_secs(std::env::var("LOCK_SECONDS").map_or(3, |s| s.parse().unwrap()));
    let (done, children) = (AtomicBool::new(false), AtomicU64::new(0));
    let (mut opened, mut locked, mut longest) = (0u64, 0u64, Duration::ZERO);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let mut c = Command::new(std::env::current_exe().unwrap());
                    let c = c.args(["--list", "--exact", "nothing"]).stdout(Stdio::null()).stderr(Stdio::null());
                    c.status().unwrap();
                    children.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // the other threads end also when this one panics
        let _end = End(&done);
        let begin = Instant::now();
        // enough of them also where a sync is slow
        while begin.elapsed() < time || opened < 20 || children.load(Ordering::Relaxed) < 20 {
            let (closed, mut first) = (Instant::now(), true);
            let it = loop {
                match open(&dir, opened) {
                    Ok(it) => break it,
                    Err(Error::Locked) if closed.elapsed() < Duration::from_secs(5) => {
                        locked += u64::from(std::mem::take(&mut first));
                        longest = longest.max(closed.elapsed());
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            let_go(it, opened);
            opened += 1;
        }
    });
    let children = children.into_inner();
    fs::remove_dir_all(&dir).unwrap();
    println!(
        "{what}: opened {opened} times beside {children} children, Locked {locked} times, {longest:?} at the longest"
    );
    assert_eq!(locked, 0, "the {what} was held by nobody for {longest:?}");
}

struct End<'a>(&'a AtomicBool);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A child has a copy of every open file of its parent until it begins its own program (on Unix). While it has one
/// of the lock's file, closing that file is not enough to let the lock go.
#[test]
fn a_child_that_is_being_started_does_not_keep_the_lock() {
    beside_children("lock", |dir, _| Lock::take(dir), |lock, _| drop(lock));
}

/// The same for the whole store: whatever it has open, it is free when it was closed, and when it was only dropped.
#[cfg(feature = "redb")]
#[test]
fn nor_does_it_keep_a_store_that_was_closed_or_dropped() {
    use ceg_store::{
        store::{Settings, Store},
        types::{Put, Reading, Rule},
    };
    struct Nothing;
    impl Rule for Nothing {
        fn version(&self) -> u64 {
            1
        }
        fn read(&self, _: &[u8]) -> Reading {
            Reading::default()
        }
    }
    let open = |dir: &Path, n: u64| {
        // it stays small, so that there are many opens
        if n.is_multiple_of(200) {
            fs::remove_dir_all(dir).unwrap();
        }
        Store::open_folder(dir, Nothing, Settings::default()).map(|opened| opened.0)
    };
    beside_children("store", open, |store, n| {
        let mut id = [7; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        store.put(&[Put { statement: id, row: id, first_held: 1, bytes: b"a statement" }]).unwrap();
        match n % 2 {
            0 => store.close().unwrap(),
            _ => drop(store),
        }
    });
}
