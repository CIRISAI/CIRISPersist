//! The lock of a store that was closed is free at once, whatever else the program does.
#![cfg(any(unix, windows))]
use ceg_store::{lock::Lock, Error};
use std::{
    fs,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// A child has a copy of every open file of its parent until it begins its own program (on Unix). While it has one
/// of the lock's file, closing that file is not enough to let the lock go.
#[test]
fn a_child_that_is_being_started_does_not_keep_the_lock() {
    let dir = std::env::temp_dir().join(format!("ceg-children-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (done, children) = (AtomicBool::new(false), AtomicU64::new(0));
    let (mut taken, mut locked, mut longest) = (0u64, 0u64, Duration::ZERO);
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
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_secs(3) {
            let (closed, mut first) = (Instant::now(), true);
            let lock = loop {
                match Lock::take(&dir) {
                    Ok(lock) => break lock,
                    Err(Error::Locked) if closed.elapsed() < Duration::from_secs(5) => {
                        locked += u64::from(std::mem::take(&mut first));
                        longest = longest.max(closed.elapsed());
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            taken += 1;
            drop(lock);
        }
        done.store(true, Ordering::Relaxed);
    });
    let children = children.into_inner();
    fs::remove_dir_all(&dir).unwrap();
    println!("taken {taken} times beside {children} children: held after a close for a while {locked} times, {longest:?} at the longest");
    assert!(taken > 100 && children > 20, "{taken}, {children}");
    assert_eq!(locked, 0, "the lock was held by nobody for {longest:?}");
}
