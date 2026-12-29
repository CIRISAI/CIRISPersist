//! How far the word of what is confirmed is behind on a real file system: what of it has left the system's memory. The file's own
//! block is read from the volume under the mount, so this needs one that is a file: as root,
//!
//! ```text
//! truncate -s 600M $LAG/i; mkfs.ext4 -q $LAG/i; mkdir $LAG/m; mount -o loop $LAG/i $LAG/m
//! LAG=.. RATE=10 SECS=100 cargo test --release --test proof_lag -- --ignored --nocapture
//! ```
//!
//! `RATE`: commits a second. `BURST=10`: so many commits and then 12 s of nothing, over and over; `NOTE=1`: and the host calls
//! `Store::note_the_end` 2 s after the last of them.
#![cfg(all(feature = "redb", target_os = "linux"))]
mod store_common;
use ceg_store::{store::Settings, types::Put};
use std::{
    collections::HashMap,
    fs::File,
    os::unix::fs::FileExt,
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        Mutex,
    },
    time::{Duration, Instant},
};
use store_common::*;

/// The least that the store promises: a sync at each 32nd commit.
const MOST: u64 = 31;

#[test]
#[ignore = "needs a volume that is a file: see the top"]
fn how_far_the_word_is_behind() {
    let (rate, secs, burst, note) = (env("RATE", 10), env("SECS", 100), env("BURST", 0), env("NOTE", 0) > 0);
    let base = std::env::var("LAG").expect("LAG is the folder with the volume `i`, mounted at `m`");
    let folder = std::path::PathBuf::from(format!("{base}/m/store"));
    std::fs::create_dir_all(&folder).unwrap();
    let (s, _) = open_folder(&folder, 1, Settings::default()).unwrap();
    let put = |k: u64| s.put(&[Put { statement: id(k), row: id(k), first_held: 1, bytes: &[7; 600] }]).unwrap();
    put(1);
    assert!(Command::new("sync").status().unwrap().success());
    let name = ["confirmed", "log/confirmed"].map(|n| folder.join(n)).into_iter().find(|n| n.exists()).unwrap();
    let live = File::open(&name).unwrap();
    // where it lies: "0:  0..  7:  272384..  272391:  8: last,eof", in sectors
    let out = Command::new("filefrag").args(["-v", "-b512"]).arg(&name).output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    let first = out.lines().find(|l| l.trim_start().starts_with("0:")).expect("filefrag says where it is");
    let sector: u64 = first.split(':').nth(2).unwrap().split("..").next().unwrap().trim().parse().unwrap();
    let volume = File::open(format!("{base}/i")).unwrap();
    let len = live.metadata().unwrap().len() as usize;
    let read = |f: &File, at: u64| -> Vec<Vec<u8>> {
        let mut b = vec![0; len];
        f.read_exact_at(&mut b, at).unwrap();
        b.chunks(512).map(<[u8]>::to_vec).collect()
    };
    assert_eq!(read(&live, 0), read(&volume, sector * 512), "this is not where the file lies");

    // each word by the commit that wrote it
    let (words, n, last_put) = (Mutex::new(HashMap::new()), AtomicU64::new(1), Mutex::new(Instant::now()));
    let (over, began) = (AtomicU64::new(0), Instant::now());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            // at any time, and where nothing was written for 3 s
            let (mut most, mut quiet, mut looks, mut in_quiet) = (0, 0, 0u64, 0u64);
            while over.load(SeqCst) == 0 {
                let (now, still) = (n.load(SeqCst), last_put.lock().unwrap().elapsed() > Duration::from_secs(3));
                let there = read(&volume, sector * 512);
                let newest = there.iter().filter_map(|w| words.lock().unwrap().get(w).copied()).max().unwrap_or(1);
                let behind = now.saturating_sub(newest);
                (most, looks) = (most.max(behind), looks + 1);
                if still {
                    (quiet, in_quiet) = (quiet.max(behind), in_quiet + 1);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let commits = n.load(SeqCst);
            println!(
                "{rate} a second, burst {burst}, note {note}: {commits} commits in {:.0} s; at most {most} behind ({looks} looks), \
                 {quiet} when nothing was written for 3 s ({in_quiet} looks)",
                began.elapsed().as_secs_f64()
            );
            // one more: a commit whose word is being written when this looks
            assert!(most <= MOST + 1 && !(note && quiet > 0));
        });
        let (mut k, mut next) = (1, Instant::now());
        while began.elapsed().as_secs() < secs {
            k += 1;
            put(k);
            read(&live, 0).into_iter().for_each(|w| _ = words.lock().unwrap().entry(w).or_insert(k));
            n.store(k, SeqCst);
            *last_put.lock().unwrap() = Instant::now();
            next += Duration::from_secs_f64(1.0 / rate as f64);
            if burst > 0 && k % burst == 0 {
                std::thread::sleep(Duration::from_secs(2));
                if note {
                    s.note_the_end().unwrap();
                }
                std::thread::sleep(Duration::from_secs(10));
                next = Instant::now();
            }
            std::thread::sleep(next.saturating_duration_since(Instant::now()));
        }
        over.store(1, SeqCst);
    });
    s.close().unwrap();
}
