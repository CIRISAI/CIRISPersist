//! Both disks are full for a stretch in the middle of a world.
//!
//! Each side's folder is a file system of its own in memory (`tmpfs`), which is
//! made as small as what lies in it, and larger again after the stretch. That
//! needs the right to mount, so the test is one of those that are asked for.
//!
//! A step that a side refused for want of room is given to that side again after
//! the stretch, in the order and at the time of the world. So is a later step
//! whose answer rested on a refused one. If a refused write left nothing behind, the two then hold the same and the rest of the world
//! goes on as if there had been no stretch.

use super::pair::Pair;
use super::reads::Ans;
use super::world::{Op, Step};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const LARGE: &str = "2g";

pub struct SmallDisk(PathBuf);

impl SmallDisk {
    pub fn at(folder: &Path) -> SmallDisk {
        let size = format!("size={LARGE}");
        mount(&["-t", "tmpfs", "-o", &size, "tmpfs"], folder);
        SmallDisk(folder.to_owned())
    }

    /// As small as what lies in it, or large.
    pub fn is_full(&self, full: bool) {
        if full {
            self.no_room_in_the_wal();
        }
        let size = if full {
            let mut df = Command::new("df");
            df.args(["-B1", "--output=used"]).arg(&self.0);
            let out = df.output().expect("df runs").stdout;
            let out = String::from_utf8(out).expect("text");
            out.lines().last().expect("a line").trim().to_owned()
        } else {
            LARGE.to_owned()
        };
        mount(&["-o", &format!("remount,size={size}")], &self.0);
    }
}

impl SmallDisk {
    /// SQLite writes over the parts of its log file (the WAL) that it needs no
    /// more, so on a full disk it goes on for a while. Here that file is empty
    /// when the disk is full, so that SQLite wants room at its next write.
    fn no_room_in_the_wal(&self) {
        let db = self.0.join("a.db");
        if db.exists() {
            let c = rusqlite::Connection::open(db).expect("the file opens");
            c.busy_timeout(std::time::Duration::from_secs(10))
                .expect("a time to wait");
            let busy: i64 = c
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
                .expect("a checkpoint");
            assert_eq!(busy, 0, "somebody reads the log file");
        }
    }
}

impl Drop for SmallDisk {
    fn drop(&mut self) {
        // The side may still hold a file there; the folder goes at once all the same.
        let _ = Command::new("umount").arg("-l").arg(&self.0).status();
    }
}

fn mount(args: &[&str], at: &Path) {
    let done = Command::new("mount").args(args).arg(at).status();
    assert!(
        done.is_ok_and(|s| s.success()),
        "mount {args:?} at {}",
        at.display()
    );
}

/// Does this answer say that there was no room?
fn no_room(a: &Ans) -> bool {
    const SAYS: [&str; 4] = [
        "disk is full",
        "No space left",
        "stopped by an earlier error",
        "StorageFull",
    ];
    matches!(a, Ans::Text(s) if SAYS.iter().any(|w| s.contains(w)))
}

/// What each side refused in the stretch.
#[derive(Default)]
pub struct Stretch {
    refused: [Vec<Step>; 2],
    /// By kind of step: how often both took it, only A, only B, neither.
    took: BTreeMap<String, [u64; 4]>,
}

impl Stretch {
    pub fn give(&mut self, pair: &mut Pair, s: &Step) {
        // A side is not started on a full disk here.
        let wait = matches!(s.op, Op::Mark | Op::Reopen | Op::Kill);
        let said = if wait {
            [None, None]
        } else {
            pair.act_on(s, [true, true])
        };
        let took = [0, 1].map(|i| said[i].as_ref().is_some_and(|a| !no_room(a)));
        let at = match took {
            [true, true] => 0,
            [true, false] => 1,
            [false, true] => 2,
            [false, false] => 3,
        };
        if !wait {
            self.took.entry(s.op.kind()).or_default()[at] += 1;
        }
        // An answer can rest on a step that was refused before: "no such file". So
        // where the two differ the side that owes something is given the step again,
        // and where both owe something, each step that did nothing.
        let owes = [0, 1].map(|i| !self.refused[i].is_empty());
        let differ = said[0] != said[1];
        let nothing_done = matches!(&said[0], Some(Ans::Text(s)) if !s.starts_with("Ok("));
        for i in [0, 1] {
            let rests = owes[i] && (differ || (owes[1 - i] && nothing_done));
            if !took[i] || rests {
                self.refused[i].push(s.clone());
            }
        }
        if std::env::var("BESIDE_TELL").is_ok() {
            let say = |a: &Option<Ans>| {
                let s = a.as_ref().map_or("not given".into(), |a| format!("{a:?}"));
                s.chars().take(230).collect::<String>()
            };
            println!(
                "  full, {} {}\n    A {}\n    B {}",
                s.n,
                s.what,
                say(&said[0]),
                say(&said[1])
            );
        }
    }

    pub fn after(&mut self, pair: &mut Pair) {
        for (i, steps) in std::mem::take(&mut self.refused).into_iter().enumerate() {
            println!(
                "  side {} is given {} steps again",
                ["A", "B"][i],
                steps.len()
            );
            for s in steps {
                let mut said = pair.act_on(&s, [i == 0, i == 1]);
                let said = said[i].take().expect("an answer");
                assert!(
                    !no_room(&said),
                    "no room after there is room: {} {said:?}",
                    s.what
                );
            }
        }
        println!("  took: both, only A, only B, neither: {:?}", self.took);
    }
}
