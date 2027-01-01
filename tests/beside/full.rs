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
use super::reads::{Ans, Read};
use super::run::Stats;
use super::world::{Op, Step};
use ciris_persist::federation::edition2::names::RowId;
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
    ///
    /// With `BESIDE_NO_DAMAGE` it always has room, and the test has to fail.
    pub fn is_full(&self, full: bool) {
        if std::env::var("BESIDE_NO_DAMAGE").is_ok() {
            return;
        }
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

fn nothing_to_do(a: &Ans) -> bool {
    matches!(a, Ans::Text(s) if s == "Ok(false)"
        || (s.contains("AlreadyHeld(") && !s.contains("Stored(")))
}

fn not_held(a: &Ans) -> bool {
    matches!(a, Ans::Text(s) if s.contains("BytesNotHeld"))
}

/// Does side B know each start of the machine that side A knows, and more?
fn knows_each_start(a: &Ans, b: &Ans) -> bool {
    let starts = |x: &Ans| -> Vec<String> {
        let Ans::Text(s) = x else { return Vec::new() };
        let all = s.split("boot").skip(1);
        all.map(|r| r.chars().filter(char::is_ascii_hexdigit).take(32).collect())
            .collect()
    };
    let (a, b) = (starts(a), starts(b));
    !a.is_empty() && a.len() < b.len() && a.iter().all(|s| b.contains(s))
}

/// Can side A not say whether a halt stands, for want of room, while side B can?
fn a_cannot_note_it(pair: &mut Pair, stats: &mut Stats) -> bool {
    let q = super::reads::read("halt_in_force", &[], &[], &[]);
    let (a, b) = pair.one(&q, stats);
    no_room(&a) && !no_room(&b)
}

/// Has a halt's fuse run out by the clock, and side B says so and side A does not?
/// Then A had no room to note the time that went by before it was started again.
fn a_lost_time(pair: &mut Pair, stats: &mut Stats) -> bool {
    let q = super::reads::read("halt_in_force", &[], &[], &[]);
    let (Ans::Text(a), Ans::Text(b)) = pair.one(&q, stats) else {
        return false;
    };
    let number = |after: &str| -> Option<i64> {
        let s = a.split_once(after)?.1;
        let end = s.find(|c: char| !c.is_ascii_digit())?;
        s[..end].parse().ok()
    };
    let (since, fuse) = (number("received_ms: Some("), number("fuse_secs: "));
    let over = |(since, fuse): (i64, i64)| pair.now_ms() > since + fuse * 1_000;
    b == "Ok(None)" && since.zip(fuse).is_some_and(over)
}

/// The same answer but for the places of statements.
pub fn without_places(a: &Ans) -> Ans {
    let Ans::Text(s) = a else { return a.clone() };
    let mut parts = s.split("first_held_us: Some(");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for p in parts {
        out.push_str("first_held_us: Some(");
        out.push_str(p.trim_start_matches(|c: char| c.is_ascii_digit()));
    }
    Ans::Text(out)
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
    /// The steps that erase something: they come last in the stretch.
    erase: Vec<Step>,
    /// One side has done something that the other has not: no read is compared
    /// until both did all.
    apart: bool,
    /// Side B noted the clock of a halt while side A had no room for that.
    noted: bool,
    /// By kind of step: how often both took it, only A, only B, neither.
    took: BTreeMap<String, [u64; 4]>,
    /// The reads: when, and what came of them; by name those that a side could
    /// not answer for want of room.
    reads: BTreeMap<(&'static str, String), u64>,
}

const HALTS: [&str; 4] = [
    "halt_latch",
    "active_halt",
    "halt_in_force",
    "accord_history",
];

/// The reads that show the place of a statement in the order in which a store took
/// them.
pub const PLACES: [&str; 6] = [
    "first_held",
    "first_held_each",
    "statements_since",
    "statement_ids_since",
    "changed_since",
    "changed_since_foreign",
];

fn erases(op: &Op) -> bool {
    if let Op::Own(o) = op {
        return ["\"lapse\"", "\"not_seen_since\"", "\"prune\""]
            .iter()
            .any(|w| o.contains(w));
    }
    matches!(
        op,
        Op::Cut(_)
            | Op::WithdrawalSweep
            | Op::Takedown(_)
            | Op::Remove(..)
            | Op::TakedownSweep
            | Op::Purge(..)
            | Op::Finalize(_)
            | Op::Forget(..)
            | Op::Undial(_)
    )
}

impl Stretch {
    pub fn give(&mut self, pair: &mut Pair, s: &Step) {
        if erases(&s.op) {
            // It comes last, and the clock goes on.
            pair.time_is(s.now_ms);
            self.erase.push(s.clone());
        } else {
            self.now(pair, s);
        }
    }

    fn now(&mut self, pair: &mut Pair, s: &Step) {
        // The world's own opens and kills wait: `at_the_end` has its own.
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
        // Side B can say that there is nothing to do where SQLite fails at the look.
        let nothing_to_do = at == 2 && said[1].as_ref().is_some_and(nothing_to_do);
        self.apart |= (took[0] != took[1] && !nothing_to_do) || (differ && took[0]);
        // A step that erases goes from row to row, each a change of its own: refused
        // at the third it has taken two, where the other side had no room for one.
        self.apart |= erases(&s.op) && took != [true, true];
        // A door can write the statement and then have no room for the next: a refused
        // step may move the generation only where something of it was written. So the
        // row has to be another one on side B, or the reads after this must be equal.
        let row = s.op.statement().and_then(RowId::of_statement);
        if let (3, Some(row)) = (at, row) {
            let q = super::reads::read("voices", &[row], &[], &[]);
            let (a, b) = pair.one(&q, &mut Stats::default());
            if a != b && !no_room(&a) && !no_room(&b) {
                let kind = "a part of a refused step was written on B".to_owned();
                *self.reads.entry(("while it is full", kind)).or_default() += 1;
                self.apart = true;
                pair.places_apart = true;
            }
        }
        pair.places_apart |= s.op.statement().is_some() && took[0] != took[1];
        for i in [0, 1] {
            // A small record of the node's own rests on nothing, and counts twice if
            // it is given twice.
            let own = matches!(s.op, Op::Own(_));
            let rests = owes[i] && !own && (differ || (owes[1 - i] && nothing_done));
            if !took[i] || rests {
                self.refused[i].push(s.clone());
            }
        }
        if std::env::var("BESIDE_TELL").is_ok() || at == 1 || at == 2 {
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

    /// Compare these reads. One that a side cannot answer for want of room is
    /// counted by name and ends nothing.
    pub fn read(
        &mut self,
        pair: &mut Pair,
        reads: &[Read],
        stats: &mut Stats,
        when: &'static str,
    ) -> Option<(Read, Ans, Ans)> {
        if self.apart {
            *self.reads.entry((when, "not compared".into())).or_default() += reads.len() as u64;
            return None;
        }
        for q in reads {
            let (a, b) = pair.one(q, stats);
            stats.reads += 1;
            let what = match (no_room(&a), no_room(&b)) {
                (true, true) => format!("{}: no room on both", q.name),
                (true, false) => format!("{}: no room on A alone", q.name),
                (false, true) => format!("{}: NO ROOM ON B ALONE", q.name),
                // Whether the bytes are held is a read that SQLite cannot make then, and
                // its gate takes that for "not held".
                (false, false) if when != "after it" && a != b && not_held(&a) && !not_held(&b) => {
                    format!("{}: A says not held, for it cannot read", q.name)
                }
                // The clock of a halt notes the time and each start of the machine.
                // SQLite cannot write the note, and says so where it is asked for it.
                (false, false)
                    if ["halt_latch", "active_halt"].contains(&q.name)
                        && when != "after it"
                        && a != b
                        && (knows_each_start(&a, &b) || a_cannot_note_it(pair, stats)) =>
                {
                    self.noted = true;
                    "a halt's clock: B notes what A has no room for".into()
                }
                // The time that A could not note is lost there at the next start, so
                // its fuse is longer from then on, and the two are two worlds.
                (false, false)
                    if HALTS.contains(&q.name)
                        && pair.differ(q, &a, &b)
                        && (self.noted || a_lost_time(pair, stats)) =>
                {
                    pair.ended = true;
                    "a halt's clock: another time is left, the world ends".into()
                }
                (false, false) if pair.differ(q, &a, &b) => {
                    return Some((q.clone(), a, b));
                }
                (false, false) => "equal".into(),
            };
            if no_room(&b) {
                println!("  side B cannot read {}: {b:?}", q.to_json());
            }
            *self.reads.entry((when, what)).or_default() += 1;
        }
        None
    }

    /// The end of the stretch: a start on the full disk and every read, then
    /// what erases, then room. In half of the worlds both are killed on the full
    /// disk and there is room when they start again. At last each side is given
    /// what it refused.
    pub fn at_the_end(
        &mut self,
        pair: &mut Pair,
        all: &[Read],
        stats: &mut Stats,
        kill: bool,
    ) -> Option<(Read, Ans, Ans)> {
        pair.was_full = true;
        let there = pair.kill_both(|_| ());
        println!("  a start on a full disk: A {}, B {}", there[0], there[1]);
        // What is still owed to a withdrawal is carried out at a start. The new store
        // has room for that where SQLite has none.
        let purges = super::reads::read("purge_executions_since", &[], &[], &[100_000]);
        let (a, b) = pair.one(&purges, stats);
        if there == [true, true] && a != b && !no_room(&a) && !no_room(&b) {
            println!("  at the start side B erased what SQLite had no room to erase");
            self.apart = true;
        }
        if there == [true, true] {
            let found = self.read(pair, all, stats, "after a start on a full disk");
            if found.is_some() {
                return found;
            }
        } else {
            // Room for the start, and full again.
            pair.disks_are_full(false);
            pair.start_again(there);
            pair.disks_are_full(true);
        }
        let lapse = |s: &Step| matches!(&s.op, Op::Own(o) if o.contains("lapse"));
        let lapses = self.erase.iter().any(lapse);
        let (erasing, opened) = (self.erase.len() as u64, there == [true, true]);
        for s in std::mem::take(&mut self.erase) {
            self.now(pair, &s);
        }
        if kill {
            let there = pair.kill_both(|p| p.disks_are_full(false));
            assert_eq!(there, [true, true], "both open when there is room");
        } else {
            pair.disks_are_full(false);
            // What a start would do for SQLite now.
            let now_ms = pair.now_ms();
            let sweep = Step {
                n: u64::MAX,
                now_ms,
                what: "a sweep, for there is room".into(),
                op: Op::WithdrawalSweep,
            };
            pair.act_on(&sweep, [true, true]);
        }
        let marks = self.refused[0].iter().filter(|s| s.op == Op::Mark);
        let marks: Vec<Step> = marks.cloned().collect();
        for (i, mut steps) in std::mem::take(&mut self.refused).into_iter().enumerate() {
            // What erases came last, and has its own place in the world.
            steps.sort_by_key(|s| s.n);
            steps.retain(|s| s.op != Op::Mark);
            println!(
                "  side {} is given {} steps again",
                ["A", "B"][i],
                steps.len()
            );
            for s in steps {
                let mut said = pair.act_on(&s, [i == 0, i == 1]);
                let said = said[i].take().expect("an answer");
                if std::env::var("BESIDE_TELL").is_ok_and(|t| t == "steps") {
                    println!("  again on {i}, {} {}: {said:?}", s.n, s.what);
                }
                if no_room(&said) {
                    let q = Read {
                        name: "no room after there is room",
                        r: Vec::new(),
                        k: Vec::new(),
                        n: Vec::new(),
                    };
                    let ok = Ans::Text(s.what.clone());
                    return Some(if i == 0 { (q, said, ok) } else { (q, ok, said) });
                }
            }
        }
        // A place in the changes means the same on both only now.
        for mark in &marks {
            pair.act_on(mark, [true, true]);
        }
        self.apart = false;
        if pair.places_apart && lapses {
            // A row lapses so long after it was first held, and that is its place.
            let q = super::reads::read("held_rows", &[], &[], &[1_000]);
            let (a, b) = pair.one(&q, stats);
            if a != b {
                let what = "a row lapsed by another place, the world ends".to_owned();
                *self.reads.entry(("after it", what)).or_default() += 1;
                pair.ended = true;
            }
        }
        let mut count = |what: &str, n: u64| {
            let kind = ("(full disk)", what.to_owned());
            *stats.by_kind.entry(kind).or_default() += n;
        };
        count(
            "steps refused by both",
            self.took.values().map(|t| t[3]).sum(),
        );
        count("steps that erase, given", erasing);
        count("starts on a full disk, both open", u64::from(opened));
        let equal = self.reads.iter().filter(|((_, what), _)| what == "equal");
        count("reads equal while it is full", equal.map(|(_, n)| n).sum());
        println!("  took: both, only A, only B, neither: {:?}", self.took);
        println!("  reads: {:?}", self.reads);
        if pair.ended {
            return None;
        }
        self.read(pair, all, stats, "after it")
    }
}
