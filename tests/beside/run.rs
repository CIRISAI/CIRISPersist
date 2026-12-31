//! Run a world into two stores, and make a difference short.

use super::idle::Heard;
use super::pair::{Base, Pair};
use super::planted::Plant;
use super::reads::{read, Ans, Read};
use super::rng::Rng;
use super::rules::LeaveOut;
use super::seen::{Seen, Touch};
use super::world::{begins_with_genesis, Door, Op, Step, World, T0};
use ciris_persist::federation::edition2::names::RowId;
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// What to run.
#[derive(Clone, Debug)]
pub struct Setup {
    pub a: Base,
    pub b: Base,
    /// A difference planted around side B.
    pub plant: Option<Plant>,
    pub seed: u64,
    pub steps: u64,
    /// Random reads of the store after each step, beside those the step can have
    /// changed. (Of the readings above it, one after every second step.)
    pub handful: u64,
    /// Read everything after so many steps (and at the end).
    pub all_every: u64,
    /// What a store cannot do yet.
    pub leave: LeaveOut,
    /// The keys this device says it holds. In most worlds none.
    pub keys: BTreeSet<String>,
    /// Every content row comes through the engine's door.
    pub by_the_engine: bool,
    /// Nothing cuts what a withdrawal took: no cut, no sweep, no open, and no
    /// withdrawal through the engine's door.
    pub nothing_cut: bool,
    /// The disks of both sides are full from this step on, for so many steps
    /// ([`super::full`]).
    pub full: Option<(u64, u64)>,
    /// Side B begins as an SQLite store, and at this step, while both are closed, it is moved into the new one as a host does it at its start.
    pub moved: Option<u64>,
}

/// In one world of four this device is one of a person's own, so what that
/// person withdraws stays here.
pub fn keys_of_this_device(seed: u64) -> BTreeSet<String> {
    let own = (seed % 4 == 2).then(|| World::a_device(seed, 200));
    own.flatten().into_iter().collect()
}

impl Setup {
    pub fn genesis(&self) -> bool {
        begins_with_genesis(self.seed) && !self.leave.has("step", "genesis")
    }
}

/// Which answer differs.
#[derive(Clone, Debug)]
pub enum Where {
    /// What the step itself answered.
    Step,
    Read(Read),
}

/// A difference.
#[derive(Clone, Debug)]
pub struct Found {
    pub at: Step,
    pub place: Where,
    pub a: Ans,
    pub b: Ans,
}

#[derive(Default)]
pub struct Stats {
    pub steps: u64,
    pub reads: u64,
    /// The time by part. The two sides work at the same time.
    pub time: BTreeMap<&'static str, Duration>,
    /// By read: how many, how many said something ([`Ans::says`]), and the time
    /// of both sides.
    pub by_read: BTreeMap<&'static str, (u64, u64, Duration)>,
    /// By read and the kind of answer ([`Ans::kind`]) that both sides gave.
    pub by_kind: BTreeMap<(&'static str, String), u64>,
    /// The slowest read and the slowest step of side A, and what they were.
    pub slowest: (Duration, String),
    pub slowest_step: (Duration, String),
    /// By kind of step: how many, and the time of both sides.
    pub by_step: BTreeMap<String, (u64, Duration)>,
    /// How many admissions, by the start of the answer and what was offered.
    pub answers: BTreeMap<String, u64>,
    /// Values not compared, by their place in `reads::HIDDEN`: how often met.
    pub hidden: BTreeMap<usize, u64>,
    /// Allowed differences, by name.
    pub allowed: BTreeMap<&'static str, u64>,
    /// What was left out, by name.
    pub left_out: BTreeMap<String, u64>,
    /// How often a plant changed something.
    pub fired: u64,
}

impl Stats {
    fn spent(&mut self, part: &'static str, t: Instant) {
        *self.time.entry(part).or_default() += t.elapsed();
    }
}

/// The start of an answer, to count by: the outcome without its ids.
fn outcome(a: &Ans) -> String {
    let Ans::Text(s) = a else {
        return "statements".into();
    };
    let words = |s: &str| s.split([' ', '(', '{']).next().unwrap_or("").to_owned();
    if let Some(rest) = s.strip_prefix("Ok(") {
        return format!("Ok {}", words(rest));
    }
    if let Some(rest) = s.strip_prefix("Err(") {
        let token = rest
            .split_once("reason: \"")
            .or_else(|| rest.split_once("token: \""))
            .and_then(|(_, r)| r.split_once('"'))
            .map_or("", |(t, _)| t);
        return format!("Err {} {token}", words(rest));
    }
    String::new()
}

/// The same for a step about bytes: the names in its answer, without digests,
/// numbers and texts.
fn outcome_of_bytes(a: &Ans) -> String {
    let Ans::Text(s) = a else {
        return String::new();
    };
    let mut out: Vec<&str> = Vec::new();
    for w in s.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        let name = w.len() < 40 && w.starts_with(|c: char| c.is_alphabetic());
        if name && !out.contains(&w) && !["Some", "None", "Ok"].contains(&w) {
            out.push(w);
        }
    }
    out.truncate(7);
    out.join(" ")
}

/// The kinds of step that erase or withhold something and say whether they did.
pub const ERASING: [&str; 12] = [
    "Takedown",
    "Purge",
    "Remove",
    "Cut",
    "Forget",
    "Undial",
    "Finalize",
    "TakedownSweep",
    "Evict",
    "Lapse",
    "PruneSeen",
    "PruneShutOut",
];

/// The kind of a step that erases, by name; of another its kind.
fn eraser(op: &Op) -> String {
    match op {
        Op::Own(o) if o.contains("\"lapse\"") => "Lapse".into(),
        Op::Own(o) if o.contains("\"not_seen_since\"") => "PruneSeen".into(),
        Op::Own(o) if o.contains("\"prune\"") => "PruneShutOut".into(),
        other => other.kind(),
    }
}

/// Did a step that erases or withholds something in fact do it? `None` for a step
/// of another kind.
fn removed(op: &Op, a: &Ans) -> Option<bool> {
    let Ans::Text(s) = a else { return None };
    let more_than_none = |field: &str| {
        let n = s.split_once(field).map(|(_, n)| n);
        n.is_some_and(|n| !n.starts_with('0') && n.starts_with(|c: char| c.is_ascii_digit()))
    };
    Some(match op {
        Op::Takedown(_) | Op::Purge(..) | Op::Remove(..) => s.contains("tombstoned: true"),
        Op::Cut(_) | Op::Forget(..) | Op::Undial(_) => s.contains("Ok(true)"),
        Op::Finalize(_) => ["blobs_evicted: ", "rows_dropped: ", "disclosures_cut: "]
            .into_iter()
            .any(more_than_none),
        Op::TakedownSweep => s.contains("executed: [") && !s.contains("executed: []"),
        // The withdrawal sweep's report does not say what it removed.
        Op::Own(_) if eraser(op) == "Lapse" => more_than_none("statements: "),
        Op::Own(_) if eraser(op).starts_with("Prune") => more_than_none("Ok("),
        Op::Evict(_) => s.contains("evicted: [") && !s.contains("evicted: []"),
        _ => return None,
    })
}

/// Ask both sides what a step that erases would find; the first difference.
fn ask_ahead(
    pair: &mut Pair,
    heard: &mut Heard,
    step: &Step,
    stats: &mut Stats,
) -> Option<(Read, Ans, Ans)> {
    let rows = heard.rows_to_ask(&step.op);
    let of = heard.addresses_to_ask(&step.op);
    let rows = rows.into_iter().map(|r| ("taken_down", r));
    for (name, id) in rows.chain(of.into_iter().map(|a| ("has_blob", a))) {
        pair.time_is(step.now_ms);
        let asked = read(name, &[id], &[], &[]);
        let said = |s: &Stats| s.by_read.get(name).map_or(0, |r| r.1);
        let before = said(stats);
        if let Some((_, a, b)) = pair.ask(std::slice::from_ref(&asked), stats) {
            return Some((asked, a, b));
        }
        let to = if name == "taken_down" {
            &mut heard.down
        } else {
            &mut heard.have
        };
        if said(stats) > before {
            to.insert(id);
        } else {
            to.remove(&id);
        }
    }
    None
}

/// How a world ends: without a difference, or with the first one and the steps
/// given until then, for [`shorten`].
pub type End<T = ()> = Result<T, Box<(Found, Vec<Step>)>>;

/// Give one erasing step more than one list holds ([`super::world::World::many`]),
/// and then read everything: how much the step said it took, or the difference.
pub fn run_many(s: &Setup, what: &str, n: usize) -> Result<String, Box<Found>> {
    let (mut stats, mut seen) = (Stats::default(), Seen::default());
    let (fill, erase) = World::many(s.seed, what, n);
    let mut pair = Pair::open(s, T0);
    let mut said = Vec::new();
    let until = fill.len();
    for (i, step) in fill.into_iter().chain(erase).enumerate() {
        let touch = step.op.statement().and_then(Touch::of);
        seen.note(&step, touch.as_ref());
        let (a, b, differ) = pair.act(&step, &mut stats);
        if differ {
            let (at, place) = (step, Where::Step);
            return Err(Box::new(Found { at, place, a, b }));
        }
        *stats.answers.entry(outcome(&a)).or_default() += 1;
        if let (true, Ans::Text(a)) = (i >= until, a) {
            said.push(a);
        }
    }
    let reads = seen.everything();
    if let Some((i, a, b)) = pair.ask(&reads, &mut stats) {
        let place = Where::Read(reads.into_iter().nth(i).expect("the read"));
        let at = Step {
            n: 0,
            now_ms: pair.now_ms(),
            what: "at the end".into(),
            op: Op::Mark,
        };
        return Err(Box::new(Found { at, place, a, b }));
    }
    println!(
        "{what}: {} reads; the steps: {:?}",
        stats.reads, stats.answers
    );
    Ok(said.join("\n"))
}

/// Run one world.
pub fn run(s: &Setup) -> (Stats, End) {
    let (stats, end) = run_then(s, |_, _| ());
    (stats, end.map(|_| ()))
}

/// Run one world, and at its end do `then` with the two sides and what was
/// seen; `None` if the world ended early.
pub fn run_then<T>(s: &Setup, then: impl FnOnce(&mut Pair, &Seen) -> T) -> (Stats, End<Option<T>>) {
    let mut stats = Stats::default();
    let mut world = World::new(s.seed);
    let mut rng = Rng::new(s.seed ^ 0x5EED_0F4E_AD50_0000);
    let mut seen = Seen::default();
    let (mut heard, mut chance) = (Heard::default(), Rng::new(s.seed ^ 0x1D1E));
    let mut given: Vec<Step> = Vec::new();
    let mut pair = Pair::open(s, T0);
    if begins_with_genesis(s.seed) && !s.genesis() {
        stats.left_out.insert("step:genesis".into(), 1);
    }
    let tell = std::env::var("BESIDE_TELL").is_ok_and(|t| t == "steps");
    let mut full = super::full::Stretch::default();
    let since = Instant::now();
    let kills: u64 = std::env::var("BESIDE_KILLS").map_or(0, |k| k.parse().expect("a number"));
    for n in 0..s.steps {
        so_far(&stats, since);
        let t = Instant::now();
        // For counting what a kill at once loses: one more kill now and then.
        if kills > 0 && n > 0 && n.is_multiple_of(kills) {
            let kill = Step {
                n: n.next_multiple_of(4),
                now_ms: pair.now_ms(),
                what: "killed at once".into(),
                op: Op::Kill,
            };
            given.push(kill.clone());
            seen.note(&kill, None);
            pair.act(&kill, &mut stats);
        }
        if s.moved == Some(n) {
            let kill = Step {
                // not one that comes at once: what a kill loses is another matter
                n: n.next_multiple_of(4) + 1,
                now_ms: pair.now_ms(),
                what: "side B is moved".into(),
                op: Op::Kill,
            };
            given.push(kill.clone());
            seen.note(&kill, None);
            pair.b_is_moved_at_the_next_kill();
            pair.act(&kill, &mut stats);
            let mut reads = seen.everything();
            leave_out(s, &mut reads, &mut stats);
            let found = match pair.ask(&reads, &mut stats) {
                Some((i, a, b)) => Some((reads.swap_remove(i), a, b)),
                None => pair.all_was_read(&seen, &mut stats),
            };
            if let Some((read, a, b)) = found {
                let (at, place) = (kill, Where::Read(read));
                return (stats, Err(Box::new((Found { at, place, a, b }, given))));
            }
            let what = "side B was moved, and all was read".to_owned();
            *stats.by_kind.entry(("(moved)", what)).or_default() += 1;
        }
        let (step, left) = s.leave.step(world.next());
        if let Some(name) = left {
            *stats.left_out.entry(name).or_default() += 1;
        }
        let Some(mut step) = step else { continue };
        let content = step.what.contains("a content row");
        if let (Op::Admit { door, .. }, true) = (&mut step.op, s.by_the_engine && content) {
            *door = Door::Engine;
        }
        if s.nothing_cut {
            let cuts = matches!(
                step.op,
                Op::Cut(_) | Op::WithdrawalSweep | Op::Reopen | Op::Kill
            );
            if cuts {
                continue;
            }
            if let (Op::Admit { door, .. }, true) = (&mut step.op, step.what.contains("withdrawn"))
            {
                *door = Door::Put;
            }
        }
        // On a full disk all is given: side A cannot say what there is to erase.
        let is_full = s
            .full
            .is_some_and(|(from, long)| (from..from + long).contains(&n));
        if let (Op::Remove(room, flag), false) = (&step.op, is_full) {
            // Its window closes in days: the stores say whether it has.
            pair.time_is(step.now_ms);
            let asked = read("report_removed", &[*flag], &[room], &[]);
            let yes = |s: &Stats| {
                let is = |k: &&(&str, String)| k.0 == asked.name && k.1.contains("Removed");
                let all = s.by_kind.iter().filter(|(k, _)| is(k));
                all.map(|(_, n)| n).sum::<u64>()
            };
            let before = yes(&stats);
            if let Some((_, a, b)) = pair.ask(std::slice::from_ref(&asked), &mut stats) {
                let place = Where::Read(asked);
                let at = step;
                return (stats, Err(Box::new((Found { at, place, a, b }, given))));
            }
            heard.removable = yes(&stats) > before;
        }
        let (mut idle, mut found) = (false, None);
        for again in [false, true] {
            if is_full {
                break;
            }
            found = ask_ahead(&mut pair, &mut heard, &step, &mut stats);
            idle = heard.passes_over(&step, &mut chance);
            if found.is_some() || !idle {
                break;
            }
            let what = format!("{} was idle and is not given", eraser(&step.op));
            *stats
                .by_kind
                .entry(("(steps that erase)", what))
                .or_default() += 1;
            // Is there something else to erase?
            if again {
                break;
            }
            let sweep = Step {
                op: Op::TakedownSweep,
                ..step.clone()
            };
            found = ask_ahead(&mut pair, &mut heard, &sweep, &mut stats);
            let Some((what, op)) = heard.instead(step.now_ms, &mut chance) else {
                break;
            };
            step = Step {
                what: what.into(),
                op,
                ..step
            };
            if found.is_some() {
                break;
            }
        }
        if let Some((asked, a, b)) = found {
            let place = Where::Read(asked);
            let at = step;
            return (stats, Err(Box::new((Found { at, place, a, b }, given))));
        }
        if idle {
            continue;
        }
        let touch = step.op.statement().and_then(Touch::of);
        seen.note(&step, touch.as_ref());
        given.push(step.clone());
        let kind = step.what.trim_start_matches("late: ").to_owned();
        stats.spent("making the world", t);

        if let Some((from, long)) = s.full {
            if n == from {
                pair.disks_are_full(true);
            }
            if (from..from + long).contains(&n) {
                full.give(&mut pair, &step);
                stats.steps += 1;
                let last = n + 1 == from + long;
                let mut reads = if last {
                    seen.everything()
                } else {
                    let mut reads = seen.touched(&mut rng, &step.op, touch.as_ref());
                    reads.extend((0..20).filter_map(|_| seen.any_of_store(&mut rng)));
                    reads.extend(seen.any_above(&mut rng));
                    reads
                };
                leave_out(s, &mut reads, &mut stats);
                let mut found = full.read(&mut pair, &reads, &mut stats, "while it is full");
                if last && found.is_none() {
                    let kill = Step {
                        op: Op::Kill,
                        ..step.clone()
                    };
                    seen.note(&kill, None);
                    found = full.at_the_end(&mut pair, &reads, &mut stats, s.seed % 2 == 1);
                }
                if let Some((read, a, b)) = found {
                    let place = Where::Read(read);
                    let at = step;
                    return (stats, Err(Box::new((Found { at, place, a, b }, given))));
                }
                if pair.ended {
                    return (stats, Ok(None));
                }
                continue;
            }
        }
        let (a, b, differ) = pair.act(&step, &mut stats);
        stats.steps += 1;
        if pair.ended {
            return (stats, Ok(None));
        }
        if tell {
            let (a, b) = Ans::show(&a, &b);
            let of = step.op.file().map(|(row, _)| row.hex());
            let (n, what) = (step.n, &step.what);
            println!("step {n} {what} {of:?}\n  A {a}\n  B {b}");
        }
        heard.hear(&step, touch.as_ref(), &a);
        if !matches!(step.op, Op::Mark | Op::Reopen | Op::Kill) {
            let out = match step.op.file() {
                Some(_) => outcome_of_bytes(&a),
                None => outcome(&a),
            };
            let words = format!("{out:<44} {kind}");
            *stats.answers.entry(words).or_default() += 1;
        }
        if let Some(did) = removed(&step.op, &a) {
            let what = if did {
                "removed something"
            } else {
                "removed nothing"
            };
            let kind = ("(steps that erase)", format!("{} {what}", eraser(&step.op)));
            *stats.by_kind.entry(kind).or_default() += 1;
        }
        stats.fired = pair.fired();
        if differ {
            let f = Found {
                at: step,
                place: Where::Step,
                a,
                b,
            };
            return (stats, Err(Box::new((f, given))));
        }
        let all = pair.read_all || (n + 1).is_multiple_of(s.all_every);
        let mut reads = seen.touched(&mut rng, &step.op, touch.as_ref());
        for _ in 0..s.handful {
            reads.extend(seen.any_of_store(&mut rng));
        }
        if rng.chance(50) {
            reads.extend(seen.any_above(&mut rng));
        }
        if all {
            reads.extend(seen.everything());
        }
        leave_out(s, &mut reads, &mut stats);
        if let Some((i, a, b)) = pair.ask(&reads, &mut stats) {
            stats.fired = pair.fired();
            let f = Found {
                at: step,
                place: Where::Read(reads.swap_remove(i)),
                a,
                b,
            };
            return (stats, Err(Box::new((f, given))));
        }
        if pair.ended {
            stats.fired = pair.fired();
            return (stats, Ok(None));
        }
        if all {
            if let Some((read, a, b)) = pair.all_was_read(&seen, &mut stats) {
                let place = Where::Read(read);
                let f = Found {
                    at: step,
                    place,
                    a,
                    b,
                };
                return (stats, Err(Box::new((f, given))));
            }
            if pair.ended {
                return (stats, Ok(None));
            }
        }
    }
    // The end: read everything.
    if let Some(step) = given.last().cloned() {
        let mut reads = seen.everything();
        leave_out(s, &mut reads, &mut stats);
        if let Some((i, a, b)) = pair.ask(&reads, &mut stats) {
            stats.fired = pair.fired();
            let place = Where::Read(reads.swap_remove(i));
            let f = Found {
                at: step,
                place,
                a,
                b,
            };
            return (stats, Err(Box::new((f, given))));
        }
        if !pair.ended {
            if let Some((read, a, b)) = pair.all_was_read(&seen, &mut stats) {
                let place = Where::Read(read);
                let f = Found {
                    at: step,
                    place,
                    a,
                    b,
                };
                return (stats, Err(Box::new((f, given))));
            }
        }
    }
    stats.fired = pair.fired();
    let done = then(&mut pair, &seen);
    (stats, Ok(Some(done)))
}

/// Take the reads out that this run does not make, and count them.
fn leave_out(s: &Setup, reads: &mut Vec<Read>, stats: &mut Stats) {
    reads.retain(|q| {
        let out = s.leave.has("read", q.name);
        if out {
            *stats
                .left_out
                .entry(format!("read:{}", q.name))
                .or_default() += 1;
        }
        !out
    });
}

/// Say how far a world is, when `BESIDE_TELL` asks for it.
fn so_far(stats: &Stats, since: Instant) {
    if stats.steps.is_multiple_of(250) && std::env::var("BESIDE_TELL").is_ok() {
        println!(
            "  after {} steps: {} reads, {:.1} s; slowest so far {:?}, {:?}",
            stats.steps,
            stats.reads,
            since.elapsed().as_secs_f64(),
            stats.slowest,
            stats.slowest_step,
        );
    }
}

/// Some steps, and the read that shows the difference after them.
#[derive(Clone, Debug)]
pub struct Case {
    pub genesis: bool,
    pub plant: Option<String>,
    /// [`Setup::keys`].
    pub keys: BTreeSet<String>,
    pub steps: Vec<Step>,
    /// `None`: a step's own answer differs.
    pub read: Option<Read>,
    /// Ask the read after every step, not at the end alone: what a side keeps
    /// in memory from an earlier answer is part of the difference.
    pub every: bool,
}

impl Case {
    pub fn to_json(&self) -> Json {
        json!({
            "genesis": self.genesis,
            "plant": self.plant,
            "every": self.every,
            "keys": self.keys,
            "read": self.read.as_ref().map(Read::to_json),
            "steps": self.steps.iter().map(Step::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Json) -> Option<Case> {
        Some(Case {
            genesis: v["genesis"].as_bool()?,
            plant: v["plant"].as_str().map(str::to_owned),
            every: v["every"].as_bool()?,
            keys: v["keys"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| Some(k.as_str()?.to_owned()))
                .collect(),
            read: match &v["read"] {
                Json::Null => None,
                r => Some(Read::from_json(r)?),
            },
            steps: v["steps"]
                .as_array()?
                .iter()
                .map(Step::from_json)
                .collect::<Option<_>>()?,
        })
    }

    /// Give the steps to two new stores. The first difference, if any.
    pub fn replay(&self, a: &Base, b: &Base, leave: &LeaveOut) -> Option<Found> {
        let tell = std::env::var("BESIDE_TELL").is_ok_and(|t| t == "steps");
        let setup = Setup {
            a: a.clone(),
            b: b.clone(),
            plant: self
                .plant
                .as_deref()
                .map(|p| Plant::parse(p).expect("a plant")),
            // The seed says whether a world has a genesis; it makes no step here.
            seed: u64::from(!self.genesis),
            steps: 0,
            handful: 0,
            all_every: 1,
            leave: leave.clone(),
            keys: self.keys.clone(),
            // The steps of a case name their doors.
            by_the_engine: false,
            nothing_cut: false,
            full: None,
            moved: None,
        };
        let mut stats = Stats::default();
        let mut pair = Pair::open(&setup, T0);
        for (i, s) in self.steps.iter().enumerate() {
            let (a, b, differ) = pair.act(s, &mut stats);
            if tell {
                let (a, b) = Ans::show(&a, &b);
                println!("step {} {}\n  A {a}\n  B {b}", s.n, s.what);
            }
            if differ {
                return Some(Found {
                    at: s.clone(),
                    place: Where::Step,
                    a,
                    b,
                });
            }
            // The rule about places in the feed goes by the place of each row.
            if let Some(bytes) = s.op.statement() {
                if let Some(t) = Touch::of(bytes) {
                    let q = read("first_held_each", &[t.a.row_id], &[], &[]);
                    if let Some((_, a, b)) = pair.ask(std::slice::from_ref(&q), &mut stats) {
                        return Some(Found {
                            at: s.clone(),
                            place: Where::Read(q),
                            a,
                            b,
                        });
                    }
                    if pair.ended {
                        return None;
                    }
                }
            }
            let Some(q) = &self.read else { continue };
            if self.every || i + 1 == self.steps.len() {
                if let Some((_, a, b)) = pair.ask(std::slice::from_ref(q), &mut stats) {
                    return Some(Found {
                        at: s.clone(),
                        place: Where::Read(q.clone()),
                        a,
                        b,
                    });
                }
            }
            if pair.ended {
                return None;
            }
        }
        None
    }
}

/// The steps that have to do with the failing read: those about the rows and
/// texts it names or its two answers differ in, and the past of those rows.
fn concerned(f: &Found, steps: &[Step], wide: bool) -> Vec<Step> {
    let mut rows: BTreeSet<RowId> = BTreeSet::new();
    let mut texts: BTreeSet<String> = BTreeSet::new();
    if let Where::Read(q) = &f.place {
        rows.extend(&q.r);
        if wide {
            texts.extend(q.k.iter().cloned());
        }
    }
    if let (Ans::Ids(a), Ans::Ids(b)) = (&f.a, &f.b) {
        let n = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        rows.extend(a[n.min(a.len())..].iter().take(2));
        rows.extend(b[n.min(b.len())..].iter().take(2));
    }
    if let Some(bytes) = f.at.op.statement() {
        rows.extend(Touch::of(bytes).map(|t| t.a.row_id));
    }
    let touches: Vec<Option<Touch>> = steps
        .iter()
        .map(|s| s.op.statement().and_then(Touch::of))
        .collect();
    loop {
        let before = rows.len();
        for t in touches.iter().flatten() {
            if rows.contains(&t.a.row_id) || (wide && t.concerns(&rows, &texts)) {
                rows.insert(t.a.row_id);
                rows.extend(t.a.names.iter().map(|n| n.row));
            }
        }
        for (row, sha) in steps.iter().filter_map(|s| s.op.file()) {
            if rows.contains(&row) || sha.is_some_and(|s| rows.contains(&s)) {
                rows.insert(row);
                rows.extend(sha);
            }
        }
        if rows.len() == before {
            break;
        }
    }
    let last = steps.len() - 1;
    steps
        .iter()
        .zip(&touches)
        .enumerate()
        .filter(|(i, (s, t))| {
            *i == last
                || matches!(s.op, Op::Mark)
                || s.op.file().is_some_and(|(row, _)| rows.contains(&row))
                || t.as_ref().is_some_and(|t| {
                    rows.contains(&t.a.row_id)
                        || (t.a.family == "key:record" && rows.len() < 400)
                        || t.concerns(&rows, &texts)
                })
        })
        .map(|(_, (s, _))| s.clone())
        .collect()
}

/// Make `f` short: the fewest steps found, within `budget`, that still show a
/// difference. `None` when the steps alone do not show it again.
pub fn shorten(s: &Setup, f: &Found, given: &[Step], budget: Duration) -> Option<(Case, Found)> {
    let end = Instant::now() + budget;
    let read = match &f.place {
        Where::Read(q) => Some(q.clone()),
        Where::Step => None,
    };
    let case = |steps: Vec<Step>, every: bool| Case {
        genesis: s.genesis(),
        plant: s.plant.as_ref().map(Plant::name),
        keys: s.keys.clone(),
        steps,
        read: read.clone(),
        every,
    };
    // A few likely ones first; the whole list last.
    let mut best = None;
    'tries: for (steps, _) in [
        (concerned(f, given, false), "the rows"),
        (concerned(f, given, true), "the rows and keys"),
        (given.to_vec(), "all"),
    ] {
        for every in [false, true] {
            if every && read.is_none() {
                continue;
            }
            let c = case(steps.clone(), every);
            if let Some(found) = c.replay(&s.a, &s.b, &s.leave) {
                best = Some((c, found));
                break 'tries;
            }
        }
    }
    let (mut best, mut found) = best?;
    // Nothing after the difference is needed.
    let cut = |c: &mut Case, f: &Found| {
        if let Some(i) = c.steps.iter().position(|x| x.n == f.at.n) {
            c.steps.truncate(i + 1);
        }
    };
    cut(&mut best, &found);
    // Drop pieces, large ones first, then single steps, until none can go.
    let mut size = best.steps.len().div_ceil(2);
    while size > 0 && Instant::now() < end {
        let mut i = 0;
        let mut dropped = false;
        while i < best.steps.len() && best.steps.len() > 1 && Instant::now() < end {
            let mut c = best.clone();
            c.steps.drain(i..(i + size).min(best.steps.len()));
            let again = if c.steps.is_empty() {
                None
            } else {
                c.replay(&s.a, &s.b, &s.leave)
            };
            if let Some(f) = again {
                cut(&mut c, &f);
                best = c;
                found = f;
                dropped = true;
            } else {
                i += size;
            }
        }
        if size == 1 && !dropped {
            break;
        }
        size = if size == 1 { 1 } else { size / 2 };
    }
    Some((best, found))
}
