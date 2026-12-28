//! Run a world into two stores, and make a difference short.

use super::planted::Plant;
use super::reads::{ask, Ans, Read};
use super::rng::Rng;
use super::seen::{Seen, Touch};
use super::side::{set_clock, Base, Side};
use super::world::{Op, Step, World};
use ciris_persist::federation::edition2::names::RowId;
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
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
    /// Random reads after each step, beside those the step can have changed.
    pub handful: u64,
    /// Read everything after so many steps (and at the end).
    pub all_every: u64,
}

impl Setup {
    /// One world in four begins with the test's genesis in the store.
    fn genesis(&self) -> bool {
        self.seed % 4 == 0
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
    /// The time by part: the world, side A's and B's steps, their reads.
    pub time: BTreeMap<&'static str, Duration>,
    /// By read: how many, and the time of both sides.
    pub by_read: BTreeMap<&'static str, (u64, Duration)>,
    /// By the words of a step: how many, and by the start of its answer.
    pub by_step: BTreeMap<String, u64>,
    pub answers: BTreeMap<String, u64>,
    /// How often a plant changed something.
    pub fired: u64,
}

impl Stats {
    fn spent(&mut self, part: &'static str, t: Instant) -> Duration {
        let d = t.elapsed();
        *self.time.entry(part).or_default() += d;
        d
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

struct Pair {
    a: Side,
    b: Side,
}

impl Pair {
    async fn open(s: &Setup, now_ms: i64) -> Pair {
        set_clock(now_ms);
        Pair {
            a: Side::open("A", &s.a, None, s.genesis()).await,
            b: Side::open("B", &s.b, s.plant.clone(), s.genesis()).await,
        }
    }

    /// Give the step to both, `b` first when `turn` says so.
    async fn act(&mut self, s: &Step, turn: bool, stats: &mut Stats) -> (Ans, Ans) {
        set_clock(s.now_ms);
        let mut a = None;
        for b_now in [turn, !turn] {
            let t = Instant::now();
            if b_now {
                let b = self.b.act(s).await;
                stats.spent("steps of B", t);
                if let Some(a) = a {
                    return (a, b);
                }
                let t = Instant::now();
                let a = self.a.act(s).await;
                stats.spent("steps of A", t);
                return (a, b);
            }
            a = Some(self.a.act(s).await);
            stats.spent("steps of A", t);
        }
        unreachable!("one of the two turns is B's")
    }

    async fn ask(&self, q: &Read, now_ms: i64, turn: bool, stats: &mut Stats) -> (Ans, Ans) {
        let t = Instant::now();
        let (a, b, mid) = if turn {
            let b = ask(&self.b, q, now_ms).await;
            let mid = t.elapsed();
            (ask(&self.a, q, now_ms).await, b, mid)
        } else {
            let a = ask(&self.a, q, now_ms).await;
            let mid = t.elapsed();
            (a, ask(&self.b, q, now_ms).await, mid)
        };
        let all = t.elapsed();
        let (ta, tb) = if turn {
            (all - mid, mid)
        } else {
            (mid, all - mid)
        };
        *stats.time.entry("reads of A").or_default() += ta;
        *stats.time.entry("reads of B").or_default() += tb;
        let e = stats.by_read.entry(q.name).or_default();
        e.0 += 1;
        e.1 += all;
        stats.reads += 1;
        (a, b)
    }
}

/// Run one world. The steps given so far come back too, for [`shorten`].
pub async fn run(s: &Setup) -> (Stats, Result<(), Box<(Found, Vec<Step>)>>) {
    let mut stats = Stats::default();
    let mut world = World::new(s.seed);
    let mut rng = Rng::new(s.seed ^ 0x5EED_0F4E_AD50_0000);
    let mut seen = Seen::default();
    let mut given: Vec<Step> = Vec::new();
    let mut pair = Pair::open(s, super::world::T0).await;
    for n in 0..s.steps {
        let t = Instant::now();
        let step = world.next();
        let touch = match &step.op {
            Op::Admit { bytes, .. } => Touch::of(bytes),
            _ => None,
        };
        seen.note(&step, touch.as_ref());
        given.push(step.clone());
        let kind = step.what.trim_start_matches("late: ");
        *stats.by_step.entry(kind.to_owned()).or_default() += 1;
        stats.spent("making the world", t);

        let (a, b) = pair.act(&step, rng.chance(50), &mut stats).await;
        stats.steps += 1;
        if matches!(step.op, Op::Admit { .. }) {
            *stats.answers.entry(outcome(&a)).or_default() += 1;
        }
        stats.fired = pair.b.fired.load(Ordering::Relaxed);
        if a != b {
            let f = Found {
                at: step,
                place: Where::Step,
                a,
                b,
            };
            return (stats, Err(Box::new((f, given))));
        }
        let mut reads = seen.touched(&mut rng, touch.as_ref());
        for _ in 0..s.handful {
            reads.extend(seen.any(&mut rng));
        }
        if (n + 1) % s.all_every == 0 || n + 1 == s.steps {
            reads.extend(seen.everything());
        }
        for q in reads {
            let (a, b) = pair.ask(&q, step.now_ms, rng.chance(50), &mut stats).await;
            if a != b {
                stats.fired = pair.b.fired.load(Ordering::Relaxed);
                let f = Found {
                    at: step,
                    place: Where::Read(q),
                    a,
                    b,
                };
                return (stats, Err(Box::new((f, given))));
            }
        }
    }
    stats.fired = pair.b.fired.load(Ordering::Relaxed);
    (stats, Ok(()))
}

/// Some steps, and the read that shows the difference after them.
#[derive(Clone, Debug)]
pub struct Case {
    pub genesis: bool,
    pub plant: Option<String>,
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
            "read": self.read.as_ref().map(Read::to_json),
            "steps": self.steps.iter().map(Step::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Json) -> Option<Case> {
        Some(Case {
            genesis: v["genesis"].as_bool()?,
            plant: v["plant"].as_str().map(str::to_owned),
            every: v["every"].as_bool()?,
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
    pub async fn replay(&self, a: &Base, b: &Base) -> Option<Found> {
        let setup = Setup {
            a: a.clone(),
            b: b.clone(),
            plant: self
                .plant
                .as_deref()
                .map(|p| Plant::parse(p).expect("a plant")),
            seed: u64::from(!self.genesis),
            steps: 0,
            handful: 0,
            all_every: 1,
        };
        let mut stats = Stats::default();
        let mut pair = Pair::open(&setup, super::world::T0).await;
        for (i, s) in self.steps.iter().enumerate() {
            let (a, b) = pair.act(s, false, &mut stats).await;
            if a != b {
                return Some(Found {
                    at: s.clone(),
                    place: Where::Step,
                    a,
                    b,
                });
            }
            let Some(q) = &self.read else { continue };
            if self.every || i + 1 == self.steps.len() {
                let (a, b) = pair.ask(q, s.now_ms, false, &mut stats).await;
                if a != b {
                    return Some(Found {
                        at: s.clone(),
                        place: Where::Read(q.clone()),
                        a,
                        b,
                    });
                }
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
    if let Op::Admit { bytes, .. } = &f.at.op {
        rows.extend(Touch::of(bytes).map(|t| t.a.row_id));
    }
    let touches: Vec<Option<Touch>> = steps
        .iter()
        .map(|s| match &s.op {
            Op::Admit { bytes, .. } => Touch::of(bytes),
            _ => None,
        })
        .collect();
    loop {
        let before = rows.len();
        for t in touches.iter().flatten() {
            if rows.contains(&t.a.row_id) || (wide && t.concerns(&rows, &texts)) {
                rows.insert(t.a.row_id);
                rows.extend(t.a.names.iter().map(|n| n.row));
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
pub async fn shorten(
    s: &Setup,
    f: &Found,
    given: &[Step],
    budget: Duration,
) -> Option<(Case, Found)> {
    let end = Instant::now() + budget;
    let read = match &f.place {
        Where::Read(q) => Some(q.clone()),
        Where::Step => None,
    };
    let case = |steps: Vec<Step>, every: bool| Case {
        genesis: s.genesis(),
        plant: s.plant.as_ref().map(Plant::name),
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
            if let Some(found) = c.replay(&s.a, &s.b).await {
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
                c.replay(&s.a, &s.b).await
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
