//! Two stores side by side: a world of random admissions goes into both, and
//! every read is compared (CIRISPersist#1389, step 2).
//!
//! The stores are given by their addresses, `BESIDE_A` and `BESIDE_B`. By
//! default A is SQLite in memory and B is SQLite in a file. `{}` in an address
//! stands for a new folder of the test's own (`sqlite:///{}/store.db`).
//!
//! | test | what it does |
//! |---|---|
//! | `two_stores_answer_the_same` | one world, `BESIDE_STEPS` steps from `BESIDE_SEED` |
//! | `the_same_seed_makes_the_same_world` | the steps come from the seed and nothing else |
//! | `a_planted_difference_is_found` | a few planted differences, each found |
//! | `the_cases_answer_the_same` | every file in `tests/beside/cases` |
//! | `a_store_that_begins_anew_at_an_open_is_allowed` | the one allowed difference, and no more |
//! | `a_token_never_comes_twice` | two stores of side B's address in one process |
//! | `the_list_of_changes_reaches_as_far` | how far back each store says what changed |
//! | `the_long_run` (ignored) | 1,000,000 steps, many worlds on all cores |
//! | `every_planted_difference_is_found` (ignored) | all of them, with the steps each took |
//! | `a_case` (ignored) | the one file `BESIDE_CASE` names |
//! | `a_side` (ignored) | one store: started by the others, never by hand |
//!
//! Each store has a process of its own (see `beside/side.rs` for why), with
//! one clock (`host::clock`) that the test sets before each step.
//!
//! When a difference is found the test prints the seed, the step, the read and
//! both answers, and writes the shortest list of steps it can find to a file
//! that `a_case` runs by itself.
//!
//! The test build of Persist is not optimised, and a run spends its time in
//! Persist's own readings. For a long run set
//! `CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0`.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[path = "beside/pair.rs"]
mod pair;
#[path = "beside/planted.rs"]
mod planted;
#[path = "beside/reads.rs"]
mod reads;
#[path = "beside/rng.rs"]
mod rng;
#[path = "beside/rules.rs"]
mod rules;
#[path = "beside/run.rs"]
mod run;
#[path = "beside/seen.rs"]
mod seen;
#[path = "beside/side.rs"]
mod side;
#[path = "beside/world.rs"]
mod world;

use pair::Base;
use planted::Plant;
use rules::LeaveOut;
use run::{run, shorten, Case, Found, Setup, Stats, Where};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn number(name: &str, otherwise: u64) -> u64 {
    std::env::var(name).map_or(otherwise, |v| {
        v.replace('_', "")
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a number, not {v:?}"))
    })
}

fn address(name: &str, otherwise: &str) -> Base {
    Base(std::env::var(name).unwrap_or_else(|_| otherwise.to_owned()))
}

fn setup() -> Setup {
    Setup {
        a: address("BESIDE_A", "sqlite::memory:"),
        b: address("BESIDE_B", "sqlite:///{}/store.db"),
        plant: std::env::var("BESIDE_PLANT")
            .ok()
            .map(|p| Plant::parse(&p).unwrap_or_else(|e| panic!("BESIDE_PLANT: {e}"))),
        seed: number("BESIDE_SEED", 1),
        steps: number("BESIDE_STEPS", 600),
        handful: number("BESIDE_HANDFUL", 5),
        all_every: number("BESIDE_ALL_EVERY", 2_500),
        leave: LeaveOut::parse(&std::env::var("BESIDE_LEAVE_OUT").unwrap_or_default())
            .unwrap_or_else(|e| panic!("BESIDE_LEAVE_OUT: {e}")),
    }
}

/// Run `body` on a big stack: a debug build of ML-DSA wants one.
fn deep(body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(body)
        .expect("a thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

/// One store: started by [`pair`], and told what to do over the line it calls.
#[test]
#[ignore = "one side: started by the other tests"]
fn a_side() {
    let at = std::env::var(pair::LINE).expect("the other tests start a side");
    deep(move || {
        let mut line = std::net::TcpStream::connect(at).expect("the test listens");
        line.set_nodelay(true).expect("a line");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(side::serve(&mut line));
    });
}

/// What a run did not compare, by name and count: printed always.
fn aside(
    leave: &LeaveOut,
    hidden: &BTreeMap<usize, u64>,
    allowed: &BTreeMap<&'static str, u64>,
    left_out: &BTreeMap<String, u64>,
) {
    for (i, (field, why)) in reads::HIDDEN.iter().enumerate() {
        let n = hidden.get(&i).copied().unwrap_or(0);
        println!("  not compared as a value, by right, {n} times: {field}. {why}");
    }
    let n = allowed.get(rules::AFTER_AN_OPEN).copied().unwrap_or(0);
    println!("  allowed difference, {n} times: {}", rules::AFTER_AN_OPEN);
    for (name, n) in left_out {
        println!("  LEFT OUT, {n} times: {name}");
    }
    for name in leave
        .names()
        .filter(|n| !left_out.keys().any(|k| k.starts_with(*n)))
    {
        println!("  LEFT OUT, never met: {name}");
    }
}

fn tell(s: &Setup, stats: &Stats, took: Duration) {
    let secs = took.as_secs_f64();
    println!(
        "seed {}: {} steps, {} reads of each side in {secs:.1} s ({:.0} steps/s, {:.1} reads a step)",
        s.seed,
        stats.steps,
        stats.reads,
        stats.steps as f64 / secs,
        stats.reads as f64 / stats.steps as f64,
    );
    for (part, t) in &stats.time {
        println!("  {part:<18} {:8.2} s", t.as_secs_f64());
    }
    aside(&s.leave, &stats.hidden, &stats.allowed, &stats.left_out);
    if std::env::var("BESIDE_TELL").is_ok() {
        let mut by: Vec<_> = stats.by_read.iter().collect();
        by.sort_by_key(|(_, (_, _, t))| std::cmp::Reverse(*t));
        for (name, (n, said, t)) in by {
            println!(
                "  read {name:<26} {n:>8} times, {said:>8} not empty {:8.2} s",
                t.as_secs_f64()
            );
        }
        for (what, (n, t)) in &stats.by_step {
            println!("  step {what:<26} {n:>8} times {:8.2} s", t.as_secs_f64());
        }
        for (what, n) in &stats.answers {
            println!("  door {n:>6} {what}");
        }
    }
}

fn describe(s: &Setup, f: &Found) -> String {
    let place = match &f.place {
        Where::Step => "the step's own answer".to_owned(),
        Where::Read(q) => format!("the read {}", q.to_json()),
    };
    let (a, b) = reads::Ans::show(&f.a, &f.b);
    let mut why = String::new();
    for (side, x) in [("A", &f.a), ("B", &f.b)] {
        if let Some(name) = rules::not_yet(x) {
            why.push_str(&format!("side {side} HAS NOT WRITTEN `{name}` YET\n"));
        }
    }
    format!(
        "{why}the two stores differ\n  A: {}\n  B: {}\n  seed {}, step {} ({}), at {} ms\n  \
         in {place}\n  A answers {}\n  B answers {}",
        s.a.0, s.b.0, s.seed, f.at.n, f.at.what, f.at.now_ms, a, b,
    )
}

/// Print a difference, look for the shortest steps that show it, and keep
/// them in a file. The text to fail with.
fn report(s: &Setup, f: &Found, given: &[world::Step]) -> String {
    let mut out = describe(s, f);
    eprintln!("{out}");
    let budget = Duration::from_secs(number("BESIDE_SHORTEN_SECS", 300));
    let Some((case, short)) = shorten(s, f, given, budget) else {
        out.push_str("\n  the steps alone, with that one read, do not show it again");
        return out;
    };
    let dir = std::env::var("BESIDE_OUT").map_or_else(|_| std::env::temp_dir(), Into::into);
    let file = dir.join(format!("beside-seed{}-step{}.json", s.seed, f.at.n));
    std::fs::write(
        &file,
        serde_json::to_string_pretty(&case.to_json()).expect("json"),
    )
    .expect("the case is written");
    out.push_str(&format!(
        "\n\n{} of {} steps show it:",
        case.steps.len(),
        given.len()
    ));
    for x in &case.steps {
        out.push_str(&format!("\n  step {}: {}", x.n, x.what));
    }
    out.push_str(&format!("\n  then {}", describe(s, &short)));
    out.push_str(&format!(
        "\n\nrun it by itself:\n  BESIDE_CASE={} cargo test --features sqlite,test-anchor \
         --test beside a_case -- --ignored --nocapture\nor keep the file in tests/beside/cases.",
        file.display()
    ));
    out
}

#[test]
fn two_stores_answer_the_same() {
    deep(|| {
        let s = setup();
        let t = Instant::now();
        let (stats, end) = run(&s);
        tell(&s, &stats, t.elapsed());
        if let Err(e) = end {
            let (f, given) = *e;
            panic!("{}", report(&s, &f, &given));
        }
    });
}

#[test]
fn the_same_seed_makes_the_same_world() {
    let (mut a, mut b) = (world::World::new(7), world::World::new(7));
    for _ in 0..1_500 {
        let (x, y) = (a.next(), b.next());
        assert_eq!(x, y);
        // And a step survives its file.
        assert_eq!(world::Step::from_json(&x.to_json()).as_ref(), Some(&x));
    }
}

/// Steps until `plant` is found; `None` if it is not.
fn hunt(plant: &str, seed: u64, steps: u64) -> (Stats, Option<Found>) {
    let s = Setup {
        plant: Some(Plant::parse(plant).expect("a plant")),
        seed,
        steps,
        ..setup()
    };
    let (stats, end) = run(&s);
    (stats, end.err().map(|e| e.0))
}

#[test]
fn a_planted_difference_is_found() {
    deep(|| {
        let (stats, f) = hunt("nothing", 3, 150);
        if let Some(f) = f {
            panic!(
                "the wrapper alone makes a difference: {}",
                describe(&setup(), &f)
            );
        }
        assert_eq!(stats.steps, 150);
        for p in [
            "drop:edition2_rows_of_family",
            "swap:edition2_voices",
            "late:edition2_rows_of_key",
            "lose-voice",
            "leave-in-family",
            "still-generation",
            "still-token",
            "old-token",
        ] {
            let (stats, f) = hunt(p, 3, 1_500);
            assert!(
                f.is_some(),
                "{p} is not found in {} steps; it changed {} answers",
                stats.steps,
                stats.fired
            );
        }
    });
}

/// Give a file's steps to both stores: they must answer the same. A file that
/// names a planted difference is given with it first, and must show it.
fn replay_file(path: &std::path::Path) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let v = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let mut case = Case::from_json(&v).unwrap_or_else(|| panic!("{path:?} holds no case"));
    let s = setup();
    if let Some(p) = case.plant.clone() {
        assert!(
            case.replay(&s.a, &s.b, &s.leave).is_some(),
            "{path:?}: the difference planted ({p}) does not show"
        );
        case.plant = None;
    }
    if let Some(f) = case.replay(&s.a, &s.b, &s.leave) {
        panic!("{path:?}: {}", describe(&s, &f));
    }
}

#[test]
fn the_cases_answer_the_same() {
    deep(|| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beside/cases");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("the cases")
            .map(|f| f.expect("a file").path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        assert!(!files.is_empty(), "no case is there");
        files.iter().for_each(|p| replay_file(p));
    });
}

#[test]
#[ignore = "runs the file BESIDE_CASE names"]
fn a_case() {
    let path = std::env::var("BESIDE_CASE").expect("BESIDE_CASE names a file");
    deep(move || replay_file(path.as_ref()));
}

/// What the new store does after an open is taken, and counted by its name.
/// The rule itself: B may say less after an open, and nothing else.
#[test]
fn a_store_that_begins_anew_at_an_open_is_allowed() {
    use reads::{read, Ans, CANNOT_SAY, OLD_OPEN};
    use rules::{compare, Verdict};
    let q = read("changed_since", &[], &[], &[0]);
    let t = |s: &str| Ans::Text(s.to_owned());
    let old = |s: &str| t(&format!("{OLD_OPEN}{s}"));
    let ok = Verdict::Allowed(rules::AFTER_AN_OPEN);
    let is = |a: &Ans, b: &Ans| compare(Some(&q), a, b);
    assert_eq!(is(&old("[1]"), &old(CANNOT_SAY)), ok);
    assert_eq!(is(&old(CANNOT_SAY), &old("[1]")), Verdict::Differ);
    assert_eq!(is(&old("[1]"), &old("[]")), Verdict::Differ);
    assert_eq!(is(&t("(1, [1])"), &t(CANNOT_SAY)), Verdict::Differ);
    // The same on both sides, and a failure all the same.
    for s in [
        "Err(ceg: not yet: a_function)",
        rules::TOKEN_TWICE,
        rules::ENDED,
    ] {
        assert_eq!(is(&t(s), &t(s)), Verdict::Differ, "{s}");
    }
    assert_eq!(
        rules::not_yet(&t("Err(Backend(\"ceg: not yet: a_function\"))")),
        Some("a_function")
    );
    deep(|| {
        // Two worlds with an open early in them.
        for (seed, steps, open) in [(17, 140, "Reopen"), (55, 80, "Kill")] {
            let (stats, f) = hunt("begins-anew", seed, steps);
            if let Some(f) = f {
                panic!("seed {seed}: {}", describe(&setup(), &f));
            }
            assert!(stats.by_step.contains_key(open), "seed {seed}: no {open}");
            let n = stats.allowed.get(rules::AFTER_AN_OPEN);
            assert!(n.is_some_and(|n| *n > 0), "seed {seed}: never met");
        }
    });
}

// ------------------------------------------------------- the generation

/// Run `body` in this process, with the world's clock.
fn here(body: impl std::future::Future<Output = ()>) {
    side::set_clock(world::T0);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(body);
}

/// Persist's caches find what they keep by the token alone. So a token stands
/// for one state of one store: in two stores of one process, over a world and
/// over an open. (SQLite keeps its token over an open, with the same state; a
/// store of another kind has to give a new one.)
#[test]
fn a_token_never_comes_twice() {
    deep(|| {
        here(async {
            let base = setup().b;
            let (one, two) = (base.fresh(), base.fresh());
            let mut stores = [
                side::Side::open(&one.0, None, false, true).await,
                side::Side::open(&two.0, None, false, true).await,
            ];
            let mut all = BTreeSet::new();
            let mut last = [None, None];
            let mut w = world::World::new(1);
            for n in 0..120 {
                let mut step = w.next();
                if n % 40 == 39 {
                    step.op = world::Op::Reopen;
                }
                side::set_clock(step.now_ms);
                for (s, last) in stores.iter_mut().zip(&mut last) {
                    s.act(&step).await;
                    let g = s.dir().edition2_generation().await;
                    let g = g.expect("a generation").expect("a generation");
                    let opened = step.op == world::Op::Reopen;
                    if *last == Some(g) && (!opened || base.0.starts_with("sqlite")) {
                        continue;
                    }
                    assert!(all.insert(g.token), "step {n}: a token came twice");
                    *last = Some(g);
                }
            }
            assert!(all.len() > 100, "the generations moved {} times", all.len());
        });
    });
}

/// How many changes back each store can say what changed. Both must reach as
/// far, to the change.
#[test]
fn the_list_of_changes_reaches_as_far() {
    deep(|| {
        here(async {
            const PUTS: u64 = 4_200;
            let s = setup();
            let mut reach = Vec::new();
            for base in [&s.a, &s.b] {
                let at = base.fresh();
                let store = side::Side::open(&at.0, None, false, true).await;
                let d = store.dir();
                let mut all = Vec::new();
                for n in 0..PUTS {
                    let row = world::unsigned_row(n);
                    let row = ciris_persist::ask::rows::decode_statement(&row).expect("a row");
                    assert!(d.put_edition2_statement(&row).await.expect("put"));
                    all.push(d.edition2_generation().await.expect("asked").expect("one"));
                }
                // Every one near the edge, some of the rest.
                let (mut far, mut over) = (0, false);
                for (back, g) in all.iter().rev().enumerate() {
                    if back < 4_050 && back % 131 != 0 {
                        continue;
                    }
                    match d.edition2_changed_since(g).await.expect("asked") {
                        Some((_, rows)) => {
                            assert!(!over, "{back} back it says, and nearer it could not");
                            assert_eq!(rows.len(), back, "one row for each change");
                            far = back;
                        }
                        None => over = true,
                    }
                }
                assert!(over, "{PUTS} changes back a store still says");
                reach.push(far);
            }
            println!(
                "changes back a store can say: A {}, B {}",
                reach[0], reach[1]
            );
            assert_eq!(reach[0], reach[1]);
        });
    });
}

// ------------------------------------------------------------ many worlds

/// Do each piece of work of `todo`, some at a time: `BESIDE_JOBS`, or half the
/// cores, for a world keeps two processes busy.
fn many<T: Sync>(todo: &[T], work: impl Fn(&T) + Sync) {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let jobs = usize::try_from(number("BESIDE_JOBS", cores.div_ceil(2) as u64)).expect("small");
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            std::thread::Builder::new()
                .stack_size(256 << 20)
                .spawn_scoped(s, || {
                    while let Some(x) = todo.get(next.fetch_add(1, Ordering::Relaxed)) {
                        work(x);
                    }
                })
                .expect("a thread");
        }
    });
}

/// `BESIDE_STEPS` steps (1,000,000 unless said), as worlds of `BESIDE_WORLD`
/// steps, each from its own seed, `BESIDE_JOBS` at a time.
///
/// A step costs more the more a store holds (Persist reads every room's roster
/// rows for one room), so most worlds are small and one in a hundred is
/// seven times as long: that one passes the 4,096 changes SQLite's change log
/// keeps.
#[test]
#[ignore = "the full run: hours on all cores"]
fn the_long_run() {
    let total = number("BESIDE_STEPS", 1_000_000);
    let world = number("BESIDE_WORLD", 1_000);
    let first = number("BESIDE_SEED", 1);
    let mut todo: Vec<Setup> = Vec::new();
    let mut left = total;
    while left > 0 {
        let i = todo.len() as u64;
        let steps = if i % 100 == 1 { world * 7 } else { world }.min(left);
        left -= steps;
        todo.push(Setup {
            seed: first + i,
            steps,
            ..setup()
        });
    }
    let t = Instant::now();
    let done = Mutex::new((0_usize, 0_u64, 0_u64));
    // Steps by kind, by the answer they got, and reads.
    let counts = Mutex::new((
        BTreeMap::<String, u64>::new(),
        BTreeMap::<String, u64>::new(),
        BTreeMap::<&'static str, (u64, u64)>::new(),
    ));
    let apart = Mutex::new((BTreeMap::new(), BTreeMap::new(), BTreeMap::new()));
    let bad = Mutex::new(Vec::<String>::new());
    many(&todo, |s| {
        if !bad.lock().expect("no panic").is_empty() {
            return;
        }
        let since = Instant::now();
        let (stats, end) = run(s);
        if let Err(e) = end {
            let (f, given) = *e;
            let r = report(s, &f, &given);
            bad.lock().expect("no panic").push(r);
            return;
        }
        {
            let mut c = counts.lock().expect("no panic");
            for (k, (n, _)) in &stats.by_step {
                *c.0.entry(k.clone()).or_default() += n;
            }
            for (k, n) in &stats.answers {
                *c.1.entry(k.clone()).or_default() += n;
            }
            for (k, (n, said, _)) in &stats.by_read {
                let e = c.2.entry(*k).or_default();
                *e = (e.0 + n, e.1 + said);
            }
        }
        {
            let mut a = apart.lock().expect("no panic");
            stats
                .hidden
                .iter()
                .for_each(|(k, n)| *a.0.entry(*k).or_default() += n);
            stats
                .allowed
                .iter()
                .for_each(|(k, n)| *a.1.entry(*k).or_default() += n);
            let left = stats.left_out.iter();
            left.for_each(|(k, n)| *a.2.entry(k.clone()).or_default() += n);
        }
        let mut d = done.lock().expect("no panic");
        *d = (d.0 + 1, d.1 + stats.steps, d.2 + stats.reads);
        let secs = t.elapsed().as_secs_f64();
        println!(
            "seed {} in {:.0} s; {} of {} worlds, {} steps, {} reads of each side, {secs:.0} s, \
             {:.0} steps/s",
            s.seed,
            since.elapsed().as_secs_f64(),
            d.0,
            todo.len(),
            d.1,
            d.2,
            d.1 as f64 / secs
        );
    });
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "{}", bad.join("\n\n"));
    let c = counts.into_inner().expect("no panic");
    println!("STEPS DONE, by kind:");
    c.0.iter().for_each(|(k, n)| println!("  {n:>8} {k}"));
    println!("BY THE ANSWER, and what was offered:");
    c.1.iter().for_each(|(k, n)| println!("  {n:>8} {k}"));
    println!("READS of each side, and how many were not empty:");
    c.2.iter()
        .for_each(|(k, (n, said))| println!("  {n:>10} {said:>10} {k}"));
    let a = apart.into_inner().expect("no panic");
    aside(&setup().leave, &a.0, &a.1, &a.2);
    // Steps left out are not steps done.
    let left =
        |k: &String| (k.starts_with("step:") && k != "step:genesis") || k.starts_with("what:");
    let left: u64 = a.2.iter().filter(|(k, _)| left(k)).map(|(_, n)| n).sum();
    assert_eq!(done.into_inner().expect("no panic").1 + left, total);
}

/// Every plant, and every one again as `rare`: the steps until each is found.
/// `BESIDE_ONLY` keeps those with one of its words (`a,b`) in their name.
#[test]
#[ignore = "about a hundred worlds"]
fn every_planted_difference_is_found() {
    let most = number("BESIDE_STEPS", 100_000);
    let world = number("BESIDE_WORLD", 2_000);
    // Seed 4: a world that begins with a genesis.
    let first = number("BESIDE_SEED", 4);
    let only = std::env::var("BESIDE_ONLY").unwrap_or_default();
    let mut plants = Plant::all();
    // One world has one list of objects, so "one answer in sixteen" says
    // nothing there.
    let rare: Vec<String> = plants
        .iter()
        .filter(|p| *p != "nothing" && !p.ends_with("edition2_objects"))
        .map(|p| format!("rare:{p}"))
        .collect();
    plants.extend(rare);
    plants.retain(|p| only.split(',').any(|w| p.contains(w)));
    let missed = Mutex::new(Vec::new());
    println!("| planted | steps | first seen by |\n|---|---|---|");
    many(&plants, |p| {
        let (mut steps, mut fired) = (0, 0);
        for round in 0..most.div_ceil(world) {
            let (stats, f) = hunt(p, first + round, world);
            steps += stats.steps;
            fired += stats.fired;
            let Some(f) = f else {
                if p == "nothing" {
                    println!("| {p} | {steps}, no difference | |");
                    return;
                }
                continue;
            };
            let by = match &f.place {
                Where::Step => "the step's own answer",
                Where::Read(q) => q.name,
            };
            println!("| {p} | {steps} | {by} |");
            if p == "nothing" {
                missed.lock().expect("no panic").push(p.clone());
            }
            return;
        }
        println!("| {p} | NOT FOUND in {steps}; {fired} answers changed | |");
        missed.lock().expect("no panic").push(p.clone());
    });
    let missed = missed.into_inner().expect("no panic");
    assert!(missed.is_empty(), "not found: {missed:?}");
}
