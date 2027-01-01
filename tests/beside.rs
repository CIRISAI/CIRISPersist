//! Two stores side by side: a world of random admissions goes into both, and
//! every read is compared (CIRISPersist#1389, step 2).
//!
//! The stores are given by their addresses, `BESIDE_A` and `BESIDE_B`. By
//! default both are SQLite in a file. `{}` in an address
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
//! | `an_agent_keeps_the_same_on_both` | what an agent keeps in two places, and what its owner reads |
//! | `every_step_of_an_agent_that_one_side_leaves_out_is_found` (ignored) | each kind of step left out on one side |
//! | `a_moved_store_goes_on_as_the_one_that_stayed` | side B is moved from SQLite into the new store in the middle of a world |
//! | `the_long_run` (ignored) | 1,000,000 steps, many worlds on all cores |
//! | `every_planted_difference_is_found` (ignored) | all of them, with the steps each took |
//! | `a_case` (ignored) | the one file `BESIDE_CASE` names |
//! | `a_world_of_an_agent` (ignored) | one such world: started by the others, never by hand |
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

#[cfg(feature = "cirisgraph")]
#[path = "beside/agents.rs"]
mod agents;
#[path = "beside/bytes.rs"]
mod bytes;
#[path = "beside/full.rs"]
mod full;
#[path = "beside/idle.rs"]
mod idle;
#[cfg(feature = "ceg")]
#[path = "beside/loss.rs"]
mod loss;
#[path = "beside/pair.rs"]
mod pair;
#[path = "beside/planted.rs"]
mod planted;
#[path = "beside/reads.rs"]
mod reads;
#[path = "beside/rng.rs"]
mod rng;
#[path = "beside/roots.rs"]
mod roots;
#[path = "beside/rules.rs"]
mod rules;
#[path = "beside/run.rs"]
mod run;
#[path = "beside/secrets.rs"]
mod secrets;
#[path = "beside/seen.rs"]
mod seen;
#[path = "beside/side.rs"]
mod side;
#[path = "beside/small.rs"]
mod small;
#[path = "beside/totals.rs"]
mod totals;
#[path = "beside/world.rs"]
mod world;

use pair::Base;
use planted::Plant;
use rng::moved;
use rules::LeaveOut;
use run::{run, shorten, Case, Found, Setup, Stats, Where};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use totals::{Kept, Totals};

/// The number that a variable says. A first seed is moved by `SHIFT`.
fn number(name: &str, otherwise: u64) -> u64 {
    let n = said(name, otherwise);
    if name == "BESIDE_SEED" {
        return moved(n);
    }
    n
}

fn said(name: &str, otherwise: u64) -> u64 {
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
    let a = address("BESIDE_A", "sqlite:///{}/a.db");
    // With the CEG store in the build it is the second one. With `ceg-under-test` the first is one too, and then a store is compared
    // with itself: the build without that switch compares it with SQLite.
    let other = if cfg!(feature = "ceg") {
        "ceg://{}/store"
    } else {
        "sqlite:///{}/store.db"
    };
    let b = address("BESIDE_B", other);
    let mut leave = std::env::var("BESIDE_LEAVE_OUT").unwrap_or_default();
    if side::in_memory(&a.0) != side::in_memory(&b.0) {
        // The fuse of a halt counts from the start of a process, and a store in
        // memory cannot be killed. So the accord is for two of one sort.
        leave.push_str(",step:Accord");
    }
    Setup {
        a,
        b,
        plant: std::env::var("BESIDE_PLANT")
            .ok()
            .map(|p| Plant::parse(&p).unwrap_or_else(|e| panic!("BESIDE_PLANT: {e}"))),
        seed: number("BESIDE_SEED", 1),
        steps: number("BESIDE_STEPS", 600),
        handful: number("BESIDE_HANDFUL", 5),
        all_every: number("BESIDE_ALL_EVERY", 2_500),
        leave: LeaveOut::parse(&leave).unwrap_or_else(|e| panic!("BESIDE_LEAVE_OUT: {e}")),
        keys: run::keys_of_this_device(number("BESIDE_SEED", 1)),
        by_the_engine: false,
        nothing_cut: false,
        full: None,
        moved: None,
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

/// Both disks are full for a stretch in the middle: what a side refused then it
/// takes when there is room again, and the rest of the world is equal. One world
/// of each kind ([`world`] leans by the last digit of the seed).
#[test]
#[ignore = "it mounts a small disk for each side, which needs the right to"]
fn the_disk_is_full_for_a_while() {
    deep(|| {
        let first = number("BESIDE_SEED", 1);
        let steps = number("BESIDE_WORLD", 600);
        let seeds: Vec<u64> = (first..first + number("BESIDE_WORLDS", 10)).collect();
        let found = std::sync::Mutex::new(Vec::new());
        let sum = Mutex::new(Totals::default());
        many(&seeds, |&seed| {
            let s = Setup {
                seed,
                steps,
                b: address("BESIDE_B", "ceg://{}/store"),
                keys: run::keys_of_this_device(seed),
                full: Some((steps / 2, number("BESIDE_FULL", 30))),
                ..setup()
            };
            let (stats, end) = run::run(&s);
            println!("seed {seed}: {} steps, {} reads", stats.steps, stats.reads);
            sum.lock().expect("no panic").add(Totals::of(&stats, 0.0));
            if let Err(e) = end {
                let mut found = found.lock().expect("no panic");
                found.push(report(&s, &e.0, &e.1));
            }
        });
        // What this test is about has to have happened.
        let (sum, worlds) = (sum.into_inner().expect("no panic"), seeds.len() as u64);
        let mut found = found.into_inner().expect("no panic");
        found.extend(sum.fewer_than(&[
            ("(full disk): steps refused by both", worlds * 10),
            ("(full disk): steps that erase, given", worlds.div_ceil(2)),
            // A world can end before its stretch (`rules::PLACE_TWICE`).
            (
                "(full disk): starts on a full disk, both open",
                worlds * 4 / 5,
            ),
            ("(full disk): reads equal while it is full", worlds * 1_000),
        ]));
        assert!(found.is_empty(), "{}", found.join("\n\n"));
    });
}

/// **Side B is an SQLite store that is moved into the new one in the middle of the world** (CIRISPersist#1389, step 4). All that it says then, and after every later step,
/// is what the store that stayed says. So what was erased before the move stays erased when a peer offers it again behind it. One world of each kind
/// ([`world`] leans by the last digit of the seed): `BESIDE_WORLDS`, `BESIDE_WORLD` steps each.
///
/// Not in a build with `ceg-under-test`: there an SQLite address opens the new store.
#[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
#[test]
fn a_moved_store_goes_on_as_the_one_that_stayed() {
    deep(|| {
        let first = number("BESIDE_SEED", 1);
        let steps = number("BESIDE_WORLD", 200);
        let seeds: Vec<u64> = (first..first + number("BESIDE_WORLDS", 10)).collect();
        let found = Mutex::new(Vec::new());
        let sum = Mutex::new(Totals::default());
        many(&seeds, |&seed| {
            let s = Setup {
                seed,
                steps,
                b: address("BESIDE_MOVED", "sqlite:///{}/store.db"),
                keys: run::keys_of_this_device(seed),
                // not always in the middle, so that some worlds are moved young and some old
                moved: Some(steps * (2 + seed % 7) / 10),
                ..setup()
            };
            let (stats, end) = run::run(&s);
            println!("seed {seed}: {} steps, {} reads", stats.steps, stats.reads);
            sum.lock().expect("no panic").add(Totals::of(&stats, 0.0));
            if let Err(e) = end {
                let mut found = found.lock().expect("no panic");
                found.push(report(&s, &e.0, &e.1));
            }
        });
        let (sum, worlds) = (sum.into_inner().expect("no panic"), seeds.len() as u64);
        let mut found = found.into_inner().expect("no panic");
        // what this test is about has to have happened, in nearly every world
        found.extend(sum.fewer_than(&[(
            "(moved): side B was moved, and all was read",
            worlds * 4 / 5,
        )]));
        assert!(found.is_empty(), "{}", found.join("\n\n"));
    });
}

/// One store: started by [`pair`], and told what to do over the line it calls.
#[test]
#[ignore = "one side: started by the other tests"]
fn a_side() {
    let at = std::env::var(pair::LINE).expect("the other tests start a side");
    if let Ok(filter) = std::env::var("BESIDE_LOG") {
        // What Persist logs, each side's process by its number.
        let sub = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::io::stderr);
        let _ = sub.try_init();
        eprintln!("--- side, process {}", std::process::id());
    }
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
fn aside(leave: &LeaveOut, t: &Totals) {
    t.print(false);
    for name in leave
        .names()
        .filter(|n| !t.left_out.keys().any(|k| k.starts_with(*n)))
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
    aside(&s.leave, &Totals::of(stats, secs));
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
    if s.full.is_some() || s.moved.is_some() {
        // The steps alone do not say when the disk was full, or the store was moved.
        return out;
    }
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
        // What came of it: a world that hardly did or read anything compares
        // nothing. Six worlds had 14 kinds of step and 117 reads or more.
        let said = stats.by_read.values().filter(|r| r.1 > 0).count();
        let kinds = stats.by_step.len();
        let world = s.steps >= 600 && s.plant.is_none() && s.leave.names().next().is_none();
        if world {
            assert!(kinds >= 12, "only {kinds} kinds of step came");
            assert!(said >= 100, "only {said} reads were ever not empty");
            assert!(stats.steps * 5 >= s.steps * 4, "only {} steps", stats.steps);
        }
    });
}

#[test]
fn the_same_seed_makes_the_same_world() {
    let (mut a, mut b) = (world::World::new(moved(7)), world::World::new(moved(7)));
    for _ in 0..1_500 {
        let (x, y) = (a.next(), b.next());
        assert_eq!(x, y);
        // And a step survives its file.
        assert_eq!(world::Step::from_json(&x.to_json()).as_ref(), Some(&x));
    }
}

/// Steps until `plant` is found; `None` if it is not.
fn hunt(plant: &str, seed: u64, steps: u64) -> (Stats, Option<Found>) {
    // With `BESIDE_NO_DAMAGE` nothing is planted, and the tests have to fail.
    let none = std::env::var("BESIDE_NO_DAMAGE").is_ok();
    let plant = Plant::parse(if none { "nothing" } else { plant }).expect("a plant");
    let s = Setup {
        plant: Some(plant),
        seed,
        steps,
        keys: run::keys_of_this_device(seed),
        ..setup()
    };
    let (stats, end) = run(&s);
    (stats, end.err().map(|e| e.0))
}

#[test]
fn a_planted_difference_is_found() {
    deep(|| {
        let (stats, f) = hunt("nothing", moved(3), 150);
        if let Some(f) = f {
            panic!(
                "the wrapper alone makes a difference: {}",
                describe(&setup(), &f)
            );
        }
        // Some steps would erase nothing, and are left out (`idle.rs`).
        assert!((120..=150).contains(&stats.steps), "{} steps", stats.steps);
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
            let (stats, f) = hunt(p, moved(3), 1_500);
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
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "both sides are the CEG store then, and neither can say it (#1389)"
)]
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
    // A place in the feed given twice: this pattern and nothing near it. The row of each statement has a voice that came long
    // before, and one of a later time: only the statement's own place counts.
    let row = |n: u8| ciris_persist::federation::edition2::names::RowId([n; 32]);
    let others = |its: &str| {
        let (before, after) = ([200u8; 32], [201u8; 32]);
        t(&format!("Ok([({before:?}, 3){its}, ({after:?}, 999)])"))
    };
    let held = |n: u8, us: i64| others(&format!(", ({:?}, {us})", [n; 32]));
    let new = "Ok(Row { row_id: 1, new: true })";
    let step = |p: &mut rules::Places, n: u8, answer: &str| {
        p.answered(&t(answer), &t(answer), Some((row(n), [n; 32])));
    };
    let met = |us: &[(i64, i64)]| {
        let mut p = rules::Places::default();
        let each = us.iter().zip(1..).map(|((a, b), n)| {
            step(&mut p, n, new);
            p.given(&held(n, *a), &held(n, *b))
        });
        each.last()
    };
    assert_eq!(met(&[(7, 7), (7, 8)]), Some(true));
    assert_eq!(met(&[(5, 5), (9, 9), (6, 10)]), Some(true));
    // A new place on one side; more than one past; B below; at the start.
    for other in [
        &[(7, 7), (8, 9)][..],
        &[(7, 7), (7, 9)],
        &[(7, 7), (8, 7)],
        &[(7, 8)],
    ] {
        assert_eq!(met(other), Some(false), "{other:?}");
    }
    // Written and dropped at once: its place is given again, once.
    let after = |answer: &str, its_place: &Ans, now_us: i64, b: i64| {
        let mut p = rules::Places::default();
        step(&mut p, 1, new);
        p.given(&held(1, 7), &held(1, 7));
        step(&mut p, 2, answer);
        p.now_us = now_us;
        p.given(its_place, its_place);
        step(&mut p, 3, new);
        p.given(&held(3, 8), &held(3, b))
    };
    let (gone, again) = (others(""), new.replace("true", "false"));
    // It had the clock for its place, which was ahead by then.
    let ahead = |b: i64| after(&again, &gone, 100, b);
    assert_eq!([99, 100, 101, 102].map(ahead), [false, false, true, false]);
    assert!(after(new, &gone, 0, 9));
    assert!(!after(new, &gone, 0, 10));
    assert!(!after(new, &held(2, 7), 0, 9));
    assert!(!after(&again, &gone, 0, 9));
    assert!(!after("Err(refused, new: true)", &gone, 0, 9));
    // Asked about the row of the step, and by the read that says the place of each voice.
    let mut p = rules::Places::default();
    step(&mut p, 4, new);
    let asks = |name, n| p.is_of_the_step(&read(name, &[row(n)], &[], &[]));
    assert!(asks("first_held_each", 4) && !asks("first_held_each", 5) && !asks("first_held", 4));
    assert_eq!(
        rules::not_yet(&t("Err(Backend(\"ceg: not yet: a_function\"))")),
        Some("a_function")
    );
    deep(|| {
        for open in ["Reopen", "Kill"] {
            // The first world, without a genesis, that has it early, and a mark before it: without one nothing is asked across the open.
            let early = |seed: &u64| {
                let (mut w, mut marked) = (world::World::new(*seed), false);
                (0..120).position(|_| {
                    let op = w.next().op;
                    marked |= matches!(op, world::Op::Mark);
                    marked && op.kind() == open
                })
            };
            let seeds = (1..2_000).step_by(2).map(moved);
            let seed = { seeds }.find(|s| early(s) > Some(30));
            let seed = seed.expect("a world with an early open");
            let steps = 150;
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
                side::Side::open(&one.0, None, false, Some(BTreeSet::new())).await,
                side::Side::open(&two.0, None, false, Some(BTreeSet::new())).await,
            ];
            let mut all = BTreeSet::new();
            let mut last = [None, None];
            let mut w = world::World::new(moved(1));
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
                let store = side::Side::open(&at.0, None, false, Some(BTreeSet::new())).await;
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

// ------------------------------------------------------------- lost facts

/// Side B loses facts at the end of each world; then every read is asked. An
/// answer that is not SQLite's must have been told
/// (`beside/loss.rs`). `BESIDE_WORLD` steps for each of `BESIDE_WORLDS` worlds.
#[cfg(feature = "ceg")]
#[test]
#[ignore = "a group of worlds of its own: about a minute each"]
fn no_answer_is_wrong_in_silence_after_a_loss() {
    deep(|| {
        let first = number("BESIDE_SEED", 1);
        let whens = ["open", "sweep", "takedown sweeps"];
        let mut all = whens.map(|_| loss::Answered::default());
        let mut silent = Vec::new();
        let (mut waited, mut rows_answered) = ([0, 0], 0);
        let (mut at_the_gate, mut control) = (0, 0);
        // The worlds that have the most of what is to be spoilt, of eight times as
        // many: in most worlds nothing was ordered by one given law.
        let (worlds, steps) = (number("BESIDE_WORLDS", 4), number("BESIDE_WORLD", 400));
        let lose = std::env::var("BESIDE_LOSE").unwrap_or_default();
        let mut seeds: Vec<u64> = (first..first + worlds).collect();
        if lose.starts_with("headers:") {
            seeds = (first..first + 8 * worlds).collect();
            seeds.sort_by_key(|s| std::cmp::Reverse(world::World::purges_of(*s, steps, &lose)));
        }
        let mut left = worlds;
        for seed in seeds {
            if left == 0 {
                break;
            }
            let s = Setup {
                seed,
                steps,
                b: address("BESIDE_B", "ceg://{}/store"),
                keys: run::keys_of_this_device(seed),
                // This door keeps the words that come with a row; without them
                // the question whether words are given away says little.
                by_the_engine: true,
                nothing_cut: std::env::var("BESIDE_LOSE").is_ok_and(|l| l == "heads"),
                ..setup()
            };
            let (_, end) = run::run_then(&s, |pair, seen| loss::lose_and_ask(pair, seen, seed));
            if matches!(&end, Ok(Some(Err(why))) if why == loss::NOTHING_THERE) {
                println!("seed {seed}: {}", loss::NOTHING_THERE);
                continue;
            }
            left -= 1;
            match end {
                Err(e) => panic!("before the loss: {}", report(&s, &e.0, &e.1)),
                Ok(None) => println!("seed {seed}: ended early"),
                Ok(Some(Err(why))) => silent.push(format!("seed {seed}: {why}")),
                Ok(Some(Ok(o))) => {
                    control += o.words_before.2;
                    for (g, when) in o.gate.iter().zip(["before", "after"]) {
                        at_the_gate += g.asked;
                        println!(
                            "  the gate {when} the sweep, for withdrawn rows: {} asked, {} no and \
                             {} yes on both, {} stopped, {} held back, {} as before the kill, {} GIVEN AWAY; the door \
                             behind it hands out {}",
                            g.asked,
                            g.both_no,
                            g.both_yes,
                            g.stopped,
                            g.held_back,
                            g.as_before,
                            g.given_away.len(),
                            g.handed_out
                        );
                        println!("  families as before: {:?}", g.families);
                        println!("  words of withdrawn rows given: {}", g.words.len());
                        let words = g.words.iter().take(3);
                        silent.extend(words.map(|t| format!("seed {seed}: WORDS GIVEN {t}")));
                        let gave = g.given_away.iter().take(3);
                        gave.clone().for_each(|t| println!("  GIVEN AWAY {t}"));
                        silent.extend(gave.map(|t| format!("seed {seed}: GIVEN AWAY {t}")));
                    }
                    let (a, b, both, asked) = o.words_before;
                    println!(
                        "  words given before the kill, of withdrawn rows: A {a}, B {b}; the control, \
                         rows nobody withdrew, after it: {both} of {asked}; rows (control, withdrawn): {:?}",
                        o.rows_with_words
                    );
                    for ((w, n), when) in o.waiting.iter().zip(&mut waited).zip(["before", "after"])
                    {
                        println!(
                            "  rows that wait, {when} the keys are told: {:?}; {} asked; SQLite's gate \
                             gives {}, its door by row {}; side B {}",
                            w.rows,
                            w.asked,
                            w.sqlite.0,
                            w.sqlite.1,
                            w.given.len()
                        );
                        *n += w.rows.values().sum::<u64>();
                        let given = w.given.iter().take(3);
                        silent
                            .extend(given.map(|t| format!("seed {seed}: WAITS AND IS GIVEN {t}")));
                    }
                    println!(
                        "  bytes that SQLite deleted and side B has: {:?}; {} questions at the gates, {} \
                         offered to somebody (of bytes both have, asked and offered: {:?}); it says {:?}",
                        o.kept.addresses,
                        o.kept.asked,
                        o.kept.given.len(),
                        o.kept.control,
                        o.kept.said
                    );
                    println!("  the control says {:?}", o.kept.control_said);
                    println!(
                        "  offered for another file with the same piece, that stands: {} {:?}",
                        o.kept.another.len(),
                        o.kept.another.iter().take(3).collect::<Vec<_>>()
                    );
                    println!("  the store tells of itself: {} characters", o.news.len());
                    if loss::index_alone() && !o.news.is_empty() {
                        silent.push(format!("seed {seed}: THE INDEX ALONE, AND NEWS {}", o.news));
                    }
                    let given = o.kept.given.iter().take(3);
                    silent.extend(given.map(|t| format!("seed {seed}: BYTES OFFERED {t}")));
                    let w = o.word;
                    println!(
                        "  the word {} for {} rows: {} reads, {} say that a record is damaged, {} held back and told, {} unequal",
                        if w.keep { "keep" } else { "delete" },
                        w.rows,
                        w.asked,
                        w.damaged,
                        w.held_back,
                        w.unequal.len()
                    );
                    rows_answered += w.rows;
                    for t in w.unequal.iter().take(3) {
                        println!("  AFTER THE WORD {t}");
                    }
                    silent.extend(
                        w.unequal
                            .iter()
                            .take(3)
                            .map(|t| format!("seed {seed}: AFTER THE WORD {t}")),
                    );
                    for ((one, sum), when) in o.answered.into_iter().zip(&mut all).zip(whens) {
                        for t in &one.first {
                            println!("  after the {when}: {t}");
                            // Told by something else, or long before, is not told.
                            if ["Silent", "Before", "ByAnother"]
                                .iter()
                                .any(|h| t.starts_with(h))
                            {
                                silent.push(format!("seed {seed}, after the {when}: {t}"));
                            }
                        }
                        sum.add(one);
                    }
                    println!(
                        "seed {seed}: done, {} things to look at so far",
                        silent.len()
                    );
                }
            }
        }
        for (sum, when) in all.iter().zip(whens) {
            println!("after the {when}:");
            sum.print();
        }
        println!(
            "rows that waited: {} before the keys were told, {} after; {rows_answered} were answered",
            waited[0], waited[1]
        );
        let worlds = number("BESIDE_WORLDS", 4);
        let mut floors = vec![
            (
                "questions at the gate for withdrawn rows",
                at_the_gate,
                worlds * 100,
            ),
            ("words of rows nobody withdrew, given", control, worlds),
        ];
        floors.extend(loss::floors(worlds, &all));
        for (what, n, floor) in floors {
            println!("  {what}: {n}, at least {floor}");
            if n < floor {
                silent.push(format!("{what}: only {n}, and it has to be {floor}"));
            }
        }
        assert!(silent.is_empty(), "{}", silent.join("\n\n"));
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

/// The floors of the long run stop a run that counted nothing, and one in which a
/// kind of step did its work too seldom.
#[test]
fn a_long_run_that_did_little_is_stopped() {
    let floors = include_str!("beside/floors.txt");
    let each = floors.lines().filter_map(|l| l.split(' ').next());
    let each = each.filter_map(|n| n.parse::<u64>().ok());
    let asked = each.filter(|n| *n >= totals::SELDOM).count();
    assert!(asked > 250, "only {asked} floors");
    let mut run = Totals {
        steps: 100_000,
        ..Totals::default()
    };
    assert_eq!(
        run.too_little(floors).len(),
        asked + run::ERASING.len(),
        "each floor asks, and each kind that erases"
    );
    // One of three is enough, and less is not.
    for (did, not, stopped) in [(100, 200, false), (99, 201, true)] {
        for (what, n) in [("something", did), ("nothing", not)] {
            run.by_kind
                .insert(format!("(steps that erase): Lapse removed {what}"), n);
        }
        let few = run.too_little(floors);
        assert_eq!(few.iter().any(|f| f.starts_with("Lapse: only")), stopped);
    }
}

/// One world of an agent; [`agents::world`] starts it.
#[cfg(feature = "cirisgraph")]
#[test]
#[ignore = "started by the other tests"]
fn a_world_of_an_agent() {
    deep(agents::run_world);
}

/// What an agent keeps in two places, and what its owner reads of it, is the
/// same on both stores: `BESIDE_WORLDS` worlds of `BESIDE_WORLD` steps.
#[cfg(feature = "cirisgraph")]
#[test]
fn an_agent_keeps_the_same_on_both() {
    let (first, s) = (number("BESIDE_SEED", 1), setup());
    let seeds: Vec<u64> = (first..first + number("BESIDE_WORLDS", 1)).collect();
    let (sum, bad) = (Mutex::new(Totals::default()), Mutex::new(Vec::new()));
    let plant = std::env::var("BESIDE_AGENT_PLANT").unwrap_or_default();
    many(&seeds, |&seed| {
        let t = Instant::now();
        match agents::world(&s.a.0, &s.b.0, seed, number("BESIDE_WORLD", 60), &plant) {
            Ok(one) => sum.lock().expect("no panic").add(one),
            Err(e) => bad.lock().expect("no panic").push(e),
        }
        println!("seed {seed} in {:.0} s", t.elapsed().as_secs_f64());
    });
    let sum = sum.into_inner().expect("no panic");
    sum.print(true);
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "{}", bad.join("\n\n"));
    // A short world has the most common kinds of step; the long run has a floor
    // for each (`floors.txt`).
    let kinds = sum.by_step.len();
    assert!(kinds >= 12, "only {kinds} kinds of step came");
}

/// Each door that erases is given more than one list of a store holds: both take
/// all of it, and every read after it is the same.
#[test]
#[ignore = "some minutes: thousands of rows for one step"]
fn a_step_that_erases_takes_more_than_one_list() {
    let only = std::env::var("BESIDE_ONLY").unwrap_or_default();
    let all: Vec<_> = world::MANY
        .into_iter()
        .filter(|(what, _)| only.split(',').any(|w| what.contains(w)))
        .collect();
    let bad = Mutex::new(Vec::new());
    many(&all, |(what, n)| {
        let t = Instant::now();
        let s = Setup {
            seed: moved(4),
            keys: BTreeSet::new(),
            ..setup()
        };
        let said = match run::run_many(&s, what, *n) {
            Ok(said) => said,
            Err(f) => {
                let f = describe(&s, &f);
                return bad.lock().expect("no panic").push(format!("{what}: {f}"));
            }
        };
        // All of it went, or the step had nothing to show for.
        let took = |part: &str| said.contains(part);
        let whole = match *what {
            "steward purge" => took("records: 1050") && took("rows_dropped: 10"),
            "withdrawal sweep" => took("settled: 10"),
            "takedown sweep" => said.matches("tombstoned: true").count() == *n,
            "lapse" => took("statements: 1050"),
            "upkeep" | "shut out nodes" => took(&format!("Ok({n})")),
            "routes not seen" | "peers not seen" => {
                took(&format!("Ok({})", n - 20)) && took("Ok(20)")
            }
            _ => took("Ok(true)"),
        };
        if !whole {
            let said: String = said.chars().take(600).collect();
            bad.lock()
                .expect("no panic")
                .push(format!("{what}: not all of {n} went: {said}"));
        }
        let short: String = said
            .lines()
            .map(|l| l.chars().take(260).collect::<String>() + "\n")
            .take(4)
            .collect();
        println!(
            "{what}, {n}, in {:.0} s:\n{short}",
            t.elapsed().as_secs_f64()
        );
    });
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "{}", bad.join("\n\n"));
}

/// A step of an agent's world that one side does not do is found.
#[cfg(feature = "cirisgraph")]
#[test]
#[ignore = "some minutes"]
fn every_step_of_an_agent_that_one_side_leaves_out_is_found() {
    let s = setup();
    let missed = agents::plants(&s.a.0, &s.b.0, |plants, one| many(plants, |p| one(p)));
    assert!(missed.is_empty(), "NOT FOUND: {missed:#?}");
}

/// `BESIDE_STEPS` steps (1,000,000 unless said), as worlds of `BESIDE_WORLD`
/// steps, each from its own seed, `BESIDE_JOBS` at a time.
///
/// A step costs more the more a store holds (Persist reads every room's roster
/// rows for one room), so most worlds are small and one in a hundred is
/// seven times as long: that one passes the 4,096 changes SQLite's change log
/// keeps.
///
/// With `BESIDE_KEEP=<file>` a run that was stopped goes on with the worlds it
/// had not finished.
#[test]
#[ignore = "the full run: hours on all cores"]
fn the_long_run() {
    let total = number("BESIDE_STEPS", 1_000_000);
    let world = number("BESIDE_WORLD", 1_000);
    let first = number("BESIDE_SEED", 1);
    // One world in a hundred is so many times as long.
    let long = number("BESIDE_LONG", 7);
    // More worlds than are needed: one that meets `rules::PLACE_TWICE` ends
    // early, and the run goes on until the steps are done.
    let mut todo: Vec<Setup> = (0..2 * total.div_ceil(world) + 2)
        .map(|i| Setup {
            seed: first + i,
            steps: if i % 100 == 1 { world * long } else { world },
            keys: run::keys_of_this_device(first + i),
            ..setup()
        })
        .collect();
    let kept = Kept::from_env();
    let sum = kept.take(&mut todo);
    println!(
        "{} worlds, {} steps were done before",
        sum.worlds, sum.steps
    );
    let (t, before) = (Instant::now(), sum.steps);
    let sum = Mutex::new(sum);
    let bad = Mutex::new(Vec::<String>::new());
    many(&todo, |s| {
        let enough = {
            let d = sum.lock().expect("no panic");
            d.steps - d.of_agents() + d.steps_left_out() >= total
        };
        if enough || !bad.lock().expect("no panic").is_empty() {
            return;
        }
        let since = Instant::now();
        let (stats, end) = run(s);
        if let Err(e) = end {
            let (f, given) = *e;
            let r = report(s, &f, &given);
            println!("{r}");
            bad.lock().expect("no panic").push(r);
            return;
        }
        let took = since.elapsed().as_secs_f64();
        #[cfg_attr(not(feature = "cirisgraph"), allow(unused_mut))]
        let mut one = Totals::of(&stats, took);
        // One in twelve has a world of an agent beside it; its steps are not
        // among the steps this run has to do.
        #[cfg(feature = "cirisgraph")]
        if s.seed % 12 == 5 {
            match agents::world(&s.a.0, &s.b.0, s.seed, number("BESIDE_AGENT", 100), "") {
                Ok(its) => one.add(its),
                Err(e) => return bad.lock().expect("no panic").push(e),
            }
        }
        let mut d = sum.lock().expect("no panic");
        kept.put(s, &one);
        let hundreds = d.steps / 100_000;
        d.add(one);
        let secs = t.elapsed().as_secs_f64();
        println!(
            "seed {} in {took:.0} s; {} worlds, {} steps, {} reads of each side, \
             {secs:.0} s, {:.0} steps/s",
            s.seed,
            d.worlds,
            d.steps,
            d.reads,
            (d.steps - before) as f64 / secs
        );
        if d.steps / 100_000 > hundreds {
            println!("--- {} steps without a difference", d.steps);
            d.print(false);
        }
    });
    let bad = bad.into_inner().expect("no panic");
    assert!(bad.is_empty(), "{}", bad.join("\n\n"));
    let sum = sum.into_inner().expect("no panic");
    println!(
        "{} steps in {} worlds, {:.0} s if one after the other",
        sum.steps, sum.worlds, sum.secs
    );
    sum.print(true);
    println!("  {} of the steps are of an agent", sum.of_agents());
    if let Some(file) = std::env::var_os("BESIDE_COUNTS_OUT") {
        std::fs::write(file, sum.counted()).expect("the counts are written");
    }
    if let Some(file) = std::env::var_os("BESIDE_FLOORS_OUT") {
        std::fs::write(file, sum.as_floors()).expect("the floors are written");
    } else if total >= 100_000 {
        let few = sum.too_little(include_str!("beside/floors.txt"));
        assert!(few.is_empty(), "TOO LITTLE: {few:#?}");
    }
    let never = setup().leave;
    never
        .names()
        .filter(|n| !sum.left_out.keys().any(|k| k.starts_with(*n)))
        .for_each(|n| println!("  LEFT OUT, never met: {n}"));
    // Steps left out are not steps done.
    assert!(sum.steps - sum.of_agents() + sum.steps_left_out() >= total);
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
