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
//! | `the_long_run` (ignored) | 1,000,000 steps, many worlds on all cores |
//! | `every_planted_difference_is_found` (ignored) | all of them, with the steps each took |
//! | `a_case` (ignored) | the one file `BESIDE_CASE` names |
//! | `one_world` (ignored) | what the two above start as a process of its own |
//!
//! A world runs in one process with one clock (`host::clock`), which the test
//! sets before each step. So the worlds of a process run one at a time, and
//! the long run starts one process for each world.
//!
//! When a difference is found the test prints the seed, the step, the read and
//! both answers, and writes the shortest list of steps it can find to a file
//! that `a_case` runs by itself.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[path = "beside/planted.rs"]
mod planted;
#[path = "beside/reads.rs"]
mod reads;
#[path = "beside/rng.rs"]
mod rng;
#[path = "beside/run.rs"]
mod run;
#[path = "beside/seen.rs"]
mod seen;
#[path = "beside/side.rs"]
mod side;
#[path = "beside/world.rs"]
mod world;

use planted::Plant;
use run::{run, shorten, Case, Found, Setup, Stats, Where};
use side::Base;
use std::collections::VecDeque;
use std::future::Future;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The clock is the process's, so one world runs at a time.
static ONE: Mutex<()> = Mutex::new(());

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
        steps: number("BESIDE_STEPS", 2_000),
        handful: number("BESIDE_HANDFUL", 6),
        all_every: number("BESIDE_ALL_EVERY", 2_500),
    }
}

/// Run `body` on a big stack: a debug build of ML-DSA wants one.
fn alone<F, Fut>(body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(body());
        })
        .expect("thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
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
    if std::env::var("BESIDE_TELL").is_ok() {
        for (field, why) in reads::HIDDEN {
            println!("  not compared: {field}: {why}");
        }
        let mut by: Vec<_> = stats.by_read.iter().collect();
        by.sort_by_key(|(_, (_, t))| std::cmp::Reverse(*t));
        for (name, (n, t)) in by {
            println!("  read {name:<26} {n:>8} times {:8.2} s", t.as_secs_f64());
        }
        for (what, n) in &stats.by_step {
            println!("  step {n:>6} {what}");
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
    format!(
        "the two stores differ\n  A: {}\n  B: {}\n  seed {}, step {} ({}), at {} ms\n  \
         in {place}\n  A answers {}\n  B answers {}",
        s.a.0,
        s.b.0,
        s.seed,
        f.at.n,
        f.at.what,
        f.at.now_ms,
        f.a.show(),
        f.b.show(),
    )
}

/// Print a difference, look for the shortest steps that show it, and keep
/// them in a file. The text to fail with.
async fn report(s: &Setup, f: &Found, given: &[world::Step]) -> String {
    let mut out = describe(s, f);
    eprintln!("{out}");
    let budget = Duration::from_secs(number("BESIDE_SHORTEN_SECS", 300));
    let Some((case, short)) = shorten(s, f, given, budget).await else {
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
    alone(|| async {
        let s = setup();
        let t = Instant::now();
        let (stats, end) = run(&s).await;
        tell(&s, &stats, t.elapsed());
        if let Err(e) = end {
            let (f, given) = *e;
            panic!("{}", report(&s, &f, &given).await);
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
async fn hunt(plant: &str, seed: u64, steps: u64) -> (Stats, Option<Found>) {
    let s = Setup {
        plant: Some(Plant::parse(plant).expect("a plant")),
        seed,
        steps,
        ..setup()
    };
    let (stats, end) = run(&s).await;
    (stats, end.err().map(|e| e.0))
}

#[test]
fn a_planted_difference_is_found() {
    alone(|| async {
        let (stats, f) = hunt("nothing", 3, 150).await;
        assert!(f.is_none(), "the wrapper alone makes a difference: {f:?}");
        assert_eq!(stats.steps, 150);
        for p in [
            "drop:edition2_rows_of_family",
            "swap:edition2_voices",
            "late:edition2_rows_of_key",
            "lose-voice",
            "leave-in-family",
            "still-generation",
        ] {
            let (stats, f) = hunt(p, 3, 1_500).await;
            assert!(
                f.is_some(),
                "{p} is not found in {} steps; it changed {} answers",
                stats.steps,
                stats.fired
            );
        }
    });
}

async fn replay_file(path: &std::path::Path) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let v = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let case = Case::from_json(&v).unwrap_or_else(|| panic!("{path:?} holds no case"));
    let s = setup();
    if let Some(f) = case.replay(&s.a, &s.b).await {
        panic!("{path:?}: {}", describe(&s, &f));
    }
}

#[test]
fn the_cases_answer_the_same() {
    alone(|| async {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beside/cases");
        let Ok(files) = std::fs::read_dir(dir) else {
            return;
        };
        for f in files {
            let p = f.expect("a file").path();
            if p.extension().is_some_and(|e| e == "json") {
                replay_file(&p).await;
            }
        }
    });
}

#[test]
#[ignore = "runs the file BESIDE_CASE names"]
fn a_case() {
    let path = std::env::var("BESIDE_CASE").expect("BESIDE_CASE names a file");
    alone(|| async move { replay_file(path.as_ref()).await });
}

// ------------------------------------------------------------ many worlds

/// The line a child ends with.
const DONE: &str = "BESIDE-DONE";

/// One world in this process: started by the two runs below.
#[test]
#[ignore = "one world of a long run, started by it"]
fn one_world() {
    alone(|| async {
        let s = setup();
        let t = Instant::now();
        let (stats, end) = run(&s).await;
        tell(&s, &stats, t.elapsed());
        let what = match end {
            Ok(()) => "same".to_owned(),
            Err(e) => {
                let (f, given) = *e;
                if s.plant.is_none() || std::env::var("BESIDE_SHORTEN").is_ok() {
                    println!("{}", report(&s, &f, &given).await);
                } else {
                    println!("{}", describe(&s, &f));
                }
                let place = match &f.place {
                    Where::Step => "the step's answer".to_owned(),
                    Where::Read(q) => q.name.to_owned(),
                };
                format!("found by {place}")
            }
        };
        println!(
            "{DONE} steps={} reads={} fired={} {what}",
            stats.steps, stats.reads, stats.fired
        );
    });
}

struct Job {
    name: String,
    env: Vec<(&'static str, String)>,
}

struct Done {
    name: String,
    steps: u64,
    reads: u64,
    fired: u64,
    what: String,
    output: String,
}

/// Run each job in a process of its own, `jobs` at a time.
fn processes(mut todo: VecDeque<Job>, mut each: impl FnMut(Done)) {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let many = usize::try_from(number("BESIDE_JOBS", cores as u64)).expect("small");
    let exe = std::env::current_exe().expect("this test");
    let out = tempfile::tempdir().expect("a folder");
    let mut busy: Vec<(String, Child, std::path::PathBuf)> = Vec::new();
    let mut n = 0;
    while !todo.is_empty() || !busy.is_empty() {
        while busy.len() < many.max(1) {
            let Some(j) = todo.pop_front() else { break };
            let path = out.path().join(format!("{n}.txt"));
            n += 1;
            let file = std::fs::File::create(&path).expect("a file");
            let child = Command::new(&exe)
                .args(["--exact", "one_world", "--ignored", "--nocapture"])
                .envs(j.env)
                .stdin(Stdio::null())
                .stdout(file.try_clone().expect("a file"))
                .stderr(file)
                .spawn()
                .expect("a process");
            busy.push((j.name, child, path));
        }
        std::thread::sleep(Duration::from_millis(100));
        let mut i = 0;
        while i < busy.len() {
            if busy[i].1.try_wait().expect("the process").is_none() {
                i += 1;
                continue;
            }
            let (name, _, path) = busy.remove(i);
            let output = std::fs::read_to_string(&path).unwrap_or_default();
            let _ = std::fs::remove_file(path);
            let line = output
                .lines()
                .find_map(|l| l.split_once(DONE).map(|(_, r)| r.trim().to_owned()));
            let Some(line) = line else {
                panic!("{name} ended without a result:\n{output}");
            };
            let value = |k: &str| {
                line.split(' ')
                    .find_map(|w| w.strip_prefix(k))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
            };
            let what = line.splitn(4, ' ').nth(3).unwrap_or("").to_owned();
            each(Done {
                name,
                steps: value("steps="),
                reads: value("reads="),
                fired: value("fired="),
                what,
                output,
            });
        }
    }
}

/// `BESIDE_STEPS` steps (1,000,000 unless said), as worlds of `BESIDE_WORLD`
/// steps, each from its own seed, `BESIDE_JOBS` at a time.
#[test]
#[ignore = "the full run: many minutes on all cores"]
fn the_long_run() {
    let total = number("BESIDE_STEPS", 1_000_000);
    let world = number("BESIDE_WORLD", 5_000);
    let first = number("BESIDE_SEED", 1);
    let todo: VecDeque<Job> = (0..total.div_ceil(world))
        .map(|i| Job {
            name: format!("seed {}", first + i),
            env: vec![
                ("BESIDE_SEED", (first + i).to_string()),
                ("BESIDE_STEPS", world.min(total - i * world).to_string()),
            ],
        })
        .collect();
    let worlds = todo.len();
    let t = Instant::now();
    let (mut steps, mut reads, mut done) = (0, 0, 0);
    processes(todo, |d| {
        assert!(d.what == "same", "{}: {}\n{}", d.name, d.what, d.output);
        steps += d.steps;
        reads += d.reads;
        done += 1;
        let secs = t.elapsed().as_secs_f64();
        println!(
            "{done}/{worlds} worlds, {steps} steps, {reads} reads of each side, {secs:.0} s, \
             {:.0} steps/s",
            steps as f64 / secs
        );
    });
    assert_eq!(steps, total);
}

/// Every plant, and every one again as `rare`: the steps until each is found.
#[test]
#[ignore = "about a hundred worlds"]
fn every_planted_difference_is_found() {
    let most = number("BESIDE_STEPS", 100_000);
    // Side by side with nothing planted, 100,000 steps come from many worlds.
    let world = number("BESIDE_WORLD", 5_000);
    let first = number("BESIDE_SEED", 1);
    let only = std::env::var("BESIDE_ONLY").unwrap_or_default();
    let mut left: Vec<String> = Plant::all();
    let rare: Vec<String> = left.iter().skip(1).map(|p| format!("rare:{p}")).collect();
    left.extend(rare);
    left.retain(|p| p.contains(&only));
    let mut so_far = std::collections::BTreeMap::<String, (u64, u64)>::new();
    let mut missed = Vec::new();
    for round in 0..most.div_ceil(world) {
        let todo: VecDeque<Job> = left
            .iter()
            .map(|p| Job {
                name: p.clone(),
                env: vec![
                    ("BESIDE_PLANT", p.clone()),
                    ("BESIDE_SEED", (first + round).to_string()),
                    ("BESIDE_STEPS", world.to_string()),
                ],
            })
            .collect();
        processes(todo, |d| {
            let e = so_far.entry(d.name.clone()).or_default();
            e.0 += d.steps;
            e.1 += d.fired;
            if d.name == "nothing" {
                assert!(d.what == "same", "nothing planted: {}", d.output);
                left.retain(|p| *p != d.name);
                println!("| {} | {} steps, no difference | |", d.name, e.0);
            } else if d.what != "same" {
                left.retain(|p| *p != d.name);
                println!("| {} | {} | {} |", d.name, e.0, d.what);
            }
        });
        if left.is_empty() {
            break;
        }
    }
    for p in left {
        let (steps, fired) = so_far.get(&p).copied().unwrap_or_default();
        println!("| {p} | NOT FOUND in {steps} steps, {fired} answers changed | |");
        missed.push(p);
    }
    assert!(missed.is_empty(), "not found: {missed:?}");
}
