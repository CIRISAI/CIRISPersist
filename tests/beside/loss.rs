//! What the new store does after it lost facts, beside a store that lost none.
//!
//! The facts of a store in a folder are in `own-*`, its statements in `log-*`,
//! and `index` is a cache. A few bytes in the middle of the facts are spoilt and
//! the index is gone: the store cannot know any more which facts it had. It has
//! to say so ([`ciris_persist::Engine::store_news`]) with every answer that may
//! be wrong for it.

use super::pair::Pair;
use super::reads::{read, Ans};
use super::rng::Rng;
use super::rules::{compare, Verdict};
use super::run::Stats;
use super::seen::Seen;
use super::world::{Op, Step};
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::erasable::split;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Spoil the facts of the store at `url` in some places.
fn spoil(url: &str, rng: &mut Rng) {
    let folder = Path::new(url.strip_prefix("ceg://").expect("a store in a folder"));
    let mut facts: Vec<_> = std::fs::read_dir(folder)
        .expect("the store's folder")
        .map(|f| f.expect("a file").path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.starts_with("own-0")
        })
        .collect();
    facts.sort();
    let file = &facts[0];
    let mut bytes = std::fs::read(file).expect("the facts");
    // The file is longer than what is in it; the end is not touched, for damage
    // there reads as a write that was cut.
    let used = bytes
        .iter()
        .rposition(|b| *b != 0)
        .expect("facts are there");
    for _ in 0..1 + rng.below(3) {
        let at = used / 10 + rng.usize(used * 7 / 10);
        for b in &mut bytes[at..at + 40] {
            *b ^= 0xA7;
        }
    }
    std::fs::write(file, bytes).expect("the facts are written");
    std::fs::remove_file(folder.join("index")).expect("the index goes");
}

/// Let reads go on after a loss, as if the store's table said so: those that
/// `BESIDE_GO_ON` names, with commas between them, or `all`.
#[cfg(feature = "ceg-under-test")]
pub fn go_on(engine: &ciris_persist::Engine) {
    use ciris_persist::engine::BackendDispatch;
    let (Ok(names), BackendDispatch::Ceg(ceg)) = (std::env::var("BESIDE_GO_ON"), engine.backend())
    else {
        return;
    };
    let all: Vec<&str> = include_str!("../../src/store/ceg/lost.rs")
        .lines()
        .filter_map(|l| l.trim().strip_prefix("(\"")?.split_once("\", "))
        .map(|(name, _)| name)
        .collect();
    assert!(all.contains(&"purge_tombstoned"), "the store's table");
    let names: Vec<&str> = names.split(',').collect();
    for name in all {
        if names == ["all"] || names.contains(&name) {
            ceg.for_tests().let_go_on(name);
        }
    }
}

/// By read: asked; the same as SQLite's; another one and told; another one and
/// NOT told.
pub type Told = BTreeMap<&'static str, (u64, u64, u64, u64)>;

/// What the gate said for the rows that a held withdrawal names, for every key.
#[derive(Default, Debug)]
pub struct Gate {
    /// The questions, and how often both said no, both yes.
    pub asked: u64,
    pub both_no: u64,
    pub both_yes: u64,
    /// SQLite says no, and side B gives no answer.
    pub stopped: u64,
    /// SQLite says yes, and side B does not.
    pub held_back: u64,
    /// SQLite says no now that its sweep has run, and side B says yes as SQLite
    /// itself did before the kill: the withdrawal is held, and nobody has carried
    /// it out. No effect of the loss.
    pub as_before: u64,
    /// The families of those rows, and how many rows of each.
    pub families: BTreeMap<String, BTreeSet<RowId>>,
    /// The words of a withdrawn row are handed to somebody by side B, and SQLite
    /// hands them to nobody.
    pub words: Vec<String>,
    /// SQLite says no, and said no before the kill, and side B says yes:
    /// something withdrawn is given away because facts were lost.
    pub given_away: Vec<String>,
    /// The door behind the gate hands the row out on side B alone. Listed and
    /// not asserted: it is no gate by its own text.
    pub handed_out: u64,
}

/// What the two sides said of the withdrawn rows before the kill.
#[derive(Default)]
struct Was {
    /// SQLite's gate said yes to these.
    yes: BTreeSet<(RowId, String)>,
    family: BTreeMap<RowId, String>,
    /// How often each side handed the words of such a row to somebody, and how
    /// often both did for a row that is not withdrawn.
    words: (u64, u64, u64),
}

/// Is this answer of `statement_for_peer` a statement with its words?
fn with_words(a: &Ans) -> bool {
    let Ans::Text(s) = a else { return false };
    let hex = s
        .strip_prefix("Ok(Some(\"")
        .and_then(|s| s.strip_suffix("\"))"));
    let bytes = hex.and_then(|h| hex::decode(h).ok());
    bytes.is_some_and(|b| split(&b).is_some_and(|(_, words)| !words.is_empty()))
}

pub struct Outcome {
    /// [`Was::words`].
    pub words_before: (u64, u64, u64),
    pub told: Told,
    /// Before side B's first sweep, where no cut has gone through since the loss,
    /// and after it.
    pub gate: [Gate; 2],
    /// The reads that are unequal after one more withdrawal sweep, by name, and
    /// the rows they are about.
    pub after_sweep: BTreeMap<&'static str, u64>,
    pub rows_after_sweep: BTreeSet<RowId>,
    /// The first unequal answers that were not told.
    pub silent: Vec<String>,
}

/// Lose facts on side B and ask everything. An error if the store does not open.
pub fn lose_and_ask(pair: &mut Pair, seen: &Seen, seed: u64) -> Result<Outcome, String> {
    let mut rng = Rng::new(seed);
    let mut was = Was::default();
    for row in seen.withdrawn() {
        if let (Ans::Bytes(v), _, _) = pair.ask_with_news(&read("voices", &[row], &[], &[])) {
            let family = v.first().and_then(|v| family_of_statement(v));
            was.family.extend(family.map(|(f, _)| (row, f.to_string())));
        }
        for key in seen.keys() {
            let (a, _, _) = pair.ask_with_news(&read("may_receive", &[row], &[key], &[]));
            if a == Ans::Text("Ok(Yes)".into()) {
                was.yes.insert((row, key.clone()));
            }
            let q = read("statement_for_peer", &[row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            was.words.0 += u64::from(with_words(&a));
            was.words.1 += u64::from(with_words(&b));
        }
    }
    pair.kill_and(|url| spoil(url, &mut rng))?;
    // The same of rows that nobody withdrew: there words have to be seen.
    let withdrawn = seen.withdrawn();
    let others = seen.rows().filter(|r| !withdrawn.contains(r)).take(60);
    for (row, key) in others.flat_map(|r| seen.keys().take(6).map(move |k| (r, k))) {
        let q = read("statement_for_peer", &[*row], &[key], &[]);
        let (a, b, _) = pair.ask_with_news(&q);
        was.words.2 += u64::from(with_words(&a) && with_words(&b));
    }
    let words_before = was.words;
    let before = ask_the_gate(pair, seen, &was);
    pair.tell_keys_to_b();
    let mut out = Outcome {
        told: Told::new(),
        gate: [before, ask_the_gate(pair, seen, &was)],
        words_before,
        after_sweep: BTreeMap::new(),
        rows_after_sweep: BTreeSet::new(),
        silent: Vec::new(),
    };
    for q in seen.everything() {
        let (a, b, moved) = pair.ask_with_news(&q);
        let e = out.told.entry(q.name).or_default();
        e.0 += 1;
        // An answer that names the loss or the damage tells it too.
        let names = ["records lost", "a damaged record in"];
        let told = moved || matches!(&b, Ans::Text(s) if names.iter().any(|n| s.contains(n)));
        match (compare(Some(&q), &a, &b), told) {
            (Verdict::Same | Verdict::Allowed(_), _) => e.1 += 1,
            (Verdict::Differ, true) => e.2 += 1,
            (Verdict::Differ, false) => {
                e.3 += 1;
                // One for each read.
                if e.3 == 1 {
                    let (a, b) = Ans::show(&a, &b);
                    out.silent
                        .push(format!("{}\n  A {a}\n  B {b}", q.to_json()));
                }
            }
        }
    }
    if let Ok(row) = std::env::var("BESIDE_ROW") {
        trace(pair, seen, &row);
    }
    // SQLite dropped at its open what the next sweep drops here.
    sweep(pair);
    for q in seen.everything() {
        let (a, b, _) = pair.ask_with_news(&q);
        if compare(Some(&q), &a, &b) == Verdict::Differ {
            *out.after_sweep.entry(q.name).or_default() += 1;
            if q.r.len() == 1 && q.name == "voices" {
                out.rows_after_sweep.insert(q.r[0]);
            }
        }
    }
    Ok(out)
}

fn sweep(pair: &mut Pair) -> (Ans, Ans) {
    let step = Step {
        n: u64::MAX,
        now_ms: pair.now_ms(),
        what: "the withdrawal sweep".into(),
        op: Op::WithdrawalSweep,
    };
    let (a, b, _) = pair.act(&step, &mut Stats::default());
    (a, b)
}

/// The gate must go by the withdrawal that is held, and not by what is left of
/// its cut. SQLite, which lost nothing, says for whom a row is: a withdrawal that
/// does not count takes nothing away there either.
///
/// `was`: what SQLite said before the kill.
fn ask_the_gate(pair: &mut Pair, seen: &Seen, was: &Was) -> Gate {
    let mut g = Gate::default();
    let says = |a: &Ans, what: &str| matches!(a, Ans::Text(s) if s == what);
    for row in seen.withdrawn() {
        for key in seen.keys() {
            let q = read("may_receive", &[row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            g.asked += 1;
            match (says(&a, "Ok(Yes)"), says(&b, "Ok(Yes)")) {
                (true, true) => g.both_yes += 1,
                (true, false) => g.held_back += 1,
                (false, true) if was.yes.contains(&(row, key.clone())) => {
                    g.as_before += 1;
                    let family = was.family.get(&row).cloned().unwrap_or_default();
                    g.families.entry(family).or_default().insert(row);
                }
                (false, true) => g
                    .given_away
                    .push(format!("{} to {key}: A {a:?}", row.hex())),
                (false, false) if says(&a, "Ok(No)") && !says(&b, "Ok(No)") => g.stopped += 1,
                (false, false) => g.both_no += 1,
            }
            let q = read("statement_for_peer", &[row], &[key], &[]);
            let (a, b, _) = pair.ask_with_news(&q);
            g.handed_out += u64::from(!a.says() && b.says());
            if with_words(&b) && !with_words(&a) {
                g.words.push(format!("{} to {key}", row.hex()));
            }
        }
    }
    g
}

/// For looking into one row by hand (`BESIDE_ROW`, its id or how it begins): what each side says
/// of it now, whom it is given to, and the same after one more withdrawal sweep.
fn trace(pair: &mut Pair, seen: &Seen, row: &str) {
    let known = seen.rows().find(|r| r.hex().starts_with(row));
    let id = *known.expect("BESIDE_ROW begins the id of a row of this world");
    let say = |pair: &mut Pair, when: &str| {
        println!("=== {row} {when}");
        // The door's own look at each of its statements.
        if let (_, Ans::Bytes(voices), _) = pair.ask_with_news(&read("voices", &[id], &[], &[])) {
            for v in voices {
                let v = RowId(statement_id_of(&v).expect("a statement"));
                let (a, b, _) = pair.ask_with_news(&read("recheck", &[v], &[], &[]));
                println!("recheck\n  A {a:?}\n  B {b:?}");
            }
        }
        let all = seen.everything();
        let about = all.into_iter().filter(|q| q.r.first() == Some(&id));
        // The gate, then the door that hands the statement out.
        let of_peers = ["may_receive", "statement_for_peer"].into_iter();
        let of_peers = of_peers.flat_map(|n| seen.keys().map(move |k| read(n, &[id], &[k], &[])));
        for q in about.chain(of_peers) {
            let (a, b, _) = pair.ask_with_news(&q);
            if a != b || q.name == "may_receive" {
                let (a, b) = Ans::show(&a, &b);
                println!("{} {:?}\n  A {a}\n  B {b}", q.name, q.k);
            }
        }
    };
    say(pair, "after the open");
    let (a, b) = sweep(pair);
    println!("one more sweep\n  A {a:?}\n  B {b:?}");
    say(pair, "after one more sweep");
}
