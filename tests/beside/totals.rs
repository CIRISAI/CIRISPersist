//! What many worlds counted together, kept in a file so that a run that was
//! stopped can go on.

use super::rules;
use super::run::{Setup, Stats};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

#[derive(Default, Serialize, Deserialize)]
pub struct Totals {
    pub worlds: u64,
    pub steps: u64,
    pub reads: u64,
    /// The time the worlds took, added up.
    pub secs: f64,
    /// Steps by kind.
    pub by_step: BTreeMap<String, u64>,
    /// Steps by the answer they got.
    pub answers: BTreeMap<String, u64>,
    /// Reads by name, and how many were not empty.
    pub by_read: BTreeMap<String, (u64, u64)>,
    /// Reads by name, a colon, and the kind of answer that both gave.
    #[serde(default)]
    pub by_kind: BTreeMap<String, u64>,
    /// By the place in `reads::HIDDEN`.
    pub hidden: BTreeMap<String, u64>,
    pub allowed: BTreeMap<String, u64>,
    pub left_out: BTreeMap<String, u64>,
}

fn add<K: ToString>(to: &mut BTreeMap<String, u64>, from: impl Iterator<Item = (K, u64)>) {
    from.for_each(|(k, n)| *to.entry(k.to_string()).or_default() += n);
}

impl Totals {
    pub fn of(s: &Stats, secs: f64) -> Totals {
        let mut t = Totals {
            worlds: 1,
            steps: s.steps,
            reads: s.reads,
            secs,
            ..Totals::default()
        };
        add(&mut t.by_step, s.by_step.iter().map(|(k, (n, _))| (k, *n)));
        add(&mut t.answers, s.answers.iter().map(|(k, n)| (k, *n)));
        let kinds = s.by_kind.iter();
        add(
            &mut t.by_kind,
            kinds.map(|((read, k), n)| (format!("{read}: {k}"), *n)),
        );
        add(&mut t.hidden, s.hidden.iter().map(|(k, n)| (k, *n)));
        add(&mut t.allowed, s.allowed.iter().map(|(k, n)| (k, *n)));
        add(&mut t.left_out, s.left_out.iter().map(|(k, n)| (k, *n)));
        for (k, (n, said, _)) in &s.by_read {
            t.by_read.insert((*k).to_owned(), (*n, *said));
        }
        t
    }

    pub fn add(&mut self, o: Totals) {
        self.worlds += o.worlds;
        self.steps += o.steps;
        self.reads += o.reads;
        self.secs += o.secs;
        add(&mut self.by_step, o.by_step.into_iter());
        add(&mut self.answers, o.answers.into_iter());
        add(&mut self.by_kind, o.by_kind.into_iter());
        add(&mut self.hidden, o.hidden.into_iter());
        add(&mut self.allowed, o.allowed.into_iter());
        add(&mut self.left_out, o.left_out.into_iter());
        for (k, (n, said)) in o.by_read {
            let e = self.by_read.entry(k).or_default();
            *e = (e.0 + n, e.1 + said);
        }
    }

    /// Steps the worlds had and this run did not give.
    pub fn steps_left_out(&self) -> u64 {
        let one =
            |k: &str| (k.starts_with("step:") && k != "step:genesis") || k.starts_with("what:");
        let left = self.left_out.iter().filter(|(k, _)| one(k));
        left.map(|(_, n)| n).sum()
    }

    /// For each gate how often both sides said yes, no, wait or gave an error. A
    /// gate whose yes never came was not compared where it matters most.
    fn print_gates(&self) {
        println!("GATES: how often both said yes, no, wait, an error");
        for gate in super::reads::GATES {
            // By how the question was put, where a gate has more than one way.
            let mut by: BTreeMap<&str, [u64; 4]> = BTreeMap::new();
            for (k, count) in &self.by_kind {
                let Some(kind) = k.strip_prefix(gate).and_then(|k| k.strip_prefix(": ")) else {
                    continue;
                };
                let (kind, way) = kind.split_once(" [").unwrap_or((kind, ""));
                let has = |w: &[&str]| kind.split(' ').any(|k| w.contains(&k));
                let which = if has(&["Waiting", "Wait", "Waits"]) {
                    2
                } else if !kind.starts_with("Ok") {
                    3
                } else if has(&["No", "Refuse", "None", "false", "none", "Undecided"]) {
                    1
                } else {
                    0
                };
                by.entry(way.trim_end_matches(']')).or_default()[which] += count;
            }
            if by.is_empty() {
                println!("  {gate:<24} NEVER ASKED: not compared");
            }
            for (way, [yes, no, wait, error]) in by {
                let never = if yes == 0 {
                    "  NEVER A YES: not compared"
                } else {
                    ""
                };
                println!("  {gate:<24} {yes:>9} {no:>9} {wait:>9} {error:>9}  {way}{never}");
            }
        }
    }

    /// What this run counted fewer times than it has to, in words.
    pub fn fewer_than(&self, floors: &[(&str, u64)]) -> Vec<String> {
        let mut few = Vec::new();
        for (what, floor) in floors {
            let n = self.by_kind.get(*what).copied().unwrap_or(0);
            println!("  {what}: {n}, at least {floor}");
            if n < *floor {
                few.push(format!("{what}: only {n}, and it has to be {floor}"));
            }
        }
        few
    }

    /// The counts, in lines. `all`: by kind of step and read too.
    pub fn print(&self, all: bool) {
        if all {
            println!("STEPS DONE, by kind:");
            let lines = |m: &BTreeMap<String, u64>| {
                m.iter().for_each(|(k, n)| println!("  {n:>8} {k}"));
            };
            lines(&self.by_step);
            println!("BY THE ANSWER, and what was offered:");
            lines(&self.answers);
            println!("READS of each side, and how many were not empty:");
            for (k, (n, said)) in &self.by_read {
                println!("  {n:>10} {said:>10} {k}");
            }
            println!("READS by the kind of answer that both sides gave:");
            lines(&self.by_kind);
            self.print_gates();
        }
        for (i, (field, why)) in super::reads::HIDDEN.iter().enumerate() {
            let n = self.hidden.get(&i.to_string()).copied().unwrap_or(0);
            println!("  not compared as a value, by right, {n} times: {field}. {why}");
        }
        for name in [
            rules::AFTER_AN_OPEN,
            rules::PLACE_TWICE,
            rules::PROOF_WAITED,
        ] {
            let n = self.allowed.get(name).copied().unwrap_or(0);
            println!("  allowed difference, {n} times: {name}");
        }
        for (name, n) in &self.left_out {
            println!("  LEFT OUT, {n} times: {name}");
        }
    }
}

/// The file `BESIDE_KEEP` names: one line for each world that ended without a
/// difference. A run that is started again with it leaves those worlds out and
/// adds their counts.
///
/// A line says what made it: the program (its hash), the two addresses and
/// every setting of the world. Lines of another program or other settings are
/// not added to this run's: the run stops and says so.
pub struct Kept {
    path: Option<PathBuf>,
    program: String,
}

#[derive(Serialize, Deserialize)]
struct Line {
    program: String,
    world: String,
    seed: u64,
    totals: Totals,
}

/// Everything about a world but its seed and length, which the plan says.
fn settings(s: &Setup) -> String {
    let leave: Vec<&str> = s.leave.names().map(String::as_str).collect();
    let plant = s.plant.as_ref().map(super::planted::Plant::name);
    format!(
        "A {} B {} steps {} handful {} all_every {} plant {plant:?} leave {} keys {:?}",
        s.a.0,
        s.b.0,
        s.steps,
        s.handful,
        s.all_every,
        leave.join(","),
        s.keys,
    )
}

impl Kept {
    pub fn from_env() -> Kept {
        let path = std::env::var_os("BESIDE_KEEP").map(PathBuf::from);
        let program = if path.is_some() {
            let exe = std::env::current_exe().expect("this program's file");
            let bytes = std::fs::read(exe).expect("this program's file");
            Sha256::digest(bytes)[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        } else {
            String::new()
        };
        Kept { path, program }
    }

    /// Take the worlds that are done out of `todo`; their counts.
    pub fn take(&self, todo: &mut Vec<Setup>) -> Totals {
        let mut sum = Totals::default();
        let Some(path) = &self.path else { return sum };
        let mut text = String::new();
        if let Ok(mut f) = std::fs::File::open(path) {
            f.read_to_string(&mut text).expect("a file of lines");
        }
        // A run that was killed can leave the start of a line at the end.
        let whole = text.rfind('\n').map_or(0, |i| i + 1);
        if whole < text.len() {
            std::fs::write(path, &text[..whole]).expect("the file is written");
        }
        for line in text[..whole].lines() {
            let l: Line = serde_json::from_str(line).expect("a line of this test");
            let at = todo.iter().position(|s| s.seed == l.seed);
            let at = at.unwrap_or_else(|| panic!("{path:?} has seed {} twice or too many", l.seed));
            assert_eq!(l.program, self.program, "{path:?} is of another program");
            assert_eq!(l.world, settings(&todo[at]), "{path:?} is of another run");
            todo.remove(at);
            sum.add(l.totals);
        }
        sum
    }

    pub fn put(&self, s: &Setup, t: &Totals) {
        let Some(path) = &self.path else { return };
        let mut line = serde_json::to_string(&serde_json::json!({
            "program": self.program,
            "world": settings(s),
            "seed": s.seed,
            "totals": t,
        }))
        .expect("counts are text");
        line.push('\n');
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
        f.and_then(|mut f| f.write_all(line.as_bytes()))
            .expect("the line is written");
    }
}
