//! What many worlds counted together, kept in a file so that a run that was
//! stopped can go on.

use super::rules;
use super::run::{Setup, Stats};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

/// A floor under this is not asked of one run: what comes so seldom can stay out of
/// it by chance. `together.py` asks it of ten runs, whose counts it adds.
pub const SELDOM: u64 = 8;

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

    /// How often both sides said yes, no, wait or gave an error at a gate, by how
    /// the question was put where it has more than one way.
    fn gate(&self, gate: &str) -> BTreeMap<&str, [u64; 4]> {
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
        by
    }

    /// For each gate how often both sides said yes, no, wait or gave an error. A
    /// gate whose yes never came was not compared where it matters most.
    fn print_gates(&self) {
        println!("GATES: how often both said yes, no, wait, an error");
        for gate in super::reads::GATES {
            let by = self.gate(gate);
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

    /// What a long run has to have enough of: steps by kind, reads that were not
    /// empty, the yes and the no of each gate, steps that erase and did.
    fn enough(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (k, n) in &self.by_step {
            out.insert(format!("step {k}"), *n);
        }
        for (k, (_, said)) in &self.by_read {
            out.insert(format!("said {k}"), *said);
        }
        for gate in super::reads::GATES {
            for (way, [yes, no, ..]) in self.gate(gate) {
                out.insert(format!("yes {gate} {way}"), yes);
                out.insert(format!("no {gate} {way}"), no);
            }
        }
        for (k, n) in &self.by_kind {
            let of_a_step = k.starts_with("(steps that erase)") || k.starts_with("agent: ");
            if of_a_step && !k.contains("was idle") {
                out.insert(format!("came {k}"), *n);
            }
        }
        out
    }

    /// Lines for `floors.txt`: a third of what this run counted, for 100,000
    /// steps.
    pub fn as_floors(&self) -> String {
        let mut out = String::new();
        for (k, n) in self.enough().into_iter().filter(|(_, n)| *n > 0) {
            let n = n * 100_000 / self.steps.max(1) / 3;
            out.push_str(&format!("{n} {}\n", k.trim_end()));
        }
        out
    }

    /// What this run counted, for `together.py`: its steps, then each count.
    pub fn counted(&self) -> String {
        let each = self.enough().into_iter();
        let each = each.map(|(k, n)| format!("{n} {}\n", k.trim_end()));
        format!("{} steps\n{}", self.steps, each.collect::<String>())
    }

    /// What a long run has too little of, by `floors.txt`: a run in which a kind
    /// of step or an answer hardly came did not compare it. Of the steps that
    /// erase, each kind has to have done something in a third.
    pub fn too_little(&self, floors: &str) -> Vec<String> {
        let (mut few, have) = (Vec::new(), self.enough());
        let mut known = std::collections::BTreeSet::new();
        for line in floors
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (n, what) = line.split_once(' ').expect("a number and what it counts");
            known.insert(what);
            let n: u64 = n.parse().expect("a number");
            if n < SELDOM {
                continue;
            }
            // The line is a third of what the counted run had; asked is a fifth.
            let least = n * 3 * self.steps / 500_000;
            let is = have.iter().find(|(k, _)| k.trim_end() == what);
            let is = is.map_or(0, |(_, n)| *n);
            if is < least {
                few.push(format!("{what}: only {is}, and it has to be {least}"));
            }
        }
        for (k, n) in &have {
            let new = k.starts_with("step ") || k.starts_with("said ");
            if new && *n > 0 && !known.contains(k.trim_end()) {
                few.push(format!("{k}: {n} times, and it has no floor yet"));
            }
        }
        for kind in super::run::ERASING {
            let of = |what: &str| {
                let k = format!("(steps that erase): {kind} removed {what}");
                self.by_kind.get(&k).copied().unwrap_or(0)
            };
            let (did, not) = (of("something"), of("nothing"));
            println!("  {kind}: {did} of {} did something", did + not);
            if did * 3 < did + not || did == 0 {
                few.push(format!("{kind}: only {did} of {} did something", did + not));
            }
        }
        few
    }

    /// Steps in the worlds of an agent.
    pub fn of_agents(&self) -> u64 {
        let of = self
            .by_step
            .iter()
            .filter(|(k, _)| k.starts_with("agent: "));
        of.map(|(_, n)| n).sum()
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
