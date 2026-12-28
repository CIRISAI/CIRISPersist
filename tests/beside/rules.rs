//! What counts as a difference, what is allowed and counted, and what a run
//! leaves out because a store cannot do it yet. Nothing here is silent: a run
//! prints every name with how often it was met ([`super::run::Stats`]).

use super::reads::{Ans, Read, CANNOT_SAY, NAMES, OLD_OPEN};
use super::world::{Door, Op, Step};
use std::collections::BTreeSet;

/// What the new store's functions answer before they are written; the
/// function's name follows.
const NOT_YET: &str = "ceg: not yet: ";
/// In an answer about the generation: a token that was given before, for
/// another state.
pub const TOKEN_TWICE: &str = "A TOKEN CAME TWICE";
/// The answer of a side whose process is gone.
pub const ENDED: &str = "THE SIDE ENDED OR HANGS";

/// The allowed difference after an open, by name.
pub const AFTER_AN_OPEN: &str = "after an open the new store cannot say what changed before it";

/// How two answers stand to each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Same,
    /// A difference that is allowed, by its name.
    Allowed(&'static str),
    Differ,
}

/// An answer that is a failure whatever the other side says.
fn bad(a: &Ans) -> bool {
    matches!(a, Ans::Text(s) if [NOT_YET, TOKEN_TWICE, ENDED].iter().any(|w| s.contains(w)))
}

/// The function a side has not written yet, when its answer says so.
pub fn not_yet(a: &Ans) -> Option<&str> {
    let Ans::Text(s) = a else { return None };
    let (_, rest) = s.split_once(NOT_YET)?;
    rest.split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
}

/// Compare A's and B's answer to `q` (`None`: to a step).
pub fn compare(q: Option<&Read>, a: &Ans, b: &Ans) -> Verdict {
    if bad(a) || bad(b) {
        return Verdict::Differ;
    }
    if a == b {
        return Verdict::Same;
    }
    // The new store keeps no list of changes over an open; SQLite does. B may
    // then say less than A, and nothing else.
    if let (Some("changed_since"), Ans::Text(a), Ans::Text(b)) = (q.map(|q| q.name), a, b) {
        if a.starts_with(OLD_OPEN) && b.strip_prefix(OLD_OPEN) == Some(CANNOT_SAY) {
            return Verdict::Allowed(AFTER_AN_OPEN);
        }
    }
    Verdict::Differ
}

/// The kinds of step that can be left out. (`genesis`: a world begins without.)
const STEPS: [&str; 9] = [
    "genesis",
    "Mark",
    "Reopen",
    "Kill",
    "WithdrawalSweep",
    "Takedown",
    "TakedownSweep",
    "Finalize",
    "Purge",
];
const DOORS: [(&str, Door); 3] = [
    ("Ask", Door::Ask),
    ("Put", Door::Put),
    ("Engine", Door::Engine),
];

/// What a run leaves out, for a store that cannot do it yet.
///
/// Read from `BESIDE_LEAVE_OUT`, names with commas between them:
/// - `read:<name>`: a read of `reads::NAMES`;
/// - `step:<kind>`: one of [`STEPS`];
/// - `door:<Ask|Put|Engine>`: its statements go through the first door left;
/// - `what:<words>`: every statement with these words in its description.
///
/// A name that does not exist is an error, not a silent nothing.
#[derive(Clone, Debug, Default)]
pub struct LeaveOut {
    names: BTreeSet<String>,
}

impl LeaveOut {
    pub fn parse(s: &str) -> Result<LeaveOut, String> {
        let names: BTreeSet<String> = s
            .split(',')
            .map(|x| x.trim().to_owned())
            .filter(|x| !x.is_empty())
            .collect();
        for n in &names {
            let known = match n.split_once(':') {
                Some(("read", r)) => NAMES.contains(&r),
                Some(("step", k)) => STEPS.contains(&k),
                Some(("door", d)) => DOORS.iter().any(|(x, _)| *x == d),
                Some(("what", w)) => !w.is_empty(),
                _ => false,
            };
            if !known {
                return Err(format!(
                    "{n:?} is nothing to leave out: read:<one of {NAMES:?}>, step:<one of \
                     {STEPS:?}>, door:<Ask, Put or Engine>, what:<words>"
                ));
            }
        }
        let l = LeaveOut { names };
        if l.door_left().is_none() {
            return Err("every door is left out".into());
        }
        Ok(l)
    }

    /// Is `kind:name` left out?
    pub fn has(&self, kind: &str, name: &str) -> bool {
        self.names.contains(&format!("{kind}:{name}"))
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.names.iter()
    }

    fn door_left(&self) -> Option<Door> {
        let left = DOORS.iter().find(|(n, _)| !self.has("door", n));
        left.map(|(_, d)| *d)
    }

    /// The step as this run gives it, and the name it was changed or left out
    /// under.
    pub fn step(&self, mut s: Step) -> (Option<Step>, Option<String>) {
        if let Op::Admit { door, .. } = &mut s.op {
            let words = |n: &&String| n.strip_prefix("what:").is_some_and(|w| s.what.contains(w));
            if let Some(n) = self.names.iter().find(words) {
                return (None, Some(n.clone()));
            }
            let name = format!("{door:?}");
            if self.has("door", &name) {
                *door = self.door_left().expect("a door is left");
                let how = format!("door:{name}, given through {door:?}");
                return (Some(s), Some(how));
            }
            return (Some(s), None);
        }
        let kind = s.op.kind();
        if self.has("step", &kind) {
            return (None, Some(format!("step:{kind}")));
        }
        (Some(s), None)
    }
}
