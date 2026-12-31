//! What counts as a difference, what is allowed and counted, and what a run
//! leaves out because a store cannot do it yet. Nothing here is silent: a run
//! prints every name with how often it was met ([`super::run::Stats`]).

use super::bytes;
use super::reads::{known, Ans, Read, CANNOT_SAY, NAMES, OLD_OPEN};
use super::world::{Door, Op, Step};
use ciris_persist::federation::edition2::names::RowId;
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

/// The allowed difference in the feed, by name.
pub const PLACE_TWICE: &str = "SQLite gives a place in the feed a second time, after the newest \
     statement was dropped and while the clock is not ahead of it; the new store does not. The \
     world ends there";

/// The allowed difference after a kill that came at once, by name.
pub const PROOF_WAITED: &str = "a proof that waited at the kill: the new store keeps a proof it \
     has just made in memory until its next write, or for two quiet seconds, and a kill loses it; \
     made again, it can come out otherwise. The world ends there";

/// The places in the feed each side gave to statements, in order.
///
/// A place is the clock (µs), or one past the last one. SQLite takes "the last
/// one" from what it holds, so when the newest statement was dropped and the
/// clock is not ahead of it, the next one gets a place that was given before,
/// and a reader who has paged past it never sees it. The new store never gives
/// a place twice. The lead of the work decided that this is not copied.
///
/// All later places are then shifted, and what a page holds too. So the world
/// ends where it is met, and the run counts it.
#[derive(Default)]
pub struct Places {
    /// The statement of the last step, and its row.
    of: Option<(RowId, [u8; 32])>,
    /// The highest place each side was seen to give.
    top: Option<(i64, i64)>,
    /// The last step's statement was new on both sides, and nobody has asked for
    /// its place yet.
    new: bool,
    /// It was taken on both sides, new or not: a statement that is offered again and
    /// whose row is withdrawn is written and dropped too.
    taken: bool,
    /// How many statements were written and dropped in one step since then: they
    /// had a place that no read shows.
    dropped: i64,
    /// The clock at the last of them, µs: the place it had, if the clock was ahead.
    dropped_at: i64,
    /// The clock of the last step, µs.
    pub now_us: i64,
}

impl Places {
    /// The answers to a step, and the statement it gave.
    pub fn answered(&mut self, a: &Ans, b: &Ans, of: Option<(RowId, [u8; 32])>) {
        self.of = of;
        let both = |has: &str| {
            let one =
                |x: &&Ans| matches!(x, Ans::Text(s) if s.starts_with("Ok(") && s.contains(has));
            [a, b].iter().all(one)
        };
        (self.new, self.taken) = (both("new: true"), both("new: "));
    }

    /// Is this the read [`Places::given`] goes by?
    pub fn is_of_the_step(&self, q: &Read) -> bool {
        let of = self.of.as_ref();
        q.name == "first_held_each" && of.is_some_and(|(row, _)| q.r == [*row])
    }

    /// The answers to `first_held_each`, asked first about the row of the last
    /// step. What counts is the place of that step's own statement: its row can
    /// have a voice that came long before. Is this the allowed difference? One of:
    /// - A's place is one it had passed, and B's is exactly one past its last;
    /// - both places are new, and B's is higher by no more than the statements
    ///   that were written and dropped at once since the last place seen;
    /// - both are new, and B's is past that of a statement written and dropped at
    ///   once, by no more than there were of them.
    pub fn given(&mut self, a: &Ans, b: &Ans) -> bool {
        let id = format!("({:?}, ", self.of.map(|(_, id)| id).unwrap_or_default());
        let place = |x: &Ans| match x {
            Ans::Text(s) => s.split_once(&id)?.1.split(')').next()?.parse().ok(),
            _ => None,
        };
        let new = std::mem::take(&mut self.new);
        let taken = std::mem::take(&mut self.taken);
        let (Some(pa), Some(pb)) = (place(a), place(b)) else {
            // Written just now, and neither side holds it.
            let gone =
                |x: &Ans| matches!(x, Ans::Text(s) if s.starts_with("Ok(") && !s.contains(&id));
            if taken && gone(a) && gone(b) {
                self.dropped += i64::from(new);
                self.dropped_at = self.now_us;
            }
            return false;
        };
        let (ta, tb) = self.top.unwrap_or((i64::MIN, i64::MIN));
        if pa != pb && ta == tb {
            let passed = pa <= ta && pb == tb + 1;
            let past = |place: i64, n: i64| (1..=n).contains(&(pb - place));
            let clock = past(self.dropped_at, self.dropped.max(1));
            return passed || (pa > ta && (past(pa, self.dropped) || clock));
        }
        if pa > ta {
            self.dropped = 0;
        }
        self.top = Some((ta.max(pa), tb.max(pb)));
        false
    }
}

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
const STEPS: [&str; 22] = [
    "genesis",
    "Mark",
    "Reopen",
    "Kill",
    "WithdrawalSweep",
    "Takedown",
    "TakedownSweep",
    "Remove",
    "Finalize",
    "Purge",
    "KeepBytes",
    "Manifest",
    "Chunk",
    "Receive",
    "Cut",
    "BuildBytes",
    "TreeBytes",
    "Evict",
    "Accord",
    "Node",
    "Edge",
    "Forget",
];
const DOORS: [(&str, Door); 4] = [
    ("Ask", Door::Ask),
    ("Put", Door::Put),
    ("Peer", Door::Peer),
    ("Engine", Door::Engine),
];

/// What a run leaves out, for a store that cannot do it yet.
///
/// Read from `BESIDE_LEAVE_OUT`, names with commas between them:
/// - `read:<name>`: a read of `reads::NAMES`;
/// - `step:<kind>`: one of [`STEPS`];
/// - `door:<Ask|Put|Peer|Engine>`: its statements go through the first door left;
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
            let good = match n.split_once(':') {
                Some(("read", r)) => known(r).is_some(),
                Some(("step", k)) => STEPS.contains(&k),
                Some(("door", d)) => DOORS.iter().any(|(x, _)| *x == d),
                Some(("what", w)) => !w.is_empty(),
                _ => false,
            };
            if !good {
                return Err(format!(
                    "{n:?} is nothing to leave out: read:<one of {NAMES:?} or \
                     {:?}, {:?} or {:?}>, step:<one of \
                     {STEPS:?}>, door:<Ask, Put or Engine>, what:<words>",
                    bytes::NAMES,
                    super::secrets::NAMES,
                    super::roots::NAMES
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
