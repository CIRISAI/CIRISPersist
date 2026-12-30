//! Steps that erase, and that can do nothing where they come: the world does not
//! know what a store answered, so its plan has a cut of bytes that never came,
//! or the end of a takedown that was never carried out. [`Heard`] hears the
//! answers, and most of such steps are passed over, so that the others are
//! given more often. Some are given: to do nothing has to be the same too.

use super::reads::Ans;
use super::rng::Rng;
use super::seen::Touch;
use super::world::{Op, Step};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Heard {
    /// Rows a door kept.
    held: BTreeSet<RowId>,
    /// The addresses of bytes that were kept, by their file's row, and which of
    /// these both sides said just now that they have.
    bytes: BTreeMap<RowId, BTreeSet<RowId>>,
    pub have: BTreeSet<RowId>,
    /// Rows that a kept statement withdraws.
    withdrawn: BTreeSet<RowId>,
    /// Notices of a takedown by the content they name.
    names: BTreeMap<RowId, RowId>,
    /// Those that were refused or are carried out; of these, those whose window
    /// is still to be closed.
    settled: BTreeSet<RowId>,
    open: BTreeMap<RowId, i64>,
    /// Both sides said just now that the members' word on a report has counted.
    pub removable: bool,
    /// Rows over which both sides said just now that a notice stands.
    pub down: BTreeSet<RowId>,
    /// Nodes of the graph that were put and not forgotten since, as JSON.
    nodes: BTreeSet<String>,
    /// The small records with a time that were kept, and not pruned since: their
    /// kind, and the time that a prune goes by.
    timed: Vec<(&'static str, i64)>,
    /// Is there a row of the accord with one voice, that nobody let lapse?
    short: bool,
    /// Nodes that can be forgotten how to dial.
    dialled: BTreeSet<String>,
}

fn field<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Map(m) = of else { return None };
    let named = |k: &Value| matches!(k, Value::Text(k) if k == name);
    m.iter().find(|(k, _)| named(k)).map(|(_, v)| v)
}

/// The kind of small record that a step prunes, and the time before which.
fn prunes(o: &serde_json::Value) -> Option<(&'static str, i64)> {
    if let Some(now) = o["prune"].as_i64() {
        return Some(("shut_out", now));
    }
    let kind = if o["what"] == "peers" {
        "announce"
    } else {
        "route"
    };
    o["not_seen_since"].as_i64().map(|since| (kind, since))
}

/// The first digest in it.
fn about(v: &Value) -> Option<RowId> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().ok().map(RowId),
        Value::Array(a) => a.iter().find_map(about),
        Value::Map(m) => m.iter().find_map(|(_, x)| about(x)),
        _ => None,
    }
}

impl Heard {
    /// What both sides answered to a step.
    pub fn hear(&mut self, step: &Step, touch: Option<&Touch>, said: &Ans) {
        let Ans::Text(said) = said else { return };
        let done = said.contains("tombstoned: true");
        let now = step.now_ms;
        let op = &step.op;
        match op {
            Op::Admit { .. } => {
                let row = said.contains("(Row {") || said.contains("(Kept {");
                let kept = said.starts_with("Ok(") && row;
                let waits = said.contains("lacks: [RowId");
                let Some(t) = touch.filter(|_| kept) else {
                    return;
                };
                self.held.insert(t.a.row_id);
                let refs = field(&t.a.payload, "refs");
                let Some(row) = refs.and_then(|r| field(r, "target")).and_then(about) else {
                    return;
                };
                if t.a.family.starts_with("takedown_notice") {
                    self.names.insert(t.a.row_id, row);
                } else if step.what.contains("withdrawn") && !waits {
                    self.withdrawn.insert(row);
                }
            }
            Op::KeepBytes(..) | Op::Receive { .. } | Op::Chunk(..)
                if said.contains("Stored(") || said.contains("AlreadyHeld(") =>
            {
                if let Some((row, Some(sha))) = op.file() {
                    self.bytes.entry(row).or_default().insert(sha);
                }
            }
            Op::Cut(row) => {
                self.bytes.remove(row);
            }
            Op::Takedown(n) | Op::Remove(_, n) => {
                let refused = matches!(op, Op::Takedown(_)) && said.contains("takedown_unauthor");
                if done || refused {
                    self.settled.insert(*n);
                }
                if done {
                    // A removal has a notice of its own: the end is planned for
                    // the flag, and the answer has the name.
                    self.open.insert(*n, now);
                }
            }
            Op::Purge(n, _) if done => {
                self.open.insert(*n, now);
            }
            Op::TakedownSweep => {
                for n in self.names.keys().copied().collect::<Vec<_>>() {
                    let Some(at) = said.find(&n.hex()) else {
                        continue;
                    };
                    let skipped = said.find("skipped: [").is_some_and(|s| at > s);
                    if !skipped {
                        self.settled.insert(n);
                        self.open.insert(n, now);
                    } else if said[at..].starts_with(&format!("{}\", \"takedown_unauth", n.hex())) {
                        self.settled.insert(n);
                    }
                }
            }
            // Refused for another reason than its window, it is not asked for again.
            Op::Finalize(n) if !said.contains("purge_not_settled") => {
                self.open.remove(n);
            }
            Op::Node(json, _) => {
                self.nodes.insert(json.clone());
            }
            Op::Forget(node, _) => {
                let name = format!("\"{node}\"");
                self.nodes.retain(|n| !n.contains(&name));
            }
            Op::Dial(json) => {
                self.dialled.insert(json.clone());
            }
            Op::Undial(node) => self.dialled.retain(|d| !d.contains(node.as_str())),
            Op::Accord(_) if said.contains("Pending") => self.short = true,
            Op::Own(o) if said.starts_with("Ok") => {
                let o: serde_json::Value = serde_json::from_str(o).expect("JSON");
                for (key, time) in [("announce", "at"), ("route", "seen"), ("shut_out", "until")] {
                    if let (false, Some(at)) = (o[key].is_null(), o[time].as_i64()) {
                        self.timed.push((key, at));
                    }
                }
                if let Some((kind, before)) = prunes(&o) {
                    self.timed.retain(|(k, at)| *k != kind || *at >= before);
                }
                self.short &= o["lapse"].is_null();
            }
            _ => {}
        }
    }

    /// Whether a takedown that is not carried out could be.
    fn can_go(&self, notice: RowId) -> bool {
        let named = self.names.get(&notice);
        named.is_some_and(|row| self.held.contains(row) && self.down.contains(row))
            && !self.settled.contains(&notice)
    }

    /// The rows of notices not settled yet that this step could take down: the
    /// stores say of each whether a notice stands over it.
    pub fn rows_to_ask(&self, op: &Op) -> Vec<RowId> {
        let of = |n: &RowId| self.names.get(n).filter(|_| !self.settled.contains(n));
        let mut out: Vec<RowId> = match op {
            Op::Takedown(n) => of(n).into_iter().copied().collect(),
            Op::TakedownSweep => self.names.keys().filter_map(of).copied().collect(),
            _ => Vec::new(),
        };
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Whether the step erases, and there is nothing that it could.
    fn is_idle(&self, op: &Op) -> bool {
        match op {
            Op::Cut(row) => {
                // Bytes that another row states as well stay.
                let others = |a: &RowId| {
                    let states = |(r, all): (&RowId, &BTreeSet<RowId>)| r != row && all.contains(a);
                    self.bytes.iter().any(states)
                };
                let mut of = self.bytes.get(row).into_iter().flatten();
                !self.withdrawn.contains(row) || !of.any(|a| self.have.contains(a) && !others(a))
            }
            Op::Takedown(n) => !self.can_go(*n),
            Op::Remove(_, flag) => !self.removable || self.settled.contains(flag),
            Op::Finalize(n) => !self.open.contains_key(n),
            Op::TakedownSweep => !self.names.keys().any(|n| self.can_go(*n)),
            Op::Undial(node) => !self.dialled.iter().any(|d| d.contains(node.as_str())),
            Op::Own(o) => {
                let o: serde_json::Value = serde_json::from_str(o).expect("JSON");
                let old = |(kind, before): (&str, i64)| {
                    !self.timed.iter().any(|(k, at)| *k == kind && *at < before)
                };
                prunes(&o).is_some_and(old) || (!o["lapse"].is_null() && !self.short)
            }
            Op::Forget(node, _) => {
                let name = format!("\"{node}\"");
                !self.nodes.iter().any(|n| n.contains(&name))
            }
            _ => false,
        }
    }

    /// The addresses whose bytes this cut is about.
    pub fn addresses_to_ask(&self, op: &Op) -> Vec<RowId> {
        let Op::Cut(row) = op else { return Vec::new() };
        self.bytes.get(row).into_iter().flatten().copied().collect()
    }

    /// Whether to leave the step out.
    pub fn passes_over(&self, step: &Step, rng: &mut Rng) -> bool {
        self.is_idle(&step.op) && !rng.chance(8)
    }

    /// What to do in its place, of what was planned and is still to be done: the
    /// answers to [`Self::rows_to_ask`] are of now.
    pub fn instead(&self, now_ms: i64, rng: &mut Rng) -> Option<(&'static str, Op)> {
        const LONGEST_WINDOW_MS: i64 = 31 * 86_400_000;
        let waits: Vec<&RowId> = self.names.keys().filter(|n| self.can_go(**n)).collect();
        if !waits.is_empty() {
            return Some(match rng.chance(60) {
                true => ("the takedown sweep, for a notice", Op::TakedownSweep),
                false => (
                    "carry out a takedown that waits",
                    Op::Takedown(**rng.of(&waits)),
                ),
            });
        }
        let over = |at: &i64| now_ms - at > LONGEST_WINDOW_MS;
        let over: Vec<&RowId> = self
            .open
            .iter()
            .filter(|(_, at)| over(at))
            .map(|(n, _)| n)
            .collect();
        if !over.is_empty() {
            return Some(("finalize what waits", Op::Finalize(**rng.of(&over))));
        }
        let of = self.bytes.keys().filter(|r| self.withdrawn.contains(r));
        let cuts: Vec<&RowId> = of.collect();
        (!cuts.is_empty()).then(|| {
            (
                "cut a withdrawn file's bytes that waited",
                Op::Cut(**rng.of(&cuts)),
            )
        })
    }
}
