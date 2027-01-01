//! The harness of `ceg_door_cuts.rs` and `ceg_agent_cuts.rs`: a door of `Engine` on the simulated disk, cut behind every
//! operation on the files.
#![allow(dead_code)]

use ceg_store::sim::{Disk, Rng, SimFiles};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::{BackendDispatch, Engine};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;

pub type Look = Vec<String>;

/// A disk with a name for as long as this is there.
pub struct Named(pub String);

impl Named {
    pub fn new(disk: &SimFiles) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("a-simulated-disk-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        put_disk(&name, disk);
        Self(name)
    }

    pub fn address(&self) -> String {
        format!("ceg://{}", self.0)
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        take_disk(&self.0);
    }
}

pub fn everything(engine: &Engine) -> Look {
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    look_at(ceg)
}

/// All that a store holds, but for the proofs of voices: they wait for somebody's commit, so a cut may take them, and then they are
/// made again when they are asked for (`ROWS.md`, section 6).
fn look_at(ceg: &CegBackend) -> Look {
    let mut look = ceg.everything().expect("a look");
    // Nor the note that a withdrawal's bytes were to go after its header (`cut` and the notice's id): it stays until the next sweep of
    // withdrawals has gone over all of them, whether it was cut or not.
    look.retain(|line| {
        kind(line) != "VOICE_PROOF" && !line.starts_with("fact PURGE_NOTICES 637574")
    });
    look
}

/// What kind of thing a line is: a fact of a space, a statement of a family, a piece.
pub fn kind(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    match words[0] {
        "fact" => words[1].to_owned(),
        "statement" if words[5] == "erased" => "erased".into(),
        "statement" => {
            let bytes = hex::decode(words[5]).expect("hex");
            decode_statement(&bytes).map_or("an object".into(), |r| r.family)
        }
        other => other.to_owned(),
    }
}

/// How many of each kind there are more or fewer than before, and the kinds that changed in place.
pub fn done(before: &Look, now: &Look) -> String {
    let mut by_kind: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for l in now.iter().filter(|l| before.binary_search(l).is_err()) {
        by_kind.entry(kind(l)).or_default().0 += 1;
    }
    for l in before.iter().filter(|l| now.binary_search(l).is_err()) {
        by_kind.entry(kind(l)).or_default().1 += 1;
    }
    let said: Vec<_> = by_kind
        .iter()
        .map(|(kind, (more, less))| match (more, less) {
            (n, 0) => format!("+{n} {kind}"),
            (0, n) => format!("-{n} {kind}"),
            (a, b) => format!("+{a}-{b} {kind}"),
        })
        .collect();
    match said.is_empty() {
        true => "nothing".into(),
        false => said.join(", "),
    }
}

/// How many of each kind a store holds.
pub fn counted(look: &Look) -> BTreeMap<String, usize> {
    let mut all = BTreeMap::new();
    for line in look {
        *all.entry(kind(line)).or_default() += 1;
    }
    all
}

/// A state that a cut left: what is held, one disk with it, and how many disks had it.
pub struct State {
    pub look: Look,
    pub disk: Disk,
    pub disks: usize,
    pub first: usize,
    /// How often the store came to rest in it: every cut behind one operation leaves it, and before that they all left another.
    pub rests: usize,
}

/// All that a cut behind each of these operations leaves, each state once, in the order in which they come.
pub async fn states(files: &SimFiles, operations: std::ops::RangeInclusive<usize>) -> Vec<State> {
    let record = files.record();
    let mut replay = record.replay(1);
    let mut found: Vec<State> = vec![];
    let mut rest = usize::MAX;
    let mut lacking = 0;
    // A door that writes little has few cuts, and by chance next to none of them lacks anything. It gets more kinds of disk.
    let some = operations.end() - operations.start();
    let kinds = if (1..12).contains(&some) { 24 } else { 6 };
    for operation in operations {
        while replay.done() < operation && replay.step() {}
        let mut here = vec![];
        let whole = replay.disk(1, &mut Rng(1));
        for variant in 0..kinds {
            let disk = replay.disk(
                variant,
                &mut Rng(ciris_persist::store::ceg::shifted(
                    variant << 32 | operation as u64,
                )),
            );
            lacking += usize::from(disk.0 != whole.0);
            let name = Named::new(&SimFiles::from_disk(disk.clone(), false));
            let ceg = CegBackend::open(name.0.clone()).await.expect("it opens");
            let look = look_at(&ceg);
            let at = found.iter().position(|s| s.look == look);
            here.push(at.unwrap_or(found.len()));
            match at {
                Some(at) => found[at].disks += 1,
                None => found.push(State {
                    look,
                    disk,
                    disks: 1,
                    first: operation,
                    rests: 0,
                }),
            }
        }
        if here[0] != rest && here.iter().all(|at| *at == here[0]) {
            rest = here[0];
            found[rest].rests += 1;
        }
    }
    let disks: usize = found.iter().map(|s| s.disks).sum();
    // a cut that takes nothing away tests nothing; six disks are those of a door that wrote nothing
    assert!(
        disks <= 6 || lacking * 8 > disks,
        "{lacking} of {disks} disks lack something that had been written"
    );
    found.sort_by_key(|s| s.first);
    found
}

pub type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// How a node is started on a store, as its host does it.
pub type Start = Box<dyn Fn(String) -> Fut<'static, Engine>>;

/// A door, asked of a node. It takes all it needs along.
pub type Door = Box<dyn for<'e> Fn(&'e Engine) -> Fut<'e, String>>;

/// Without what differs because a call is made at another time.
pub fn timeless(look: &Look) -> Look {
    static TIMES: LazyLock<regex::Regex> = LazyLock::new(|| {
        let times = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z| ?UTC|\+00:00)|\b1[78]\d{14}\b|\b1[78]\d{11}\b|\b0006[0-9a-f]{12}";
        regex::Regex::new(times).expect("a pattern")
    });
    let mut lines: Look = look
        .iter()
        // the note of a delete that is done says nothing more
        .filter(|l| !l.starts_with("fact BLOB_GOING "))
        .map(|l| TIMES.replace_all(l, "TIME").into_owned())
        .collect();
    // the number of a statement is its place in the order of arrival
    for l in &mut lines {
        if l.starts_with("statement ") {
            let mut words: Vec<&str> = l.split(' ').collect();
            words[2] = "ANY";
            *l = words.join(" ");
        }
    }
    lines.sort_unstable();
    lines
}

/// What a door makes anew when it is asked again, with another time, another signature or another key in it. Of these only the
/// number is compared, and of all other facts and pieces every line.
const MADE_ANEW: [&str; 12] = [
    "AGENT_FEED",
    "AGENT_NOTES",
    "AGENT_NOTES_GIVEN",
    "AGENT_NOTES_NAMED",
    "AGENT_VIEWS",
    "BLOB_GRANT",
    "CONTENT_KEM",
    "CONTENT_MASTER",
    "GRAPH_NODES",
    "HALTS",
    "KEYS",
    "ROW_STUBS",
];

/// Is this as after the whole door? `None`: yes. Else what is not. What was there `before` and the door took away or replaced
/// has to be gone, of every kind.
pub fn lacks(now: &Look, whole: &Look, before: &Look, anew: &[&str]) -> Option<String> {
    let (now, whole, before) = (timeless(now), timeless(whole), timeless(before));
    let mut old = before.iter().filter(|l| whole.binary_search(l).is_err());
    let stays = old.any(|l| now.binary_search(l).is_ok());
    let kept = |look: &Look| -> Look {
        let facts = look.iter().filter(|l| !l.starts_with("statement "));
        facts
            .filter(|l| {
                let kind = kind(l);
                !MADE_ANEW.contains(&&*kind) && !anew.contains(&&*kind)
            })
            .cloned()
            .collect()
    };
    let same = !stays && counted(&now) == counted(&whole) && kept(&now) == kept(&whole);
    (!same).then(|| done(&whole, &now))
}

/// The writes that a call made, in order: the function and what it did.
pub fn writes(engine: &Engine) -> Vec<String> {
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    let calls = ceg.for_tests().calls().into_iter();
    calls
        .filter(|(_, did)| !did.writes.is_empty())
        .map(|(function, did)| format!("{function}: {}", did.writes.join(" ")))
        .collect()
}

/// What a cut can leave of a door, and what brings each state to the end that the door has without a cut.
pub struct Found {
    door: String,
    /// The writes of the door, in order.
    writes: Vec<String>,
    states: Vec<Left>,
}

struct Left {
    state: String,
    disks: usize,
    rests: usize,
    /// The next start, the door asked again, and what else was given.
    ends: Vec<String>,
    /// What is not as it should be after the door was asked again.
    lacks: Option<String>,
}

/// Ask a door once, then of every state that a cut can leave. `others`: what else a host does that may bring it to its end,
/// each asked by itself on the same state.
pub async fn cut(
    door_name: &str,
    files: &SimFiles,
    start: &Start,
    prepare: &[&Door],
    door: &Door,
    others: &[(&str, &Door)],
) -> Found {
    cut_drawing(door_name, files, start, prepare, door, others, &[]).await
}

/// [`cut`] for a door that draws these kinds of things at random too, so that of them only the number is compared.
pub async fn cut_drawing(
    door_name: &str,
    files: &SimFiles,
    start: &Start,
    prepare: &[&Door],
    door: &Door,
    others: &[(&str, &Door)],
    anew: &[&str],
) -> Found {
    let place = Named::new(files);
    let engine = start(place.address()).await;
    for p in prepare {
        p(&engine).await;
    }
    let before = everything(&engine);
    let from = files.operations() as usize;
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("not the CEG store");
    };
    ceg.for_tests().watch();
    let said = door(&engine).await;
    let to = files.operations() as usize;
    let after = everything(&engine);
    let mut found = Found {
        door: door_name.into(),
        writes: writes(&engine),
        states: vec![],
    };
    println!("\n== {door_name}: {said}");
    found.writes.iter().for_each(|w| println!("     {w}"));
    for s in states(files, from..=to).await {
        let is = done(&before, &s.look);
        let state = if s.look == before {
            "before".to_owned()
        } else if timeless(&s.look) == timeless(&after) {
            "after".into()
        } else {
            is
        };
        let (mut ends, mut left) = (vec![], None);
        for (who, ask) in [("a start", None), ("the door again", Some(door))]
            .into_iter()
            .chain(others.iter().map(|(who, ask)| (*who, Some(*ask))))
        {
            let again = SimFiles::from_disk(s.disk.clone(), true);
            let place = Named::new(&again);
            let engine = start(place.address()).await;
            if let Some(ask) = ask {
                let said_now = ask(&engine).await;
                if who == "the door again" && said_now != said {
                    println!("   asked again it says: {said_now}");
                }
            }
            let not = lacks(&everything(&engine), &after, &before, anew);
            match not {
                None => ends.push(who.to_owned()),
                Some(not) if who == "the door again" => left = Some(not),
                Some(_) => {}
            }
        }
        println!(
            "   {} disks: {state}\n        ended by: {}",
            s.disks,
            ends.join(", ")
        );
        if let Some(left) = &left {
            println!("        after the door again: {left}");
        }
        found.states.push(Left {
            state,
            disks: s.disks,
            rests: s.rests,
            ends,
            lacks: left,
        });
    }
    found
}

impl Found {
    /// The writes sorted by name: a sweep goes by the ids of rows, and some of them are drawn.
    #[must_use]
    pub fn in_any_order(mut self) -> Self {
        self.writes.sort();
        self
    }

    /// `who` brings each state to its end but for the one before the first write, which it leaves as it is.
    pub fn is_ended_once_begun(&self, who: &str) {
        let mut begun = 0;
        for s in &self.states {
            let ended = s.ends.iter().any(|by| by == who);
            assert_eq!(
                ended,
                s.state != "before",
                "{}, {}: {who}",
                self.door,
                s.state
            );
            begun += usize::from(ended);
        }
        assert!(begun > 1, "{}: {begun} states behind a write", self.door);
    }

    /// The door makes these writes (functions of the backend, in order), so a cut between them was tried; and every state is
    /// brought to its end by something, but for those that `for_good` names with what they lack.
    pub fn is(&self, writes: &[&str], for_good: &[(&str, &str)]) {
        let made: Vec<&str> = self
            .writes
            .iter()
            .filter_map(|w| w.split(':').next())
            .collect();
        let made: Vec<&str> = made
            .into_iter()
            .filter(|w| *w != "note_voice_proofs")
            .collect();
        assert_eq!(made, writes, "{}", self.door);
        let left = self.states.iter().filter(|s| s.ends.is_empty());
        let left: Vec<(&str, &str)> = left
            .map(|s| (&*s.state, s.lacks.as_deref().unwrap_or_default()))
            .collect();
        assert_eq!(left, for_good, "{}: left half done for good", self.door);
        // a cut was met in the middle, where there is a middle
        let between = self
            .states
            .iter()
            .filter(|s| s.state != "before" && s.state != "after");
        // how many disks a cut left at all, and whether it was before the first write and behind the last one
        let all: usize = self.states.iter().map(|s| s.disks).sum();
        let least = if writes.is_empty() { 6 } else { 24 };
        assert!(all >= least, "{}: a cut left only {all} disks", self.door);
        for end in ["before", "after"] {
            let met = self.states.iter().any(|s| s.state == end);
            assert!(met || writes.is_empty(), "{}: no cut {end}", self.door);
        }
        let (between, disks) = between.fold((0, 0), |(n, d), s| (n + 1, d + s.disks));
        // The store came to rest behind every write, or the test tells of cuts that it did not make. It is not the number of the states: a
        // write can take back what one before it did. A write that only takes bytes away of which no fact speaks any more leaves nothing
        // that can be seen.
        let seen = self.writes.iter();
        let seen = seen.filter(|w| !w.ends_with(": remove_piece") && !w.starts_with("note_voice"));
        let seen = seen.count();
        let rests: usize = self.states.iter().map(|s| s.rests).sum();
        assert!(
            rests > seen,
            "{}: at rest {rests} times, before and behind {seen} writes",
            self.door
        );
        let met = |state: &str| self.states.iter().any(|s| s.state == state && s.disks > 0);
        assert!(
            seen == 0 || met("before") && met("after"),
            "{}: no cut before it, or none behind it",
            self.door
        );
        println!("   {between} states between, on {disks} disks");
    }
}

pub fn puts(statements: &[&Vec<u8>]) -> Door {
    let statements: Vec<Vec<u8>> = statements.iter().map(|s| (*s).clone()).collect();
    Box::new(move |e| {
        let statements = statements.clone();
        Box::pin(async move {
            let mut said = vec![];
            for st in statements {
                said.push(match e.put_edition2_statement(&st, None).await {
                    Ok(_) => "held".to_owned(),
                    Err(e) => format!("{e:?}").chars().take(80).collect(),
                });
            }
            said.join(", ")
        })
    })
}

pub fn new_disk() -> SimFiles {
    SimFiles::new().deletes_are_safe()
}
