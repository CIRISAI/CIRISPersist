//! The two sides from the test's end: a process for each, and a line to it.

use super::full::SmallDisk;
use super::reads::{Ans, Read};
use super::rules::{compare, Places, Verdict, ENDED, PLACE_TWICE, PROOF_WAITED};
use super::run::{Setup, Stats};
use super::seen::Seen;
use super::side::{in_memory, receive, send};
use super::world::{Op, Step};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use serde_json::{json, Value as Json};
use std::collections::BTreeSet;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How long a side may be silent. A side that hangs is a difference too.
const PATIENCE: Duration = Duration::from_secs(600);

/// An address that stands for a new, empty store at each [`Base::fresh`].
///
/// `{}` in it stands for a new folder of the test's own, by its whole path. An
/// address of a store in memory is used as it is. Any other address is taken
/// as a place: each store gets a new name under it.
#[derive(Clone, Debug)]
pub struct Base(pub String);

impl Base {
    /// The address of a new, empty store, and the folder to remove after it.
    pub fn fresh(&self) -> (String, Option<tempfile::TempDir>) {
        if in_memory(&self.0) {
            return (self.0.clone(), None);
        }
        if self.0.contains("{}") {
            let dir = tempfile::Builder::new()
                .prefix("beside-")
                .tempdir()
                .expect("a folder for a store");
            let at = dir.path().display().to_string();
            return (self.0.replace("{}", &at), Some(dir));
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let (scheme, place) = self.0.split_once("://").expect("an address with a scheme");
        let name = format!(
            "{}/{}-{}",
            place.trim_end_matches('/'),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let on_disk = std::path::Path::new("/").join(name.trim_start_matches('/'));
        std::fs::create_dir_all(on_disk.parent().expect("a place")).expect("the place exists");
        (format!("{scheme}://{name}"), None)
    }
}

/// The name of the test that is a side, and where it calls.
pub const SIDE_TEST: &str = "a_side";
pub const LINE: &str = "BESIDE_LINE";

struct Proc {
    child: Child,
    line: TcpStream,
}

impl Proc {
    fn start() -> Proc {
        let door = TcpListener::bind("127.0.0.1:0").expect("a port of this machine");
        let at = door.local_addr().expect("its number").to_string();
        let mut child = Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", SIDE_TEST, "--ignored", "--nocapture"])
            .env(LINE, at)
            // Persist's switch for its made genesis (feature `test-anchor`).
            .env("CIRIS_TESTING_MODE", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("a process for a side");
        door.set_nonblocking(true).expect("a port");
        let until = Instant::now() + Duration::from_secs(60);
        let line = loop {
            match door.accept() {
                Ok((l, _)) => break l,
                Err(_) if Instant::now() < until => {
                    let ended = child.try_wait().expect("the process");
                    assert!(ended.is_none(), "a side ended at once: {ended:?}");
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("a side does not call: {e}"),
            }
        };
        line.set_nonblocking(false).expect("a line");
        line.set_nodelay(true).expect("a line");
        line.set_read_timeout(Some(PATIENCE)).expect("a line");
        Proc { child, line }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

struct Half {
    proc: Proc,
    url: String,
    /// Goes before the folder does.
    disk: Option<SmallDisk>,
    /// Held so that the folder goes when the side does.
    _folder: Option<tempfile::TempDir>,
    plant: Option<String>,
    fired: u64,
    /// The side ended without being asked: every later answer says so.
    gone: bool,
}

impl Half {
    fn new(base: &Base, plant: Option<String>) -> Half {
        let (url, folder) = base.fresh();
        Half {
            proc: Proc::start(),
            url,
            disk: None,
            _folder: folder,
            plant,
            fired: 0,
            gone: false,
        }
    }

    fn tell(&mut self, m: &Json) {
        let m = serde_json::to_vec(m).expect("json");
        self.gone |= send(&mut self.proc.line, &m).is_err();
    }

    /// The answers to the last message: `n` of them.
    fn hear(&mut self, n: usize) -> Vec<(Duration, Ans)> {
        let ended = || (Duration::ZERO, Ans::Text(ENDED.into()));
        let m = if self.gone {
            None
        } else {
            receive(&mut self.proc.line)
        };
        let Some(m) = m else {
            self.gone = true;
            return (0..n).map(|_| ended()).collect();
        };
        let (fired, mut rest) = m.split_at(8);
        self.fired = u64::from_be_bytes(fired.try_into().expect("8 bytes"));
        (0..n)
            .map(|_| Ans::take(&mut rest).expect("an answer"))
            .collect()
    }

    fn open(
        &mut self,
        now_ms: i64,
        genesis: bool,
        tell_keys: Option<&BTreeSet<String>>,
        memory: &Json,
    ) {
        let m = json!({
            "open": self.url,
            "plant": self.plant,
            "genesis": genesis,
            "memory": memory,
            "tell_keys": tell_keys,
            "now_ms": now_ms,
        });
        self.tell(&m);
        self.hear(0);
    }
}

/// Both sides.
pub struct Pair {
    a: Half,
    b: Half,
    now_ms: i64,
    genesis: bool,
    tell_keys: Option<BTreeSet<String>>,
    places: Places,
    /// The allowed difference after which nothing more is compared.
    pub ended: bool,
    /// One side took a statement while the other's disk was full. That one takes
    /// it later, so its place is another there, for good; nothing else is.
    pub places_apart: bool,
    /// There was a full disk before. What was read then has another time of its
    /// last read where that could not be written, and a cache goes by that time.
    pub was_full: bool,
    /// A kill came at once.
    at_once: bool,
    /// The proofs side B lost at such a kill; nothing was read in full since.
    lost: Vec<RowId>,
    /// The last kill lost a proof, and all is to be read at once.
    pub read_all: bool,
    /// What the test itself remembered of each side at the last kill.
    memory: [Json; 2],
    /// Side B is moved into the new store when both are killed next.
    moves: bool,
}

/// Move the SQLite store at this address, as a host does it at its start. The address of the new one.
#[cfg(feature = "ceg")]
fn moved(url: &str) -> String {
    use ciris_persist::store::moving::look::Stop;
    use ciris_persist::store::moving::over::{move_store, How, Outcome, Refused};
    let path = url
        .strip_prefix("sqlite:///")
        .expect("an SQLite store in a file");
    let on = |_| std::ops::ControlFlow::Continue(());
    let go = || move_store(path.as_ref(), &How::default(), &mut { on });
    let mut done = go();
    // The names of a graph are made with the content master, and the device of this world may have none yet. A host goes on with the old
    // store then, makes it there when it opens the room state, and moves at its next start.
    if matches!(&done, Err(Refused::Stops(l)) if matches!(l.stops[..], [Stop::NoMaster(..)])) {
        make_the_master(path);
        done = go();
    }
    match done {
        Ok(Outcome::New {
            folder,
            old_still_holds: None,
            ..
        }) => format!("ceg://{}", folder.display()),
        other => panic!("the store is not moved: {other:?}"),
    }
}
/// The first content master of the SQLite store at `path`, made as a host's engine makes it.
#[cfg(feature = "ceg")]
fn make_the_master(path: &str) {
    use ciris_persist::federation::BlobStorage as _;
    use ciris_persist::store::{sqlite::SqliteBackend, Backend as _};
    let made = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            let old = SqliteBackend::open(path).await.expect("the old store");
            old.run_migrations().await.expect("its migrations");
            old.load_or_init_content_master().await
        });
    made.expect("the master");
}
#[cfg(not(feature = "ceg"))]
fn moved(_: &str) -> String {
    panic!("this build has no new store")
}

impl Pair {
    pub fn open(s: &Setup, now_ms: i64) -> Pair {
        let mut p = Pair {
            a: Half::new(&s.a, None),
            b: Half::new(&s.b, s.plant.as_ref().map(super::planted::Plant::name)),
            now_ms,
            genesis: s.genesis(),
            tell_keys: (!s.leave.has("step", "WithdrawalSweep")).then(|| s.keys.clone()),
            places: Places::default(),
            ended: false,
            places_apart: false,
            was_full: false,
            at_once: false,
            lost: Vec::new(),
            read_all: false,
            memory: Default::default(),
            moves: false,
        };
        for h in [&mut p.a, &mut p.b] {
            if s.full.is_some() {
                let folder = h._folder.as_ref().expect("a store in a folder");
                h.disk = Some(SmallDisk::at(folder.path()));
            }
            h.open(now_ms, s.genesis(), p.tell_keys.as_ref(), &Json::Null);
            assert!(!h.gone, "{} does not open", h.url);
        }
        p
    }

    pub fn b_is_moved_at_the_next_kill(&mut self) {
        self.moves = true;
    }

    /// Both disks are full from now on, or have room again.
    pub fn disks_are_full(&self, full: bool) {
        for h in [&self.a, &self.b] {
            h.disk.as_ref().expect("a small disk").is_full(full);
        }
    }

    /// Kill both sides and open them again; `between` runs while neither is there.
    /// Which of them is there after it.
    pub fn kill_both(&mut self, between: impl FnOnce(&Pair)) -> [bool; 2] {
        let mut memory = [Json::Null, Json::Null];
        for (h, m) in [&mut self.a, &mut self.b].into_iter().zip(&mut memory) {
            h.tell(&json!({ "memory_please": true, "now_ms": self.now_ms }));
            if let Some((_, Ans::Text(t))) = h.hear(1).pop() {
                *m = serde_json::from_str(&t).unwrap_or(Json::Null);
            }
            h.proc.kill();
        }
        between(self);
        self.start(&memory, [true, true]);
        let there = [!self.a.gone, !self.b.gone];
        self.memory = memory;
        there
    }

    /// Start the sides that did not open at [`Self::kill_both`].
    pub fn start_again(&mut self, there: [bool; 2]) {
        let memory = std::mem::take(&mut self.memory);
        self.start(&memory, there.map(|t| !t));
        assert!(!self.a.gone && !self.b.gone, "a side does not open");
    }

    fn start(&mut self, memory: &[Json; 2], which: [bool; 2]) {
        let (now_ms, keys) = (self.now_ms, self.tell_keys.as_ref());
        for (i, h) in [&mut self.a, &mut self.b].into_iter().enumerate() {
            if which[i] {
                h.proc = Proc::start();
                h.gone = false;
                h.open(now_ms, self.genesis, keys, &memory[i]);
                // As after a kill of the world: the reads count from a new open.
                let step = Step {
                    n: 0,
                    now_ms,
                    what: "killed".into(),
                    op: Op::Kill,
                };
                h.tell(&json!({ "step": step.to_json(), "now_ms": now_ms }));
                h.hear(1);
            }
        }
    }

    pub fn time_is(&mut self, now_ms: i64) {
        self.now_ms = self.now_ms.max(now_ms);
    }

    /// Give the step to one side alone, or to both.
    pub fn act_on(&mut self, s: &Step, on: [bool; 2]) -> [Option<Ans>; 2] {
        self.now_ms = self.now_ms.max(s.now_ms);
        let m = json!({ "step": s.to_json(), "now_ms": s.now_ms });
        let [mut a, mut b] = [None, None];
        for (h, on, out) in [(&mut self.a, on[0], &mut a), (&mut self.b, on[1], &mut b)] {
            if on {
                h.tell(&m);
                *out = Some(h.hear(1).remove(0).1);
            }
        }
        [a, b]
    }

    /// How often the plant changed an answer.
    pub fn fired(&self) -> u64 {
        self.b.fired
    }

    fn both(
        &mut self,
        m: &Json,
        n: usize,
        stats: &mut Stats,
    ) -> Vec<((Duration, Ans), (Duration, Ans))> {
        let t = Instant::now();
        self.a.tell(m);
        self.b.tell(m);
        let (a, b) = (self.a.hear(n), self.b.hear(n));
        *stats.time.entry("waiting for the sides").or_default() += t.elapsed();
        a.into_iter().zip(b).collect()
    }

    /// Leave both stores alone for a while.
    fn quiet(&mut self) {
        let m = json!({ "quiet": true, "now_ms": self.now_ms });
        self.a.tell(&m);
        self.b.tell(&m);
        self.a.hear(0);
        self.b.hear(0);
    }

    /// Is this difference [`PROOF_WAITED`]? Only after a kill that came at once,
    /// for one of the readings that rest on such a proof, and only where side A
    /// has the proof of a statement that side B has not. After a full disk it is
    /// the other way round too: side A had no room to write a proof down.
    fn proof_waited(&mut self, name: &str, stats: &mut Stats) -> bool {
        let rests = ["load_row", "person_directory", "room"].contains(&name);
        if !rests || !(self.at_once || self.was_full) {
            return false;
        }
        let q = super::reads::read("voice_proofs", &[], &[], &[]);
        let (Ans::Ids(a), Ans::Ids(b)) = self.one(&q, stats) else {
            return false;
        };
        if self.was_full && b.iter().any(|p| !a.contains(p)) {
            let what = "a proof that A had no room for, the world ends".to_owned();
            *stats.by_kind.entry(("(full disk)", what)).or_default() += 1;
            return true;
        }
        self.at_once && a.iter().any(|p| !b.contains(p))
    }

    /// The statements whose proof side A has and side B has not.
    fn missing(&mut self, stats: &mut Stats) -> Vec<RowId> {
        let q = super::reads::read("voice_proofs", &[], &[], &[]);
        let (Ans::Ids(a), Ans::Ids(b)) = self.one(&q, stats) else {
            return Vec::new();
        };
        a.into_iter().filter(|p| !b.contains(p)).collect()
    }

    fn at_a_kill(what: &str, stats: &mut Stats) {
        let kind = ("(a kill at once)", what.to_owned());
        *stats.by_kind.entry(kind).or_default() += 1;
    }

    /// Every read was asked and equal: does side B have the proofs again that a
    /// kill at once had lost? A proof side A has dropped since does not count.
    ///
    /// Where one is still missing, look which reading brings it: the full read
    /// asks who received a file for one file of four only ([`Seen::everything`]),
    /// so those are asked here for each file. The answers are compared too.
    pub fn all_was_read(&mut self, seen: &Seen, stats: &mut Stats) -> Option<(Read, Ans, Ans)> {
        self.read_all = false;
        let mut lost = std::mem::take(&mut self.lost);
        if lost.is_empty() {
            return None;
        }
        let still = self.missing(stats);
        lost.retain(|p| still.contains(p));
        if lost.is_empty() {
            Self::at_a_kill("the lost proofs are there again, all reads equal", stats);
            return None;
        }
        let rows: BTreeSet<RowId> = seen.files().map(|f| f.0).collect();
        for name in ["file_received_by", "file_holders"] {
            for row in &rows {
                let q = super::reads::read(name, &[*row], &[], &[]);
                if let Some((_, a, b)) = self.ask(std::slice::from_ref(&q), stats) {
                    return Some((q, a, b));
                }
                let still = self.missing(stats);
                if lost.iter().any(|p| !still.contains(p)) {
                    let what = format!("a lost proof came again only with {name}, equal");
                    Self::at_a_kill(&what, stats);
                }
                lost.retain(|p| still.contains(p));
                if lost.is_empty() {
                    return None;
                }
            }
        }
        Self::at_a_kill("a lost proof did not come again with any reading", stats);
        for p in &lost {
            // Which row is it of, and what became of that row?
            let mut of = None;
            for row in seen.rows() {
                let q = super::reads::read("voices", &[*row], &[], &[]);
                let (a, _) = self.one(&q, stats);
                let is_it = |b: &Vec<u8>| statement_id_of(b) == Some(p.0);
                if matches!(&a, Ans::Bytes(v) if v.iter().any(is_it)) {
                    of = Some(*row);
                }
            }
            let (st, _) = self.one(&super::reads::read("statement", &[*p], &[], &[]), stats);
            println!("  no proof again on side B: {} {st:?}", p.hex());
            let Some(row) = of else {
                println!("  no row this world knows has it");
                continue;
            };
            for name in ["withheld_row", "tombstoned", "withdrawals", "load_row"] {
                let (a, b) = self.one(&super::reads::read(name, &[row], &[], &[]), stats);
                println!("  {} {name}: {a:?}, side B {b:?}", row.hex());
            }
            let there = !self.missing(stats).contains(p);
            println!("  after load_row the proof is there: {there}");
        }
        None
    }

    pub fn one(&mut self, q: &Read, stats: &mut Stats) -> (Ans, Ans) {
        let m = json!({ "ask": [q.to_json()], "now_ms": self.now_ms });
        let ((_, a), (_, b)) = self.both(&m, 1, stats).pop().expect("one answer");
        (a, b)
    }

    /// Give the step to both.
    pub fn act(&mut self, s: &Step, stats: &mut Stats) -> (Ans, Ans, bool) {
        self.now_ms = s.now_ms;
        // What side B lacked before a kill at once: the kill did not lose that.
        let mut before = Vec::new();
        if s.op == Op::Kill {
            // Three of four kills come when the store was left alone for a while;
            // one comes at once: see `PROOF_WAITED`.
            if s.n.is_multiple_of(4) {
                self.at_once = true;
                if !in_memory(&self.b.url) {
                    before = self.missing(stats);
                }
            } else {
                self.quiet();
            }
            for (is_b, h) in [(false, &mut self.a), (true, &mut self.b)] {
                if in_memory(&h.url) {
                    continue;
                }
                // What the test itself remembers goes over.
                h.tell(&json!({ "memory_please": true, "now_ms": s.now_ms }));
                let memory = match h.hear(1).pop() {
                    Some((_, Ans::Text(t))) => serde_json::from_str(&t).unwrap_or(Json::Null),
                    _ => Json::Null,
                };
                h.proc.kill();
                if is_b && std::mem::take(&mut self.moves) {
                    h.url = moved(&h.url);
                }
                h.proc = Proc::start();
                h.open(s.now_ms, self.genesis, self.tell_keys.as_ref(), &memory);
            }
        }
        if s.op == Op::Kill && s.n.is_multiple_of(4) && !in_memory(&self.b.url) {
            if !self.lost.is_empty() {
                Self::at_a_kill("the next one came before all was read", stats);
            }
            self.lost = self.missing(stats);
            self.lost.retain(|p| !before.contains(p));
            let lost = !self.lost.is_empty();
            // Half of them read all now; the others go on with the next steps.
            self.read_all = lost && s.n.is_multiple_of(8);
            let what = if lost {
                "side B lost a proof"
            } else {
                "no proof was lost"
            };
            Self::at_a_kill(what, stats);
        }
        let m = json!({ "step": s.to_json(), "now_ms": s.now_ms });
        let ((ta, a), (tb, b)) = self.both(&m, 1, stats).pop().expect("one answer");
        let kind = match &s.op {
            Op::Admit { door, .. } => format!("a statement through {door:?}"),
            Op::Own(_) => format!("Own: {}", s.what.trim_start_matches("late: ")),
            other => other.kind(),
        };
        if ta > stats.slowest_step.0 {
            stats.slowest_step = (ta, format!("{} {}", s.n, s.what));
        }
        let e = stats.by_step.entry(kind).or_default();
        e.0 += 1;
        e.1 += ta + tb;
        *stats.time.entry("  A, steps").or_default() += ta;
        *stats.time.entry("  B, steps").or_default() += tb;
        let of = s.op.statement().and_then(super::seen::Touch::of);
        let of = of.map(|t| (t.a.row_id, t.a.statement_id));
        self.places.answered(&a, &b, of);
        self.places.now_us = s.now_ms * 1_000;
        let differ = compare(None, &a, &b) == Verdict::Differ;
        // A mark answers with the feed, which is in the order of the places.
        let mut differ = differ && !(self.places_apart && s.op == Op::Mark);
        if differ && self.was_full && matches!(s.op, Op::Evict(_)) {
            let what = "a cache made smaller in another order, the world ends".to_owned();
            *stats.by_kind.entry(("(full disk)", what)).or_default() += 1;
            (self.ended, differ) = (true, false);
        }
        (a, b, differ)
    }

    pub fn now_ms(&self) -> i64 {
        self.now_ms
    }

    /// Kill both sides, spoil the files of side B with `spoil`, and open both
    /// again. An error if B does not open.
    #[cfg(feature = "ceg")]
    pub fn kill_and(&mut self, spoil: impl FnOnce(&str)) -> Result<(), String> {
        self.quiet();
        let mut spoil = Some(spoil);
        for (is_b, h) in [(false, &mut self.a), (true, &mut self.b)] {
            h.tell(&json!({ "memory_please": true, "now_ms": self.now_ms }));
            let memory = match h.hear(1).pop() {
                Some((_, Ans::Text(t))) => serde_json::from_str(&t).unwrap_or(Json::Null),
                _ => Json::Null,
            };
            h.proc.kill();
            if let Some(spoil) = spoil.take_if(|_| is_b) {
                spoil(&h.url);
            }
            h.proc = Proc::start();
            // Side B is not told its device keys yet, for that runs the sweep.
            let keys = self.tell_keys.as_ref().filter(|_| !is_b);
            h.open(self.now_ms, self.genesis, keys, &memory);
            if h.gone {
                return Err(format!("{} does not open", h.url));
            }
        }
        // A step, so that both count the open.
        let m = json!({ "opened": true, "now_ms": self.now_ms });
        self.a.tell(&m);
        self.b.tell(&m);
        self.a.hear(0);
        self.b.hear(0);
        Ok(())
    }

    /// Tell side B its device keys, which runs its withdrawal sweep.
    #[cfg(feature = "ceg")]
    pub fn tell_keys_to_b(&mut self) {
        self.b
            .tell(&json!({ "device_keys": self.tell_keys, "now_ms": self.now_ms }));
        self.b.hear(0);
    }

    /// Ask both `q`; the answers, and what B's news of its store said with it.
    #[cfg(feature = "ceg")]
    pub fn ask_with_news(&mut self, q: &Read) -> (Ans, Ans, super::loss::Heard) {
        let m = json!({ "ask": [q.to_json()], "news": true, "now_ms": self.now_ms });
        self.a.tell(&m);
        self.b.tell(&m);
        let (a, b) = (self.a.hear(2), self.b.hear(2));
        let Ans::Text(heard) = &b[1].1 else {
            panic!("the news are text")
        };
        let heard = super::loss::Heard::from_text(heard);
        (a[0].1.clone(), b[0].1.clone(), heard)
    }

    /// Ask side B about itself: see [`super::loss::about_itself`].
    #[cfg(feature = "ceg")]
    pub fn ask_b_itself(&mut self, what: &str) -> Ans {
        self.b
            .tell(&json!({ "itself": what, "now_ms": self.now_ms }));
        self.b.hear(1).remove(0).1
    }

    /// The person's word about their own copies, said on both sides.
    #[cfg(feature = "ceg")]
    pub fn say_the_word(&mut self, rows: &[RowId], keep: bool) -> (Ans, Ans) {
        let rows: Vec<String> = rows.iter().map(|r| r.hex()).collect();
        let m = json!({ "word_for": rows, "keep": keep, "now_ms": self.now_ms });
        self.a.tell(&m);
        self.b.tell(&m);
        (self.a.hear(1).remove(0).1, self.b.hear(1).remove(0).1)
    }

    /// Is it a difference, the places of [`Pair::places_apart`] left aside?
    pub fn differ(&self, q: &Read, a: &Ans, b: &Ans) -> bool {
        if self.places_apart {
            use super::full::{without_places, PLACES};
            let (a, b) = (without_places(a), without_places(b));
            return !PLACES.contains(&q.name) && compare(Some(q), &a, &b) == Verdict::Differ;
        }
        compare(Some(q), a, b) == Verdict::Differ
    }

    /// Ask both every read; the first one they answer differently.
    pub fn ask(&mut self, q: &[Read], stats: &mut Stats) -> Option<(usize, Ans, Ans)> {
        // Not more at once than a message holds well.
        for (k, part) in q.chunks(500).enumerate() {
            let m = json!({
                "ask": part.iter().map(Read::to_json).collect::<Vec<_>>(),
                "now_ms": self.now_ms,
            });
            let all = self.both(&m, part.len(), stats);
            for (i, ((ta, a), (tb, b))) in all.into_iter().enumerate() {
                *stats.time.entry("  A, reads").or_default() += ta;
                *stats.time.entry("  B, reads").or_default() += tb;
                let e = stats.by_read.entry(part[i].name).or_default();
                e.0 += 1;
                e.1 += u64::from(a.says());
                e.2 += ta + tb;
                stats.reads += 1;
                if ta > stats.slowest.0 {
                    stats.slowest = (ta, part[i].to_json().to_string());
                }
                if let Some(i) = a.hides(part[i].name) {
                    *stats.hidden.entry(i).or_default() += 1;
                }
                if self.places.is_of_the_step(&part[i]) && self.places.given(&a, &b) {
                    *stats.allowed.entry(PLACE_TWICE).or_default() += 1;
                    self.ended = true;
                    return None;
                }
                match compare(Some(&part[i]), &a, &b) {
                    Verdict::Same => {
                        let kind = a.kind() + super::secrets::trees_of(&part[i]);
                        let kind = (part[i].name, kind);
                        *stats.by_kind.entry(kind).or_default() += 1;
                    }
                    Verdict::Allowed(name) => *stats.allowed.entry(name).or_default() += 1,
                    Verdict::Differ if !self.differ(&part[i], &a, &b) => {
                        let kind = ("(full disk)", "another place, by right".to_owned());
                        *stats.by_kind.entry(kind).or_default() += 1;
                    }
                    Verdict::Differ => {
                        if self.proof_waited(part[i].name, stats) {
                            *stats.allowed.entry(PROOF_WAITED).or_default() += 1;
                            self.ended = true;
                            return None;
                        }
                        return Some((k * 500 + i, a, b));
                    }
                }
            }
        }
        None
    }
}
