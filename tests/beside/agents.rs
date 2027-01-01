//! Worlds in which this device is an agent with an owner: what it keeps in two
//! places, its graph, and what its owner reads of it.
//!
//! The rows of an agent's records are sealed under keys drawn by chance, so
//! two stores never hold the same row. So one world cannot be given to both
//! sides as statements are: here each side has the whole scene (two places of
//! the agent and a device of its owner, each with a store of that side), is
//! given the same steps, and is asked by the doors of the Engine. What is
//! compared is all that a door says but the ids of rows: of those how many
//! there are.
//!
//! A world has a process of its own, for its clock, which stands still but
//! where a step moves it.

use super::rng::Rng;
use super::totals::Totals;
use agent_places::{a_node, an_edge, delete_unrecorded, node, put_unrecorded, Two};
use agent_scene::{add_key_with, content_keys, end_key_trusting, owns, served, sign, Place, Wire};
use ciris_persist::ask::agent_records::Versions;
use ciris_persist::ask::audience::MayReceive;
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::produce::{claim_withdraw, BindingScope};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::graph::{sqlite::SqliteGraphBackend, EdgeDirection, GraphScope, GraphService};
use ciris_persist::{AgentPut, AgentRecordsError, AgentSync, Engine};
use erase_scene::{add_device_with, typed_person, Person};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[path = "../common/agent_places.rs"]
mod agent_places;
#[path = "../common/agent_scene.rs"]
mod agent_scene;
#[path = "../common/erase_scene.rs"]
mod erase_scene;

/// The clock of the scene: it goes on by steps alone.
#[allow(dead_code)]
mod scene_clock {
    use ciris_persist::host::clock::{install, Clock, SystemClock};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, Once};

    /// Two days in: inside what the key records of the scene cover.
    pub const START: i64 = 2 * 24 * 60 * 60 * 1000;
    static AT: AtomicI64 = AtomicI64::new(START);

    struct Steps;

    impl Clock for Steps {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp_millis(AT.load(Ordering::SeqCst)).expect("a time")
        }
        fn monotonic(&self) -> std::time::Duration {
            SystemClock.monotonic()
        }
    }

    pub fn set(ms: i64) {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            install(Arc::new(Steps));
        });
        AT.store(ms, Ordering::SeqCst);
    }

    pub fn later(ms: i64) {
        AT.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn now() -> chrono::DateTime<chrono::Utc> {
        Steps.now()
    }

    pub fn now_ms() -> u64 {
        u64::try_from(now().timestamp_millis()).expect("after 1970")
    }
}

/// The nodes of the graph, and the records that are none.
const NODES: [&str; 7] = [
    "user/1", "user/2", "user/3", "user/4", "user/5", "user/6", "user/7",
];
const NAMES: [&str; 4] = ["claim/a", "claim/b", "claim/c", "claim/d"];
/// More than one row carries.
const TOO_LARGE: usize = 17_000;

/// One step. `at` is the place that does it: 0 or 1.
#[derive(Clone, Debug)]
enum Op {
    /// Read the node and write it; `stale`: with another version than is there.
    PutNode {
        at: usize,
        id: &'static str,
        word: String,
        stale: bool,
        large: bool,
    },
    PutEdge {
        at: usize,
        from: &'static str,
        to: &'static str,
    },
    ForgetNode {
        at: usize,
        id: &'static str,
    },
    /// In the graph alone, as from before there were records.
    NodeAlone {
        at: usize,
        id: &'static str,
        word: String,
    },
    EdgeAlone {
        at: usize,
        from: &'static str,
        to: &'static str,
    },
    GoneAlone {
        at: usize,
        id: &'static str,
    },
    /// `blind`: as if nothing were there.
    PutRecord {
        at: usize,
        name: &'static str,
        word: String,
        blind: bool,
        large: bool,
    },
    ForgetRecord {
        at: usize,
        name: &'static str,
    },
    Sync {
        at: usize,
        full: bool,
    },
    /// What the two places have for each other crosses; `again`: all of it is
    /// offered again.
    Cross {
        again: bool,
    },
    /// The same, and both bring their graph to it until there is no more to do.
    Meet,
    /// The store of a place is closed and opened.
    Open {
        at: usize,
    },
    /// The owner binds the agent; `other`: somebody else does.
    Bind {
        other: bool,
    },
    Unbind,
    /// The owner states the second place's key as the agent's.
    AddSecond,
    /// The owner ends it; `none`: and holds nothing good that it wrote.
    EndSecond {
        none: bool,
    },
    /// The owner's device gets what the first place has for it.
    PhoneHears,
    PhoneTakesAway {
        name: String,
    },
}

impl Op {
    fn kind(&self) -> &'static str {
        match self {
            Op::PutNode { stale: true, .. } => "put a node over another version",
            Op::PutNode { large: true, .. } => "put a node that is too large",
            Op::PutNode { .. } => "put a node",
            Op::PutEdge { .. } => "put an edge",
            Op::ForgetNode { .. } => "forget a node",
            Op::NodeAlone { .. } => "a node in the graph alone",
            Op::EdgeAlone { .. } => "an edge in the graph alone",
            Op::GoneAlone { .. } => "a node goes from the graph alone",
            Op::PutRecord { blind: true, .. } => "put a record blindly",
            Op::PutRecord { large: true, .. } => "put a record that is too large",
            Op::PutRecord { .. } => "put a record",
            Op::ForgetRecord { .. } => "forget a record",
            Op::Sync { full: false, .. } => "sync",
            Op::Sync { full: true, .. } => "sync all",
            Op::Cross { again: false } => "cross",
            Op::Cross { again: true } => "cross again",
            Op::Meet => "meet",
            Op::Open { .. } => "close and open",
            Op::Bind { other: false } => "the owner binds the agent",
            Op::Bind { other: true } => "another binds the agent",
            Op::Unbind => "the binding ends",
            Op::AddSecond => "the second key is added",
            Op::EndSecond { none: false } => "the second key is ended",
            Op::EndSecond { none: true } => "the second key is ended, nothing held good",
            Op::PhoneHears => "the owner's device hears",
            Op::PhoneTakesAway { .. } => "the owner takes a record away",
        }
    }
}

/// How often a kind of step comes, in a thousand; [`plan`] sees to the owner's.
const HOW_OFTEN: [(u64, &str); 13] = [
    (200, "node"),
    (70, "edge"),
    (75, "forget"),
    (25, "node alone"),
    (15, "edge alone"),
    (15, "gone alone"),
    (130, "record"),
    (55, "forget record"),
    (130, "sync"),
    (75, "cross"),
    (110, "meet"),
    (30, "open"),
    (70, "phone"),
];

/// What the generator goes by: what both sides answered last.
#[derive(Clone, Debug, Default)]
struct Shown {
    nodes: [BTreeSet<&'static str>; 2],
    names: [BTreeSet<&'static str>; 2],
    /// What the owner's device reads something of.
    phone: BTreeSet<String>,
}

/// Who owns the agent, and whether its second key is one of it.
#[derive(Clone, Copy, Debug)]
struct Standing {
    bound: bool,
    others: bool,
    second: bool,
}

/// One of those that are there most of the time: to forget what is not there
/// does nothing.
fn there(rng: &mut Rng, held: &BTreeSet<&'static str>, all: &[&'static str]) -> &'static str {
    let held: Vec<&'static str> = held.iter().copied().collect();
    if held.is_empty() || rng.chance(10) {
        return rng.of(all);
    }
    rng.of(&held)
}

fn next(rng: &mut Rng, n: u64, shown: &Shown, s: &mut Standing) -> Op {
    // The owner's steps. A world begins before anybody owns the agent.
    if !s.bound && (n == 6 || (n > 6 && rng.chance(20))) {
        s.bound = true;
        // half of those who come after an end are somebody else: with 12 in 100 ten runs had five
        s.others = s.others || (n > 6 && rng.chance(50));
        return Op::Bind { other: s.others };
    }
    if s.bound && !s.others && !s.second && (n == 12 || (n > 12 && rng.chance(10))) {
        s.second = true;
        return Op::AddSecond;
    }
    if n > 40 && s.bound && rng.below(1_000) < 12 {
        s.bound = false;
        return Op::Unbind;
    }
    if n > 40 && s.bound && !s.others && s.second && rng.below(1_000) < 20 {
        s.second = false;
        let none = rng.chance(40);
        return Op::EndSecond { none };
    }
    let mut at = rng.below(HOW_OFTEN.iter().map(|h| h.0).sum());
    let kind = HOW_OFTEN.iter().find(|h| {
        let is = at < h.0;
        at = at.saturating_sub(h.0);
        is
    });
    let (at, word) = (rng.usize(2), format!("w{n}w"));
    match kind.expect("one of them").1 {
        "node" => {
            let what = rng.below(100);
            Op::PutNode {
                at,
                id: rng.of(&NODES),
                word,
                stale: what < 8,
                large: (8..11).contains(&what),
            }
        }
        "edge" => Op::PutEdge {
            at,
            from: there(rng, &shown.nodes[at], &NODES),
            to: there(rng, &shown.nodes[at], &NODES),
        },
        "forget" => Op::ForgetNode {
            at,
            id: there(rng, &shown.nodes[at], &NODES),
        },
        "node alone" => Op::NodeAlone {
            at,
            id: rng.of(&NODES),
            word,
        },
        "edge alone" => Op::EdgeAlone {
            at,
            from: there(rng, &shown.nodes[at], &NODES),
            to: there(rng, &shown.nodes[at], &NODES),
        },
        "gone alone" => Op::GoneAlone {
            at,
            id: there(rng, &shown.nodes[at], &NODES),
        },
        "record" => {
            let what = rng.below(100);
            Op::PutRecord {
                at,
                name: rng.of(&NAMES),
                word,
                blind: what < 20,
                large: (20..23).contains(&what),
            }
        }
        "forget record" => Op::ForgetRecord {
            at,
            name: there(rng, &shown.names[at], &NAMES),
        },
        "sync" => Op::Sync {
            at,
            full: rng.chance(30),
        },
        "cross" => Op::Cross {
            again: rng.chance(10),
        },
        "meet" => Op::Meet,
        "open" => Op::Open { at },
        _ if shown.phone.is_empty() || rng.chance(60) => Op::PhoneHears,
        _ => {
            let held: Vec<&String> = shown.phone.iter().collect();
            Op::PhoneTakesAway {
                name: (*rng.of(&held)).clone(),
            }
        }
    }
}

/// How far the clock goes before a step, ms: mostly seconds, now and then past
/// the time for which a place counts as new, a few times a day.
fn passes(rng: &mut Rng) -> i64 {
    let most = match rng.below(100) {
        0..=79 => 20_000,
        80..=95 => 5 * 60_000,
        96..=98 => 40 * 60_000,
        _ => 6 * 60 * 60_000,
    };
    1 + i64::try_from(rng.below(most)).expect("small")
}

/// One side: the whole scene, on stores of that side.
struct Scene {
    t: Two,
    /// The stores of the two places and of the owner's device.
    on: [String; 3],
    phone_wire: Wire,
    /// The last binding of the agent, and whether it is somebody else's.
    binding: Option<(bool, Vec<u8>)>,
    _folders: Vec<tempfile::TempDir>,
}

/// The seeds of the keys of the two places and the owner's device
/// (`agent_scene::world_on`).
const SEEDS: [u8; 3] = [0x16, 0x17, 0x18];

/// Of an error the words; ids and keys in it are of rows that two stores do not
/// have in common.
fn words(e: &AgentRecordsError) -> String {
    let which = match e {
        AgentRecordsError::Changed(_) => "Changed",
        AgentRecordsError::NotReady(_) => "NotReady",
        AgentRecordsError::TooLarge => "TooLarge",
        AgentRecordsError::GraphsOwnName => "GraphsOwnName",
        AgentRecordsError::Records(_) => "Records",
        AgentRecordsError::Graph(_) => "Graph",
    };
    no_digests(&format!("Err {which}: {e}"))
}

fn no_digests(said: &str) -> String {
    let (mut out, mut run) = (String::new(), String::new());
    for c in said.chars().chain(['\n']) {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            run.push(c);
            continue;
        }
        let digits = run.chars().filter(char::is_ascii_digit).count();
        out.push_str(if run.len() > 30 && digits > 3 {
            "#"
        } else {
            &run
        });
        run.clear();
        out.push(c);
    }
    out.trim().to_owned()
}

fn put_says(r: Result<AgentPut, AgentRecordsError>) -> String {
    r.map_or_else(|e| words(&e), |p| format!("Ok {p:?}"))
}

fn sync_says(r: Result<AgentSync, AgentRecordsError>) -> String {
    let mut s = match r {
        Ok(s) => s,
        Err(e) => return words(&e),
    };
    // A sync takes the records by the ids of their rows, so by chance.
    s.nodes.sort_by(|a, b| {
        (&a.node_id, a.scope.as_sql_str()).cmp(&(&b.node_id, b.scope.as_sql_str()))
    });
    format!("Ok {s:?}")
}

/// What is known of a record, without the ids of its rows.
fn plain(v: &Versions) -> String {
    let hex = |b: &[u8]| hex::encode(b);
    let mut heads: Vec<String> = v
        .heads
        .iter()
        .map(|h| format!("{} {} {}", h.asserted_at_ms, h.signer, hex(&h.content)))
        .collect();
    heads.sort();
    let mut forgettings: Vec<i64> = v.forgettings.iter().map(|f| f.asserted_at_ms).collect();
    forgettings.sort_unstable();
    let mut replaced: Vec<String> = v
        .replaced
        .iter()
        .map(|r| format!("{} {}", r.at_ms, r.by))
        .collect();
    replaced.sort();
    format!(
        "{} heads {heads:?} forgettings {forgettings:?} replaced {replaced:?} only here {} \
         forgotten {} overtaken {} unheeded {} gone {} waiting {}",
        v.standing.token(),
        v.only_here.len(),
        v.forgotten.len(),
        v.overtaken.len(),
        v.unheeded.len(),
        v.gone.len(),
        v.waiting.len(),
    )
}

async fn hold(store: &Engine, statements: &[Vec<u8>]) -> String {
    let mut said = Vec::new();
    for st in statements {
        said.push(match store.put_edition2_statement(st, None).await {
            Ok(_) => "kept".to_owned(),
            Err(e) => no_digests(&format!("Err {e}")),
        });
    }
    said.join(", ")
}

/// How the edges of a node are, either way, with all they say.
async fn edges(e: &Engine, id: &str) -> Vec<String> {
    use ciris_persist::engine::BackendDispatch;
    let (scope, either) = (GraphScope::Local, EdgeDirection::Both);
    let held = match e.backend() {
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(_) => unreachable!("a file"),
        BackendDispatch::Sqlite(s) => {
            let graph = SqliteGraphBackend::new(s.conn_handle());
            graph.get_edges_for_node(id, scope, either, None).await
        }
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(graph) => graph.get_edges_for_node(id, scope, either, None).await,
    };
    let held = held.expect("the graph is read");
    let mut out: Vec<String> = held.iter().map(|e| format!("{e:?}")).collect();
    out.sort();
    out
}

/// Every read, and not those whose turn it is.
const ALL: u64 = u64::MAX;

type Answers = BTreeMap<String, String>;

impl Scene {
    async fn new(address: &str) -> Scene {
        let base = super::pair::Base(address.to_owned());
        let (mut on, mut folders) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            let (url, folder) = base.fresh();
            on.push(url);
            folders.extend(folder);
        }
        let on: [String; 3] = on.try_into().expect("three");
        let mut t = Two::unowned([&on[0], &on[1]]).await;
        let mut phone = typed_person(SEEDS[2], &on[2], "user").await;
        std::mem::swap(&mut t.w.d.engine, &mut phone.engine);
        let scene = Scene {
            t,
            on,
            phone_wire: Wire::default(),
            binding: None,
            _folders: folders,
        };
        let (w, d) = (&scene.t.w, &scene.t.w.d);
        // Without a record of its own making: that would found a person's list.
        for of in [&w.p, &w.n1, &w.n2] {
            agent_scene::hold(&d.engine, std::slice::from_ref(&of.record)).await;
        }
        agent_scene::hold(&d.engine, &w.records().await[7..11]).await;
        let (x, m) = content_keys(&d.engine).await;
        add_device_with(scene.one(), &w.p, d, 600, true, None, Some((&x, &m))).await;
        scene
    }

    fn one(&self) -> &Engine {
        self.t.one()
    }

    fn at(&self, at: usize) -> &Engine {
        [self.t.one(), self.t.two()][at]
    }

    /// The owner states `key` as the agent's, over what the first place holds.
    async fn states(&self, key: &Person) -> String {
        let (w, one) = (&self.t.w, self.one());
        let content = content_keys(&key.engine).await;
        let first = hold(one, std::slice::from_ref(&key.record)).await;
        let (by, now) = ((&w.p, &w.p.pen), scene_clock::now_ms());
        let scope = OwedScope::SelfScope;
        let rows = add_key_with(one, by, &w.a, key, &scope, now, Some(&content)).await;
        match rows {
            Ok(rows) => format!("{first}; {}", hold(one, &rows).await),
            Err(_) => format!("{first}; no plan"),
        }
    }

    async fn cross(&self) {
        let [one, two] = [(self.t.one(), &self.t.w.n1), (self.t.two(), &self.t.w.n2)]
            .map(|(store, node)| Place { store, node });
        self.t.wire.lock().await.meet(one, two).await;
    }

    async fn apply(&mut self, op: &Op) -> String {
        let now = scene_clock::now();
        let w = &self.t.w;
        match op {
            Op::PutNode {
                at,
                id,
                word,
                stale,
                large,
            } => {
                let e = self.at(*at);
                let version = node(e, id).await.map_or(0, |n| n.version) + i32::from(*stale);
                let fill = "x".repeat(if *large { TOO_LARGE } else { 0 });
                let of = a_node(id, json!({"name": word, "fill": fill}), now);
                put_says(e.agent_graph_put_node(of, version).await)
            }
            Op::PutEdge { at, from, to } => {
                put_says(self.at(*at).agent_graph_put_edge(an_edge(from, to)).await)
            }
            Op::ForgetNode { at, id } => {
                let r = self.at(*at).agent_graph_forget_node(id, GraphScope::Local);
                r.await
                    .map_or_else(|e| words(&e), |was| format!("Ok {was}"))
            }
            Op::NodeAlone { at, id, word } => {
                let e = self.at(*at);
                let version = node(e, id).await.map_or(0, |n| n.version);
                let mut of = a_node(id, json!({"alone": word}), now);
                of.version = version + 1;
                put_unrecorded(e, of, version).await;
                "Ok".into()
            }
            Op::EdgeAlone { at, from, to } => {
                agent_places::put_edge_unrecorded(self.at(*at), from, to).await;
                "Ok".into()
            }
            Op::GoneAlone { at, id } => {
                let e = self.at(*at);
                let was = node(e, id).await.is_some();
                if was {
                    delete_unrecorded(e, id).await;
                }
                format!("Ok {was}")
            }
            Op::PutRecord {
                at,
                name,
                word,
                blind,
                large,
            } => {
                let e = self.at(*at);
                let read = match e.agent_record_read(name).await {
                    Ok(v) if !blind => v.head_ids(),
                    _ => Vec::new(),
                };
                let content = match large {
                    true => vec![7; TOO_LARGE],
                    false => word.clone().into_bytes(),
                };
                let put = e.agent_record_put(name, &content, &read).await;
                put.map_or_else(|e| words(&e), |_| "Ok a row".into())
            }
            Op::ForgetRecord { at, name } => {
                let r = self.at(*at).agent_record_forget(name).await;
                r.map_or_else(|e| words(&e), |was| format!("Ok {was}"))
            }
            Op::Sync { at, full } => sync_says(self.at(*at).agent_graph_sync(*full).await),
            Op::Cross { again } => {
                if *again {
                    self.t.forget_what_crossed().await;
                }
                self.cross().await;
                format!("Ok {} crossed", self.t.wire.lock().await.crossed())
            }
            Op::Meet => {
                let mut said = Vec::new();
                for _ in 0..8 {
                    self.cross().await;
                    let before = said.len();
                    for at in [0, 1] {
                        scene_clock::later(1);
                        let done = self.at(at).agent_graph_sync(false).await;
                        if !done.as_ref().is_ok_and(agent_places::quiet) {
                            said.push(format!("{at} {}", sync_says(done)));
                        }
                    }
                    if said.len() == before {
                        said.insert(0, "Ok".into());
                        return said.join("\n");
                    }
                }
                format!("NOT SETTLED {}", said.join("\n"))
            }
            Op::Open { at } => {
                let w = &mut self.t.w;
                let place = if *at == 0 {
                    &mut w.a.engine
                } else {
                    &mut w.a2.engine
                };
                // Closed before it is opened: a store has one writer.
                *place = typed_person(1, agent_scene::M, "user").await.engine;
                *place = typed_person(SEEDS[*at], &self.on[*at], "agent")
                    .await
                    .engine;
                "Ok".into()
            }
            Op::Bind { other } => {
                let by = if *other { &w.q } else { &w.p };
                let now = scene_clock::now_ms();
                let rows = owns(by, &w.a, BindingScope::SelfScope, now).await;
                self.binding = Some((*other, rows[0].clone()));
                let bound = hold(self.one(), &rows).await;
                if *other {
                    return bound;
                }
                scene_clock::later(1);
                format!("{bound}; {}", self.states(&self.t.w.a).await)
            }
            Op::Unbind => {
                let Some((other, binding)) = &self.binding else {
                    return "Ok nothing".into();
                };
                let by = if *other { &w.q } else { &w.p };
                let end = claim_withdraw(&by.pen, binding, None, scene_clock::now_ms());
                let end = sign(by, &end.expect("the owner's end")).await;
                hold(self.one(), &[end]).await
            }
            Op::AddSecond => self.states(&w.a2).await,
            Op::EndSecond { none } => {
                let (by, now) = ((&w.p, &w.p.pen), scene_clock::now_ms());
                let good: Option<&[RowId]> = none.then_some(&[]);
                match end_key_trusting(self.one(), by, &w.a, &w.a2, good, now).await {
                    Ok(rows) => hold(self.one(), &rows).await,
                    Err(_) => "no plan".into(),
                }
            }
            Op::PhoneHears => {
                let [a, b] = [(self.t.one(), &w.n1), (&w.d.engine, &w.n2)]
                    .map(|(store, node)| Place { store, node });
                self.phone_wire.meet(a, b).await;
                format!("Ok {} crossed", self.phone_wire.crossed())
            }
            Op::PhoneTakesAway { name } => {
                let phone = &w.d.engine;
                let r = phone.owner_agent_record_withdraw(&w.a.pen.iss, name).await;
                r.map_or_else(|e| words(&e), |n| format!("Ok {n}"))
            }
        }
    }

    /// The reads, by name and what is asked, and what they show put into
    /// `shown`. The graph is read whole; of the records one in four, those that
    /// `turn` comes to, and all with [`ALL`].
    async fn reads(&self, turn: u64, shown: &mut Shown) -> Answers {
        let (mut out, mut asked) = (Answers::new(), 0);
        let mut is_asked = |every: u64| {
            asked += 1;
            turn == ALL || (turn + asked).is_multiple_of(every)
        };
        let w = &self.t.w;
        for at in [0, 1] {
            let e = self.at(at);
            for id in NODES {
                let n = node(e, id).await;
                if n.is_some() {
                    shown.nodes[at].insert(id);
                } else {
                    shown.nodes[at].remove(id);
                }
                out.insert(format!("node|{at} {id}"), format!("{n:?}"));
                out.insert(
                    format!("edges|{at} {id}"),
                    format!("{:?}", edges(e, id).await),
                );
            }
            let named = NODES.map(agent_places::of_node);
            for name in named.iter().map(String::as_str).chain(NAMES) {
                if !is_asked(4) {
                    continue;
                }
                let v = match e.agent_record_read(name).await {
                    Ok(v) => v,
                    Err(e) => {
                        out.insert(format!("record|{at} {name}"), words(&e));
                        continue;
                    }
                };
                if let Some(own) = NAMES.iter().find(|n| **n == name) {
                    if v.heads.is_empty() {
                        shown.names[at].remove(own);
                    } else {
                        shown.names[at].insert(own);
                    }
                }
                out.insert(format!("record|{at} {name}"), plain(&v));
                let mut to: Vec<String> = Vec::new();
                for row in v.held() {
                    let mut said = String::new();
                    for peer in [&w.n1, &w.n2, &w.z, &w.d, &w.q] {
                        said.push(match served(e, &row, peer).await {
                            MayReceive::Yes => 'y',
                            MayReceive::No => 'n',
                            MayReceive::Undecided { .. } => 'u',
                            MayReceive::Waiting { .. } => 'w',
                        });
                    }
                    to.push(said);
                }
                to.sort();
                out.insert(format!("served|{at} {name}"), to.join(" "));
            }
        }
        for (who, e) in [
            ("the owner's device", &w.d.engine),
            ("another", &w.q.engine),
        ] {
            if !is_asked(4) {
                continue;
            }
            let said = match e.owner_agent_records(&w.a.pen.iss).await {
                Err(e) => words(&e),
                Ok(all) => {
                    let all_of = all.records.iter();
                    let mut of: Vec<String> = all_of
                        .map(|(name, v)| format!("{name}: {}", plain(v)))
                        .collect();
                    of.sort();
                    if who != "another" {
                        let has = all.records.iter().filter(|(_, v)| !v.heads.is_empty());
                        shown.phone = has.map(|(name, _)| name.clone()).collect();
                    }
                    format!("sealed {} {}", all.sealed, of.join("\n"))
                }
            };
            out.insert(format!("owner's records|{who}"), said);
        }
        for name in NAMES {
            if !is_asked(8) {
                continue;
            }
            let of = w.d.engine.owner_agent_record_read(&w.a.pen.iss, name).await;
            let said = of.map_or_else(|e| words(&e), |v| plain(&v));
            out.insert(format!("owner's record|{name}"), said);
        }
        out
    }

    /// How many statements each store holds: what crossed, and what was written.
    async fn held(&self) -> String {
        let mut said = Vec::new();
        for e in [self.one(), self.at(1), &self.t.w.d.engine] {
            let (dir, mut from, mut n) = (e.federation_directory(), None, 0);
            loop {
                let page = dir.edition2_statements_since(from.as_ref(), 500).await;
                let page = page.expect("the list is read");
                n += page.len();
                let Some(last) = page.last() else { break };
                from = Some(last.cursor);
            }
            said.push(n);
        }
        format!("{said:?}")
    }
}

/// The test that is one world, and what it reads from its surroundings.
pub const WORLD_TEST: &str = "a_world_of_an_agent";
const SEED: &str = "BESIDE_AGENT_SEED";
const STEPS: &str = "BESIDE_AGENT_STEPS";
const PLANT: &str = "BESIDE_AGENT_PLANT";
const DONE: &str = "BESIDE_AGENT_COUNTS ";
/// What says that a difference was found, and not that the test broke.
const APART: &str = "THE TWO SIDES ANSWER APART";

/// The kinds of step side B can be made not to do, one at a time: each has to be
/// found. The two that open a store again or write what is refused change
/// nothing that a read could show.
pub const PLANTS: [&str; 17] = [
    "put a node",
    "put an edge",
    "forget a node",
    "a node in the graph alone",
    "an edge in the graph alone",
    "a node goes from the graph alone",
    "put a record",
    "forget a record",
    "sync",
    "cross",
    "meet",
    "the owner binds the agent",
    "the binding ends",
    "the second key is added",
    "the second key is ended",
    "the owner's device hears",
    "the owner takes a record away",
];

/// Run one world in a process of its own: its counts, or what differed.
/// `plant`: the kind of step that side B does not do.
pub fn world(a: &str, b: &str, seed: u64, steps: u64, plant: &str) -> Result<Totals, String> {
    let out = Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", WORLD_TEST, "--ignored", "--nocapture"])
        .env("BESIDE_A", a)
        .env("BESIDE_B", b)
        .env(SEED, seed.to_string())
        .env(STEPS, steps.to_string())
        .env(PLANT, plant)
        .env("CIRIS_TESTING_MODE", "true")
        .output()
        .expect("a process for a world");
    let said = String::from_utf8_lossy(&out.stdout);
    let counts = said.lines().find_map(|l| l.split_once(DONE));
    if std::env::var_os("BESIDE_TELL").is_some() {
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    }
    if let (true, Some((_, counts))) = (out.status.success(), counts) {
        return Ok(serde_json::from_str(counts).expect("the counts"));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let from = err.find(APART).unwrap_or(err.len().saturating_sub(4_000));
    let tail: String = err
        .get(from..)
        .unwrap_or(&err)
        .chars()
        .take(6_000)
        .collect();
    Err(format!("the world of an agent, seed {seed}: {tail}"))
}

/// Every kind of step of [`PLANTS`] not done by side B: the step at which each
/// was seen, in words, and those that never were.
pub fn plants(a: &str, b: &str, many: impl Fn(&[&str], &(dyn Fn(&&str) + Sync))) -> Vec<String> {
    let missed = std::sync::Mutex::new(Vec::new());
    many(&PLANTS, &|plant| {
        // Without its damage this test has to fail.
        let none = std::env::var("BESIDE_NO_DAMAGE").is_ok();
        let left_out = if none { "" } else { *plant };
        let found =
            (1..=6).find_map(|seed| world(a, b, super::rng::moved(seed), 150, left_out).err());
        let line = found.as_deref().and_then(|f| f.split_once(APART));
        match line {
            Some((_, l)) => println!("| not done: {plant} |{}|", l.lines().next().unwrap_or("")),
            None => missed
                .lock()
                .expect("no panic")
                .push(format!("{plant}: {found:?}")),
        }
    });
    missed.into_inner().expect("no panic")
}

/// The first line of the answer that says what became of a step.
fn outcome(said: &str) -> String {
    let first = said.lines().next().unwrap_or_default();
    match first.split_once(" crossed") {
        Some(_) => "Ok crossed".into(),
        None if first == "Ok" && said.contains('\n') => "Ok and brought to the graph".into(),
        None if first.starts_with("Ok AgentSync") => match first.contains("not_ready: Some") {
            true => "Ok not ready".into(),
            false => "Ok a sync".into(),
        },
        None if first.starts_with("Ok AgentPut") => {
            let from = first.find("recorded").unwrap_or(0);
            format!("Ok {}", first[from..].trim_end_matches(" }"))
        }
        None => first.chars().take(90).collect(),
    }
}

/// The body of [`WORLD_TEST`].
pub fn run_world() {
    let number = |name: &str| {
        let v = std::env::var(name).unwrap_or_else(|_| panic!("{name} says the world"));
        v.parse::<u64>().expect("a number")
    };
    let (seed, steps) = (number(SEED), number(STEPS));
    let plant = std::env::var(PLANT).unwrap_or_default();
    let address = |name: &str| std::env::var(name).expect("the address of a side");
    let on = [address("BESIDE_A"), address("BESIDE_B")];
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(64 << 20)
        .enable_all()
        .build()
        .expect("a runtime");
    let totals = rt.block_on(both(on, seed, steps, &plant));
    let line = serde_json::to_string(&totals).expect("counts are text");
    println!("\n{DONE}{line}");
}

async fn both(on: [String; 2], seed: u64, steps: u64, plant: &str) -> Totals {
    let mut rng = Rng::new(seed);
    let mut t = Totals {
        worlds: 1,
        steps,
        ..Totals::default()
    };
    let mut now = scene_clock::START;
    let mut sides = Vec::new();
    for address in &on {
        scene_clock::set(now);
        sides.push(Scene::new(address).await);
    }
    let mut standing = Standing {
        bound: false,
        others: false,
        second: false,
    };
    let (mut shown, mut given) = (Shown::default(), Vec::<String>::new());
    let mut met = 0;
    let mut took: BTreeMap<String, (u32, u128)> = BTreeMap::new();
    for n in 0..steps {
        let op = next(&mut rng, n, &shown, &mut standing);
        now += passes(&mut rng);
        given.push(format!("{n}: {op:?}"));
        met += u32::from(op.kind() == plant);
        let mut said: Vec<(String, u64)> = Vec::new();
        for (i, side) in sides.iter_mut().enumerate() {
            scene_clock::set(now);
            // Of a kind that comes often the first is done: the later ones have
            // more to stand on.
            if i == 1 && op.kind() == plant && (met != 1 || plant.starts_with("the ")) {
                // The answer does not tell: the reads have to.
                let same = said[0].clone();
                said.push(same);
                continue;
            }
            let since = std::time::Instant::now();
            let answer: String = Box::pin(side.apply(&op)).await;
            let of = took
                .entry(format!("{} {}", ["A", "B"][i], op.kind()))
                .or_insert((0, 0));
            *of = (of.0 + 1, of.1 + since.elapsed().as_millis());
            said.push((answer, scene_clock::now_ms()));
        }
        let apart = |what: &str, a: &str, b: &str| -> ! {
            let last = given.len().saturating_sub(12);
            panic!(
                "{APART}: seed {seed}, step {n} ({}), {what}\n A: {a}\n B: {b}\n the last steps:\n  {}",
                op.kind(),
                given[last..].join("\n  ")
            )
        };
        if said[0] != said[1] {
            apart("the step's own answer", &said[0].0, &said[1].0);
        }
        let kind = format!("agent: {}", op.kind());
        let outcome = outcome(&said[0].0);
        *t.by_kind.entry(format!("{kind}: {outcome}")).or_default() += 1;
        *t.by_step.entry(kind).or_default() += 1;
        now = i64::try_from(said[0].1).expect("a time");
        scene_clock::set(now);
        let since = std::time::Instant::now();
        let turn = if n % 12 == 11 || n + 1 == steps {
            ALL
        } else {
            rng.below(1_000)
        };
        let a = Box::pin(sides[0].reads(turn, &mut shown)).await;
        let half = since.elapsed().as_millis();
        let mut by_b = Shown::default();
        let b = Box::pin(sides[1].reads(turn, &mut by_b)).await;
        for (side, ms) in [("A", half), ("B", since.elapsed().as_millis() - half)] {
            let of = took.entry(format!("{side} all reads")).or_insert((0, 0));
            *of = (of.0 + 1, of.1 + ms);
        }
        for (read, a) in &a {
            let b = &b[read];
            if a != b {
                apart(read, a, b);
            }
            let name = read.split('|').next().unwrap_or(read);
            let empty =
                a == "None" || a == "[]" || a.is_empty() || a.starts_with("unknown heads []");
            let of = t.by_read.entry(format!("agent: {name}")).or_default();
            *of = (of.0 + 1, of.1 + u64::from(!empty));
            t.reads += 1;
        }
        if n % 10 == 9 || n + 1 == steps {
            let (a, b) = (sides[0].held().await, sides[1].held().await);
            if a != b {
                apart("how many statements the three stores hold", &a, &b);
            }
        }
    }
    if std::env::var_os("BESIDE_TELL").is_some() {
        for (what, (n, ms)) in &took {
            eprintln!("{ms:>8} ms {n:>5} times {what}");
        }
    }
    t
}
