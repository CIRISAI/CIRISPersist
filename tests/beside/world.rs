//! A world that grows by random steps, from one seed.
//!
//! [`World::next`] gives the next [`Step`]: a value with everything in it that
//! the step needs (the bytes of a statement, the door, the clock). The world
//! keeps its own small book of who is who. It never looks at a store, so the
//! same seed always gives the same steps, and a step can be kept in a file
//! and given again ([`Step::to_json`]).
//!
//! Every key, name, nonce and salt comes from the seed. The producers of
//! `ask::produce` draw a random salt for a member that is blind (the words of
//! a message), so [`blind`] mints that member here, with a salt of the seed.

#[path = "world_many.rs"]
mod many;
pub use many::MANY;
#[path = "world_files.rs"]
mod files;
#[path = "world_private.rs"]
mod private;
#[path = "world_root.rs"]
pub mod root;

use super::rng::Rng;
use ciris_crypto::composite::CompositeSigningKey;
use ciris_persist::ask::moderation::{
    content_class_flag, refuse_peer, window_held, Flag, RefusedPeer, RoomAct, WindowAt,
};
use ciris_persist::ask::produce::{
    accept_invitation, content_edit, content_recant, content_row, content_withdraw,
    counted_removal, counted_widening, decline_invitation, device_grant, dissolve_room,
    duty_conferral, evict_device, file_row, found_room, further_voice, key_record, occurrence,
    owner_binding_for, propose_member, resign, revoke_key, takedown_notice, Addressed,
    BindingScope, Change, ContentFacts, DeviceGrant, DutyConferral, Eviction, FileAddress,
    FileBody, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, KeyRevocation, Occurrence,
    OccurrenceKind, Pen, Proposal, ResignRefs, Retraction, TakedownNotice, VoiceEntries,
};
use ciris_persist::ask::produce::{
    age_self_declared, config_set, location_proof, session_claim, ConfigSet, LocationPlacement,
    LocationProofFacts, SessionClaimFacts,
};
use ciris_persist::ask::produce::{claim_withdraw, consent_grant, counted_withdraw, ClaimScope};
use ciris_persist::ask::produce::{consent_row, ConsentStatement, ReplicationGrant};
use ciris_persist::ask::produce::{steward_purge_notice, PurgePlacement, StewardPurgeNotice};
use ciris_persist::ask::steward::{blob_record, row_record};
use ciris_persist::federation::edition2::emit::{
    draft_row, key_record_naming, key_record_payload, key_record_statement_draft, refs_target,
    self_key_record_payload, with_member, Draft,
};
use ciris_persist::federation::edition2::fixture_genesis::{
    ceremony_v2, identity_ref_of, kid_of, test_key, CeremonySpec, TestCeremonyV2, FAMILY_KEY_ID,
    HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::with_receipts;
use ciris_persist::federation::erasable::{digest_of, with_disclosures};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, thumbprint};
use files::BigFile;
use private::said;
use root::Root;
use serde_json::{json, Value as Json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The world's first instant, POSIX ms. No wall clock is read.
pub const T0: i64 = 1_800_000_000_000;

/// The seed of the key both stores' node has.
pub const NODE_SEED: [u8; 32] = [0xBE; 32];

/// The identity reference of that node.
pub fn node_ref() -> String {
    let key = CompositeSigningKey::from_seeds(&NODE_SEED, &NODE_SEED);
    identity_ref(&thumbprint(key.public_key()))
}

const BIG_FILE_WITHDRAWN: &str = "a big file's row is withdrawn";

/// The door a statement goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    /// `ask::admit::admit`: the door that takes the clock as an argument.
    Ask,
    /// `ingest::put_statement`: that door and the checks and key tables
    /// around it. It reads `host::clock`.
    Put,
    /// `Engine::apply_replicated_statement`: what a peer's rows come through.
    Peer,
    /// `Engine::put_edition2_statement`: all of it, with what an admission
    /// does after it (a withdrawn row is erased here). It reads `host::clock`.
    Engine,
}

/// What a step does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Offer a statement.
    Admit {
        bytes: Vec<u8>,
        /// The id the sender names the row by, if any.
        offered: Option<[u8; 32]>,
        door: Door,
    },
    /// `Engine::withdrawal_sweep`.
    WithdrawalSweep,
    /// `Engine::takedown_tombstone` for a notice.
    Takedown(RowId),
    /// `ask::moderation::members_action_tombstone`: the members of this room remove
    /// what this report is about.
    Remove(String, RowId),
    /// `Engine::takedown_sweep`.
    TakedownSweep,
    /// `Engine::purge_finalize` for a notice.
    Finalize(RowId),
    /// `Engine::steward_purge_execute` for a notice, over these records.
    Purge(RowId, Vec<String>),
    /// `Engine::put_file_bytes`: a file kept as one blob, for its row.
    KeepBytes(RowId, Vec<u8>),
    /// `Engine::put_file_manifest`: the manifest of a chunked file and the
    /// signed head (as JSON) that seals its stream.
    Manifest(RowId, Vec<u8>, String),
    /// `Engine::put_file_chunk` at a position.
    Chunk(RowId, u64, Vec<u8>),
    /// `Engine::begin_blob`, then the parts, then the end.
    Receive {
        row: RowId,
        id: [u8; 32],
        declared: u64,
        parts: Vec<Vec<u8>>,
        end: Ending,
    },
    /// `Engine::cut_withdrawn_file_chunks`, then `cut_withdrawn_file_blob`.
    Cut(RowId),
    /// `Engine::put_build_manifest_bytes`, for a build's row.
    BuildBytes(RowId, Vec<u8>),
    /// `Engine::put_file_tree_bytes`, for a file tree's row.
    TreeBytes(RowId, Vec<u8>),
    /// `Engine::evict_file_tree_cache` down to so many bytes.
    Evict(u64),
    /// `halt::put_accord_row`: an invocation of the accord, or a voice on a halt.
    Accord(Vec<u8>),
    /// `Engine::agent_graph_put_node`: the node as JSON, the version expected.
    Node(String, i32),
    /// `Engine::agent_graph_put_edge`: the edge as JSON.
    Edge(String),
    /// `Engine::agent_graph_forget_node`: the node and its scope.
    Forget(String, String),
    /// `Engine::record_dial_hints`: how to dial a node, as JSON.
    Dial(String),
    /// `remove_dial_hints`, for a node.
    Undial(String),
    /// Another small record of the node's own, as JSON: see `small::own`.
    Own(String),
    /// `Engine::put_scope_blob`: a symbol of a record: its number, the epoch of
    /// its key, and its bytes.
    Symbol(RowId, u64, u64, Vec<u8>),
    /// Keep the generation and the place in the feed, for later reads.
    Mark,
    /// Close the store and open it again (a store in memory stays, and gets a
    /// new engine).
    Reopen,
    /// Kill the process of the store and open the store in a new one (a store
    /// in memory: as `Reopen`).
    Kill,
}

/// How a receiver of a blob's bytes ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Finish,
    Abort,
    Drop,
}

impl Op {
    /// Its kind, by name: `Mark`, `Purge`, ...
    pub fn kind(&self) -> String {
        match self {
            Op::Admit { .. } => "Admit",
            Op::WithdrawalSweep => "WithdrawalSweep",
            Op::Takedown(_) => "Takedown",
            Op::Remove(..) => "Remove",
            Op::TakedownSweep => "TakedownSweep",
            Op::Finalize(_) => "Finalize",
            Op::Purge(..) => "Purge",
            Op::KeepBytes(..) => "KeepBytes",
            Op::Manifest(..) => "Manifest",
            Op::Chunk(..) => "Chunk",
            Op::Receive { .. } => "Receive",
            Op::Cut(_) => "Cut",
            Op::BuildBytes(..) => "BuildBytes",
            Op::TreeBytes(..) => "TreeBytes",
            Op::Evict(_) => "Evict",
            Op::Accord(_) => "Accord",
            Op::Node(..) => "Node",
            Op::Edge(_) => "Edge",
            Op::Forget(..) => "Forget",
            Op::Dial(_) => "Dial",
            Op::Undial(_) => "Undial",
            Op::Own(_) => "Own",
            Op::Symbol(..) => "Symbol",
            Op::Mark => "Mark",
            Op::Reopen => "Reopen",
            Op::Kill => "Kill",
        }
        .to_owned()
    }

    /// The statement a step gives, if it gives one.
    pub fn statement(&self) -> Option<&[u8]> {
        match self {
            Op::Admit { bytes, .. } | Op::Accord(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// For a step about a file's bytes: the file row, and the address of the
    /// bytes it brings.
    pub fn file(&self) -> Option<(RowId, Option<RowId>)> {
        let sha = |b: &[u8]| Some(RowId(Sha256::digest(b).into()));
        Some(match self {
            Op::KeepBytes(r, b)
            | Op::BuildBytes(r, b)
            | Op::TreeBytes(r, b)
            | Op::Manifest(r, b, _)
            | Op::Chunk(r, _, b) => (*r, sha(b)),
            Op::Receive { row, id, .. } => (*row, Some(RowId(*id))),
            Op::Cut(r) => (*r, None),
            _ => return None,
        })
    }
}

/// A row nobody signed, for a test that puts rows past every door.
pub fn unsigned_row(n: u64) -> Vec<u8> {
    let me = node_ref();
    let kid = thumbprint(CompositeSigningKey::from_seeds(&NODE_SEED, &NODE_SEED).public_key());
    let m = Value::Map(vec![(t("asserted_at"), Value::Uint(n))]);
    draft_row(&kid, &me, &me, "scores", "chat:general", &m)
        .expect("draft")
        .assemble(vec![0; 64])
}

/// One step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// Its number in the world, from 0.
    pub n: u64,
    /// The clock both stores read during the step, POSIX ms.
    pub now_ms: i64,
    /// What it is, in words, for a person who reads a failure.
    pub what: String,
    pub op: Op,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b).ok()?;
    Some(b)
}

impl Step {
    pub fn to_json(&self) -> Json {
        let op = match &self.op {
            Op::Admit {
                bytes,
                offered,
                door,
            } => json!({
                "admit": hex::encode(bytes),
                "offered": offered.map(hex::encode),
                "door": format!("{door:?}"),
            }),
            Op::WithdrawalSweep => json!("withdrawal_sweep"),
            Op::TakedownSweep => json!("takedown_sweep"),
            Op::Mark => json!("mark"),
            Op::Reopen => json!("reopen"),
            Op::Kill => json!("kill"),
            Op::Takedown(r) => json!({ "takedown": r.hex() }),
            Op::Remove(g, r) => json!({ "remove": r.hex(), "room": g }),
            Op::Finalize(r) => json!({ "finalize": r.hex() }),
            Op::Purge(r, sel) => json!({ "purge": r.hex(), "selection": sel }),
            Op::KeepBytes(r, b) => json!({ "keep": r.hex(), "bytes": hex::encode(b) }),
            Op::Manifest(r, b, h) => {
                json!({ "manifest": r.hex(), "bytes": hex::encode(b), "head": h })
            }
            Op::Chunk(r, seq, b) => {
                json!({ "chunk": r.hex(), "seq": seq, "bytes": hex::encode(b) })
            }
            Op::Receive {
                row,
                id,
                declared,
                parts,
                end,
            } => json!({
                "receive": row.hex(),
                "id": hex::encode(id),
                "declared": declared,
                "parts": parts.iter().map(hex::encode).collect::<Vec<_>>(),
                "end": format!("{end:?}"),
            }),
            Op::Cut(r) => json!({ "cut": r.hex() }),
            Op::BuildBytes(r, b) => json!({ "build": r.hex(), "bytes": hex::encode(b) }),
            Op::TreeBytes(r, b) => json!({ "tree": r.hex(), "bytes": hex::encode(b) }),
            Op::Evict(n) => json!({ "evict": n }),
            Op::Accord(b) => json!({ "accord": hex::encode(b) }),
            Op::Node(n, v) => json!({ "node": n, "version": v }),
            Op::Edge(e) => json!({ "edge": e }),
            Op::Forget(n, s) => json!({ "forget": n, "scope": s }),
            Op::Dial(h) => json!({ "dial": h }),
            Op::Undial(n) => json!({ "undial": n }),
            Op::Own(o) => json!({ "own": o }),
            Op::Symbol(r, i, e, b) => {
                json!({ "symbol": r.hex(), "index": i, "epoch": e, "bytes": hex::encode(b) })
            }
        };
        json!({ "n": self.n, "now_ms": self.now_ms, "what": self.what, "op": op })
    }

    pub fn from_json(v: &Json) -> Option<Step> {
        let o = &v["op"];
        let row = |k: &str| o[k].as_str().and_then(hex32).map(RowId);
        let bytes = |k: &str| hex::decode(o[k].as_str()?).ok();
        let words = |k: &str| o[k].as_str().map(str::to_owned);
        let op = if let Some(b) = o["admit"].as_str() {
            Op::Admit {
                bytes: hex::decode(b).ok()?,
                offered: o["offered"].as_str().and_then(hex32),
                door: match o["door"].as_str()? {
                    "Ask" => Door::Ask,
                    "Put" => Door::Put,
                    "Peer" => Door::Peer,
                    "Engine" => Door::Engine,
                    _ => return None,
                },
            }
        } else if let Some(r) = row("takedown") {
            Op::Takedown(r)
        } else if let Some(r) = row("remove") {
            Op::Remove(o["room"].as_str()?.to_owned(), r)
        } else if let Some(r) = row("finalize") {
            Op::Finalize(r)
        } else if let Some(r) = row("purge") {
            let sel = o["selection"].as_array()?.iter();
            Op::Purge(
                r,
                sel.map(|x| x.as_str().map(str::to_owned))
                    .collect::<Option<_>>()?,
            )
        } else if let Some(r) = row("keep") {
            Op::KeepBytes(r, bytes("bytes")?)
        } else if let Some(r) = row("manifest") {
            Op::Manifest(r, bytes("bytes")?, o["head"].as_str()?.to_owned())
        } else if let Some(r) = row("chunk") {
            Op::Chunk(r, o["seq"].as_u64()?, bytes("bytes")?)
        } else if let Some(r) = row("cut") {
            Op::Cut(r)
        } else if let Some(r) = row("build") {
            Op::BuildBytes(r, bytes("bytes")?)
        } else if let Some(r) = row("tree") {
            Op::TreeBytes(r, bytes("bytes")?)
        } else if let Some(n) = o["evict"].as_u64() {
            Op::Evict(n)
        } else if let Some(b) = bytes("accord") {
            Op::Accord(b)
        } else if let Some(n) = words("node") {
            Op::Node(n, i32::try_from(o["version"].as_i64()?).ok()?)
        } else if let Some(e) = words("edge") {
            Op::Edge(e)
        } else if let Some(n) = words("forget") {
            Op::Forget(n, words("scope")?)
        } else if let Some(h) = words("dial") {
            Op::Dial(h)
        } else if let Some(n) = words("undial") {
            Op::Undial(n)
        } else if let Some(o) = words("own") {
            Op::Own(o)
        } else if let Some(r) = row("symbol") {
            let n = |k: &str| o[k].as_u64();
            Op::Symbol(r, n("index")?, n("epoch")?, bytes("bytes")?)
        } else if let Some(r) = row("receive") {
            let parts = o["parts"].as_array()?.iter();
            Op::Receive {
                row: r,
                id: hex32(o["id"].as_str()?)?,
                declared: o["declared"].as_u64()?,
                parts: parts
                    .map(|p| hex::decode(p.as_str()?).ok())
                    .collect::<Option<_>>()?,
                end: match o["end"].as_str()? {
                    "Finish" => Ending::Finish,
                    "Abort" => Ending::Abort,
                    "Drop" => Ending::Drop,
                    _ => return None,
                },
            }
        } else {
            match o.as_str()? {
                "withdrawal_sweep" => Op::WithdrawalSweep,
                "takedown_sweep" => Op::TakedownSweep,
                "mark" => Op::Mark,
                "reopen" => Op::Reopen,
                "kill" => Op::Kill,
                _ => return None,
            }
        };
        Some(Step {
            n: v["n"].as_u64()?,
            now_ms: v["now_ms"].as_i64()?,
            what: v["what"].as_str()?.to_owned(),
            op,
        })
    }
}

/// A key of the world: a person, a device of a person, or a machine.
struct Actor {
    key: CompositeSigningKey,
    /// The key under its own name.
    pen: Pen,
    /// Its `key:record`.
    record: RowId,
    /// For a device, the person it is added under (an index).
    of: Option<usize>,
    /// The newest row of the person's device list, as this book knows it.
    list_head: RowId,
    /// Rows that seat the person's devices, for an eviction to cite.
    cites: Vec<[u8; 32]>,
    /// Is it a node (an owner binding binds it).
    node: bool,
    /// Its devices (indexes).
    devices: Vec<usize>,
}

struct Room {
    kind: GroupKind,
    /// Its members act under keys of the room alone (`world_private.rs`).
    private: bool,
    /// The epoch of its newest key grants.
    epoch: u64,
    /// Its MLS rows: key packages (and whose), and Commits, newest last.
    packages: Vec<(RowId, usize)>,
    commits: Vec<RowId>,
    /// How often its roster was changed, and the step of the last time.
    changes: u64,
    changed: u64,
    /// Its leaf vouches that nobody took back: the statement, and who signed.
    vouches: Vec<(Vec<u8>, usize, Pen)>,
    /// Withdrawals of leaf vouches that no Commit has named yet.
    unfollowed: Vec<RowId>,
    group: String,
    /// The newest counted roster change, as this book knows it.
    head: RowId,
    /// The row `head` was counted over, and the room's second head if a
    /// change was counted over that older row beside it.
    before: RowId,
    other: Option<RowId>,
    founding: Vec<u8>,
    members: Vec<usize>,
    /// Content rows (indexes into `rows`).
    content: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Content,
    File,
    Claim,
    Counted,
    Notice,
    Other,
}

/// A row the world has made.
struct Row {
    id: RowId,
    statement: Vec<u8>,
    dimension: &'static str,
    kind: Kind,
    author: usize,
    room: Option<usize>,
    sha: Option<[u8; 32]>,
}

#[derive(Clone)]
struct Made {
    what: String,
    bytes: Vec<u8>,
    /// Another step than an admission.
    op: Option<Op>,
}

/// A neighbourhood: some people, their rooms and what they wrote. A room's
/// reading looks at everything the room and its people reach, so one web of
/// everybody would make each reading cost more with every step. The world
/// grows by neighbourhoods instead: a new one shares a person or two with an
/// old one, and an old one is visited again now and then.
#[derive(Default)]
struct Land {
    persons: Vec<usize>,
    nodes: Vec<usize>,
    rooms: Vec<Room>,
    rows: Vec<Row>,
}

/// About how many rows a neighbourhood has when the world moves on.
const LAND_ROWS: usize = 60;

pub struct World {
    rng: Rng,
    n: u64,
    now_ms: i64,
    actors: Vec<Actor>,
    /// The neighbourhoods the world is not in now.
    others: Vec<Land>,
    /// In an old one: how many more things to make there.
    visit: Option<u64>,
    // The neighbourhood the world is in.
    persons: Vec<usize>,
    nodes: Vec<usize>,
    rooms: Vec<Room>,
    rows: Vec<Row>,
    /// Statements made and not yet offered, in order.
    ready: VecDeque<Made>,
    /// Statements kept back: (the step they are due at, the statement).
    later: Vec<(u64, Made)>,
    /// Acts of the node to come: the step they are due at, the days that pass
    /// first, and the act.
    plans: Vec<(u64, i64, &'static str, Op)>,
    /// How many notices there were at the last takedown sweep.
    swept: usize,
    /// Rows that somebody flagged.
    flagged: BTreeSet<RowId>,
    /// Requests that a device go.
    asked_to_go: Vec<RowId>,
    /// Statements offered so far, to offer again.
    given: Vec<Vec<u8>>,
    notices: Vec<RowId>,
    /// Steward purges: the notice and the records it names.
    purges: Vec<(RowId, Vec<String>)>,
    /// The stores' own node has an owner.
    bound: bool,
    seed: u64,
    refusals: u64,
    /// The bundle in force, in a world that begins with one.
    bundle: Option<[u8; 32]>,
    /// The withdrawals of flags, by the item flagged.
    ended: BTreeMap<RowId, Vec<[u8; 32]>>,
    /// The files whose bytes are not in their row, newest last.
    big: Vec<BigFile>,
    /// Clear files in chunks that were posted: by whom, the room, the bytes and
    /// the size of a chunk.
    posted: Vec<(usize, String, Vec<u8>, usize)>,
    root: Root,
    /// The versions of the graph's nodes, as this book knows them.
    graph: BTreeMap<(&'static str, u64), i32>,
}

/// Every second world begins with the test's genesis in both stores.
pub fn begins_with_genesis(seed: u64) -> bool {
    seed.is_multiple_of(2)
}

/// What a world has more of than others. Four worlds of ten have nothing more of
/// anything; each of the six has one thing in about four of ten makings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lean {
    Nothing,
    /// Builds and file trees, on the genesis.
    Root,
    /// The accord, on the genesis.
    Accord,
    /// Key grants, forwarded ones too, and MLS.
    Grants,
    /// The agent's graph.
    Graph,
    /// Files, whole and in chunks.
    Files,
    /// The node's small records: how to dial, and symbols.
    Small,
}

pub fn lean_of(seed: u64) -> Lean {
    match seed % 10 {
        // The two that need the genesis have an even seed.
        4 => Lean::Root,
        8 => Lean::Accord,
        3 => Lean::Grants,
        5 => Lean::Graph,
        7 => Lean::Files,
        9 => Lean::Small,
        _ => Lean::Nothing,
    }
}

/// The test's genesis: Persist's own fixture, with made keys, at an instant of
/// the world (the fixture's standard one reads the wall clock).
pub fn genesis() -> TestCeremonyV2 {
    let t0 = u64::try_from(T0).expect("after 1970");
    ceremony_v2(&CeremonySpec::at(t0 - 10 * 86_400_000))
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn ref32(id: &RowId) -> &[u8; 32] {
    &id.0
}

fn group_kind(name: u64) -> GroupKind {
    if name == 0 {
        GroupKind::Family
    } else {
        GroupKind::Community
    }
}

/// `body` with its member `key` blind: the member leaves it, its digest stands
/// in the map's `simple(59)` array, and its disclosure `[salt, value, key]` is
/// returned to be presented with the statement.
fn blind(
    rng: &mut Rng,
    mut body: Vec<(Value, Value)>,
    key: &str,
    value: Value,
) -> (Value, Vec<u8>) {
    let salt = rng.bytes(16);
    let d = cde::encode(&Value::Array(vec![Value::Bytes(salt), value, t(key)]));
    body.push((
        Value::Simple(59),
        Value::Array(vec![Value::Bytes(digest_of(&d).to_vec())]),
    ));
    body.sort_by_key(|(k, _)| cde::encode(k));
    (Value::Map(body), d)
}

const WORDS: [&str; 12] = [
    "blue", "heron", "lamp", "river", "seven", "plum", "north", "kite", "amber", "stone", "quiet",
    "door",
];

impl World {
    pub fn new(seed: u64) -> World {
        let mut w = World {
            rng: Rng::new(seed),
            n: 0,
            now_ms: T0,
            actors: Vec::new(),
            others: Vec::new(),
            visit: None,
            persons: Vec::new(),
            nodes: Vec::new(),
            rooms: Vec::new(),
            rows: Vec::new(),
            ready: VecDeque::new(),
            later: Vec::new(),
            plans: Vec::new(),
            swept: 0,
            flagged: BTreeSet::new(),
            asked_to_go: Vec::new(),
            given: Vec::new(),
            notices: Vec::new(),
            purges: Vec::new(),
            bound: false,
            seed,
            refusals: 0,
            ended: BTreeMap::new(),
            big: Vec::new(),
            posted: Vec::new(),
            root: Root::default(),
            graph: BTreeMap::new(),
            bundle: begins_with_genesis(seed).then(|| genesis().object_id),
        };
        // Actor 0 is the node both stores belong to.
        let key = CompositeSigningKey::from_seeds(&NODE_SEED, &NODE_SEED);
        let record = w.add_actor(key, &["node"], None).1;
        w.push("the record of the stores' own node", &record);
        // In one world of four it can be bound to an owner, whose rows it then
        // keeps when they are withdrawn.
        if seed % 4 == 1 {
            w.nodes.push(0);
        }
        w
    }

    fn now(&self) -> u64 {
        u64::try_from(self.now_ms).expect("after 1970")
    }

    /// An instant a little before now.
    fn lately(&mut self) -> u64 {
        self.now() - self.rng.below(60_000)
    }

    /// The next step.
    /// `much` in one of ten worlds of grants, where each member hands its key on
    /// to every device of its own; else `other`.
    fn hands_on(&self, other: u64, much: u64) -> u64 {
        let on = lean_of(self.seed) == Lean::Grants && self.seed / 10 % 10 == 1;
        if on {
            much
        } else {
            other
        }
    }

    /// The key of a device of the person who wrote the most in the first `steps`
    /// steps of the world of `seed`; also one that was taken off the list.
    pub fn a_device(seed: u64, steps: u64) -> Option<String> {
        let mut w = World::new(seed);
        for _ in 0..steps {
            w.next();
        }
        let rows = w.others.iter().flat_map(|l| &l.rows).chain(&w.rows);
        let mut wrote: BTreeMap<usize, u64> = BTreeMap::new();
        for r in rows {
            *wrote.entry(r.author).or_default() += 1;
        }
        let devices = w.actors.iter().filter(|a| !a.node);
        let of = |a: &Actor| a.of.map(|p| wrote.get(&p).copied().unwrap_or(0));
        let most = devices.filter(|a| a.of.is_some()).max_by_key(|a| of(a));
        most.map(|a| a.pen.iss.clone())
    }

    /// How many acts of the kind that `headers:<basis>` names the world of `seed`
    /// plans in its first `steps` steps.
    #[cfg(feature = "ceg")]
    pub fn purges_of(seed: u64, steps: u64, lose: &str) -> usize {
        let basis = lose.trim_start_matches("headers:");
        let notice = format!("a takedown notice ({basis})");
        let mut w = World::new(seed);
        let steps = (0..steps).map(|_| w.next().what);
        steps
            .filter(|what| match basis {
                "withdrawal_descent" => what.contains("withdrawn"),
                "steward_purge" => what == "carry out a steward purge",
                "community_standards" => what == "the members remove a reported row",
                _ => what.ends_with(&notice),
            })
            .count()
    }

    pub fn next(&mut self) -> Step {
        self.tick();
        let (what, op) = self.pick();
        let s = Step {
            n: self.n,
            now_ms: self.now_ms,
            what,
            op,
        };
        self.n += 1;
        s
    }

    /// The clock moves on; sometimes it stands, jumps days or goes back.
    fn tick(&mut self) {
        // In one world of 16 the clock stands most of the time.
        if self.seed % 16 == 7 && self.rng.chance(90) {
            return;
        }
        self.now_ms += match self.rng.below(100) {
            0..=9 => 0,
            10 => -i64::try_from(self.rng.below(60_000)).expect("small"),
            11 => 86_400_000 * i64::try_from(1 + self.rng.below(12)).expect("small"),
            _ => i64::try_from(self.rng.below(20_000)).expect("small"),
        };
    }

    fn pick(&mut self) -> (String, Op) {
        let due = self.n;
        if let Some(i) = self.plans.iter().position(|p| p.0 <= due) {
            let (_, days, what, op) = self.plans.remove(i);
            self.now_ms += days * 86_400_000;
            return (what.into(), op);
        }
        if let Some(i) = self.later.iter().position(|(d, _)| *d <= due) {
            let (_, m) = self.later.remove(i);
            return self.offer(m, "late: ");
        }
        if self.n == 8 {
            return ("mark".into(), Op::Mark);
        }
        let lean = lean_of(self.seed);
        if cfg!(feature = "cirisgraph") && lean == Lean::Graph && self.rng.chance(40) {
            return self.of_graph();
        }
        if !self.persons.is_empty() && lean == Lean::Small && self.rng.chance(30) {
            return self.of_small();
        }
        match self.rng.below(1000) {
            0..=39 if !self.given.is_empty() => return self.again(),
            40..=99 if !self.persons.is_empty() => return self.refused(),
            // Dear: it reads every withdrawal held. A close has one in it too.
            100 if self.rng.chance(35) => {
                return ("the withdrawal sweep".into(), Op::WithdrawalSweep)
            }
            101..=103 if self.notices.len() > self.swept || self.rng.chance(10) => {
                self.swept = self.notices.len();
                return ("the takedown sweep".into(), Op::TakedownSweep);
            }
            104..=106 if !self.purges.is_empty() => {
                let (id, sel) = self.rng.of(&self.purges).clone();
                return ("carry out a steward purge".into(), Op::Purge(id, sel));
            }
            107 | 108 if !self.notices.is_empty() => {
                let id = *self.rng.of(&self.notices);
                return if self.rng.chance(15) {
                    ("carry out a takedown".into(), Op::Takedown(id))
                } else {
                    ("finalize a takedown".into(), Op::Finalize(id))
                };
            }
            117..=126 => return ("mark".into(), Op::Mark),
            128..=145 if cfg!(feature = "cirisgraph") => return self.of_graph(),
            146..=152 if !self.persons.is_empty() => return self.of_small(),
            127 if self.rng.chance(30) => return ("close and open".into(), Op::Reopen),
            127 if self.rng.chance(40) => return ("kill and open".into(), Op::Kill),
            // A new process: it is what shows what is on the disk.
            153 => return ("kill and open".into(), Op::Kill),
            154 => return ("close and open".into(), Op::Reopen),
            _ => {}
        }
        loop {
            if let Some(m) = self.ready.pop_front() {
                // One in ten is kept back, so a row that names it comes first.
                if self.rng.chance(10) {
                    let d = self.n + 1 + self.rng.below(80);
                    self.later.push((d, m));
                    continue;
                }
                return self.offer(m, "");
            }
            self.make();
        }
    }

    fn offer(&mut self, m: Made, how: &str) -> (String, Op) {
        if let Some(op) = m.op {
            return (format!("{how}{}", m.what), op);
        }
        let offered = self
            .rng
            .chance(10)
            .then(|| RowId::of_statement(&m.bytes).map(|r| r.0))
            .flatten();
        // Where a row is withdrawn, more often the door that erases it.
        let door = if m.what == BIG_FILE_WITHDRAWN && self.rng.chance(80) {
            // Its bytes are cut by a step of their own.
            Door::Ask
        } else if m.what.contains("withdrawn") && self.rng.chance(50) {
            Door::Engine
        } else {
            self.door()
        };
        self.given.push(m.bytes.clone());
        (
            format!("{how}{}", m.what),
            Op::Admit {
                bytes: m.bytes,
                offered,
                door,
            },
        )
    }

    fn door(&mut self) -> Door {
        match self.rng.below(10) {
            0..=3 => Door::Ask,
            4..=6 => Door::Put,
            7 | 8 => Door::Peer,
            // Dear: it re-grants, cuts and adopts after each admission.
            _ => Door::Engine,
        }
    }

    // ------------------------------------------------ again, and refusals

    fn again(&mut self) -> (String, Op) {
        if !self.big.is_empty() && self.rng.chance(20) {
            return self.bytes_again();
        }
        // Half of the time one of the last ones.
        let len = self.given.len() as u64;
        let i = if self.rng.chance(50) {
            len - 1 - self.rng.below(len.min(20))
        } else {
            self.rng.below(len)
        };
        let bytes = self.given[usize::try_from(i).expect("index")].clone();
        let door = self.door();
        // A later copy with receipts in its unsigned header: the store merges
        // them into the bytes it holds.
        if self.rng.chance(30) {
            let receipts: Vec<Vec<u8>> =
                (0..1 + self.rng.below(2)).map(|_| self.receipt()).collect();
            if let Some(b) = with_receipts(&bytes, &receipts) {
                return (
                    "again, with receipts".into(),
                    Op::Admit {
                        bytes: b,
                        offered: None,
                        door,
                    },
                );
            }
        }
        (
            "again".into(),
            Op::Admit {
                bytes,
                offered: None,
                door,
            },
        )
    }

    /// Bytes in the form of a receipt. No service signed it: the store keeps
    /// receipts without judging them.
    fn receipt(&mut self) -> Vec<u8> {
        let proof = self.rng.bytes(8);
        let sig = self.rng.bytes(16);
        cde::encode(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(vec![0xa0]),
                Value::Map(vec![(
                    Value::int(396),
                    Value::Map(vec![(
                        Value::int(-1),
                        Value::Array(vec![Value::Bytes(proof)]),
                    )]),
                )]),
                Value::Null,
                Value::Bytes(sig),
            ])),
        ))
    }

    fn refused(&mut self) -> (String, Op) {
        let door = self.door();
        let who = *self.rng.of(&self.persons);
        let mut offered = None;
        let (what, bytes): (&str, Vec<u8>) = match self.rng.below(9) {
            0 => {
                let mut b = self.plain(who, None, 0);
                let i = b.len() - 1 - usize::try_from(self.rng.below(60)).expect("small");
                b[i] ^= 1 << self.rng.below(8);
                ("a broken Ed25519 signature", b)
            }
            1 => {
                let mut b = self.plain(who, None, 0);
                let i = b.len() - 200 - usize::try_from(self.rng.below(2_000)).expect("small");
                b[i] ^= 1 << self.rng.below(8);
                ("a broken ML-DSA signature", b)
            }
            2 => {
                let d = self.plain_draft(who, Some("nosuch:family"), 0);
                ("an unregistered family", self.sign(who, &d))
            }
            3 => (
                "a payload of another family",
                self.plain(who, Some("key:record"), 0),
            ),
            4 => {
                // Around the edge of the 300 s a clock may be ahead.
                let ahead = *self
                    .rng
                    .of(&[300_000, 300_001, 299_999, 301_000, 86_400_000]);
                ("a time ahead", self.plain(who, None, ahead))
            }
            5 => {
                offered = Some(self.rng.array());
                ("a wrong offered id", self.plain(who, None, 0))
            }
            6 => {
                let k = usize::try_from(1 + self.rng.below(400)).expect("small");
                let b = self.rng.bytes(k);
                ("bytes in no form", b)
            }
            7 => {
                let mut b = self.plain(who, None, 0);
                let k = usize::try_from(self.rng.below(b.len() as u64)).expect("small");
                b.truncate(k);
                ("a cut statement", b)
            }
            _ => {
                let other = *self.rng.of(&self.persons);
                let d = self.plain_draft(who, None, 0);
                ("signed with a key that is not the named one", {
                    let a = usize::from(other == who && self.persons.len() > 1);
                    let other = self.persons[(self
                        .persons
                        .iter()
                        .position(|p| *p == other)
                        .expect("held")
                        + a)
                        % self.persons.len()];
                    self.sign(other, &d)
                })
            }
        };
        (
            format!("to refuse: {what}"),
            Op::Admit {
                bytes,
                offered,
                door,
            },
        )
    }

    /// A good row of `who` alone: a consent, or the same members under
    /// another family.
    fn plain_draft(&mut self, who: usize, family: Option<&str>, ahead_ms: u64) -> Draft {
        let pen = self.actors[who].pen.clone();
        let n = self.rng.below(1 << 40);
        let at = self.now() + ahead_ms;
        if let Some(f) = family {
            let m = Value::Map(vec![
                (t("a"), Value::Uint(n)),
                (t("asserted_at"), Value::Uint(at)),
            ]);
            return draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", f, &m).expect("draft");
        }
        let body = Value::Map(vec![(t("n"), Value::Uint(n))]);
        consent_row(
            &pen,
            &ConsentStatement {
                dimension: "consent:state:granted:v1",
                subject: &pen.iss,
                consent_scope: Some("capacity"),
                for_key: None,
                body: Some(&body),
                scope: ClaimScope::SelfCollective,
                valid_until_ms: None,
                replaces: None,
                head: None,
                voice: None,
                prev: None,
                cites: &[],
                asserted_at_ms: at,
            },
        )
        .expect("consent")
    }

    fn plain(&mut self, who: usize, family: Option<&str>, ahead_ms: u64) -> Vec<u8> {
        let d = self.plain_draft(who, family, ahead_ms);
        self.sign(who, &d)
    }

    // --------------------------------------------------- making statements

    fn sign(&self, who: usize, d: &Draft) -> Vec<u8> {
        d.assemble(self.actors[who].key.sign(&d.sig_structure).expect("sign"))
    }

    fn push(&mut self, what: impl Into<String>, bytes: &[u8]) {
        self.ready.push_back(Made {
            what: what.into(),
            bytes: bytes.to_vec(),
            op: None,
        });
    }

    /// Give `who`'s further voice on a row's statement.
    fn voice(&mut self, what: &str, statement: &[u8], signer: usize, pen: &Pen) {
        let d = further_voice(statement, pen).expect("further voice");
        let b = self.sign(signer, &d);
        self.push(what, &b);
    }

    fn row(
        &mut self,
        statement: &[u8],
        dimension: &'static str,
        kind: Kind,
        author: usize,
        room: Option<usize>,
    ) -> usize {
        self.rows.push(Row {
            id: RowId::of_statement(statement).expect("row id"),
            statement: statement.to_vec(),
            dimension,
            kind,
            author,
            room,
            sha: None,
        });
        self.rows.len() - 1
    }

    /// Who signs for a person now and then: the person, or a device of theirs.
    fn hand(&mut self, person: usize) -> (usize, Pen) {
        let a = &self.actors[person];
        if !a.devices.is_empty() && self.rng.chance(20) {
            let d = *self.rng.of(&a.devices);
            let pen = Pen {
                kid: self.actors[d].pen.kid,
                iss: a.pen.iss.clone(),
            };
            return (d, pen);
        }
        (person, a.pen.clone())
    }

    fn actor(&mut self, types: &[&str], of: Option<usize>) -> (usize, Vec<u8>) {
        let key = CompositeSigningKey::from_seeds(&self.rng.array(), &self.rng.array());
        self.add_actor(key, types, of)
    }

    fn add_actor(
        &mut self,
        key: CompositeSigningKey,
        types: &[&str],
        of: Option<usize>,
    ) -> (usize, Vec<u8>) {
        let kid = thumbprint(key.public_key());
        let pen = Pen {
            kid,
            iss: identity_ref(&kid),
        };
        let issuer = of.map(|p| self.actors[p].pen.iss.clone());
        let at = self.lately();
        let d = key_record(&KeyRecord {
            key: key.public_key(),
            identity_types: types,
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: issuer.as_deref(),
        })
        .expect("key record");
        let st = d.assemble(key.sign(&d.sig_structure).expect("sign"));
        let record = RowId::of_statement(&st).expect("row id");
        self.actors.push(Actor {
            key,
            pen,
            record,
            of,
            list_head: record,
            cites: vec![record.0],
            node: types == ["node"],
            devices: Vec::new(),
        });
        (self.actors.len() - 1, st)
    }

    /// Change places with the neighbourhood at `i` of the others.
    fn go(&mut self, i: usize) {
        let l = &mut self.others[i];
        std::mem::swap(&mut l.persons, &mut self.persons);
        std::mem::swap(&mut l.nodes, &mut self.nodes);
        std::mem::swap(&mut l.rooms, &mut self.rooms);
        std::mem::swap(&mut l.rows, &mut self.rows);
    }

    fn wander(&mut self) {
        match self.visit {
            Some(0) => self.visit = None,
            Some(k) => {
                self.visit = Some(k - 1);
                return;
            }
            None if self.rows.len() < LAND_ROWS => {
                if !self.others.is_empty() && self.rng.chance(1) {
                    let i = self.rng.usize(self.others.len());
                    self.go(i);
                    self.visit = Some(5 + self.rng.below(15));
                }
                return;
            }
            None => {}
        }
        // On to the newest one if it is not full, else to a new one.
        let open = self.others.iter().position(|l| l.rows.len() < LAND_ROWS);
        if let Some(i) = open {
            return self.go(i);
        }
        let mut guests = self.persons.clone();
        self.rng.shuffle(&mut guests);
        guests.truncate(1);
        self.others.push(Land::default());
        self.go(self.others.len() - 1);
        self.persons = guests;
    }

    fn make(&mut self) {
        self.wander();
        if self.persons.len() < 3 {
            return self.make_person();
        }
        if self.rooms.is_empty() {
            return if self.rng.chance(30) {
                self.make_private_room()
            } else {
                self.make_room()
            };
        }
        if self.rng.chance(40) {
            match lean_of(self.seed) {
                Lean::Root => return self.make_of_root(false),
                Lean::Accord => return self.make_of_root(true),
                // A key is handed on to a device, so there have to be some.
                Lean::Grants if self.rng.chance(self.hands_on(20, 45)) => {
                    return self.make_device()
                }
                Lean::Grants if self.rng.chance(50) => return self.make_key_grants(),
                Lean::Grants => return self.make_mls(),
                Lean::Files if self.rng.chance(40) => return self.make_file(),
                Lean::Files => return self.make_big_file(),
                Lean::Graph | Lean::Small | Lean::Nothing => {}
            }
        }
        match self.rng.below(100) {
            0..=2 => self.make_person(),
            3 if self.rng.chance(50) => self.make_room_device(),
            3..=5 => self.make_device(),
            6 | 7 => self.make_node(),
            // A reading of a room looks at the roster rows of EVERY room held
            // (`find_room`), so rooms are few.
            8 if self.rng.chance(50) => self.make_private_room(),
            8 => self.make_room(),
            9..=14 => self.make_invitation(),
            15..=17 => self.make_leaving(),
            18..=20 => self.make_takedown(),
            21 => self.make_flag(),
            22..=44 => self.make_content(),
            45..=47 => self.make_key_grants(),
            48..=51 => self.make_mls(),
            52..=55 => self.make_file(),
            56..=59 => self.make_big_file(),
            60..=63 => self.make_edit(),
            64..=74 => self.make_withdrawal(),
            75 | 76 if self.bundle.is_some() && self.rng.chance(50) => self.make_of_root(false),
            75 | 76 => self.make_own_claim(),
            77..=79 => self.make_grant(),
            80 | 81 => self.make_consent(),
            82 | 83 if self.bundle.is_some() => self.make_of_root(false),
            82 | 83 => self.make_own_claim(),
            84..=86 => self.make_duty(),
            87..=89 if self.bundle.is_some() && self.rng.chance(50) => self.make_purge(),
            87..=89 => self.make_takedown(),
            90..=92 => self.make_flag(),
            93 | 94 => self.make_window(),
            95 => self.make_eviction(),
            96 if self.rng.chance(50) => self.make_newer_record(),
            96 => self.make_refusal(),
            97 => self.make_revocation(),
            98 => self.make_dissolution(),
            99 if self.rng.chance(50) => self.make_newer_record(),
            _ => self.make_stray(),
        }
    }

    fn make_person(&mut self) {
        let types: &[&str] = if self.rng.chance(85) {
            &["user"]
        } else {
            &["agent"]
        };
        let (i, st) = self.actor(types, None);
        self.persons.push(i);
        self.row(&st, "key:record:v1", Kind::Other, i, None);
        self.push(format!("a new person ({})", types[0]), &st);
    }

    fn make_device(&mut self) {
        let p = *self.rng.of(&self.persons);
        let (d, record) = self.actor(&["user"], Some(p));
        self.row(&record, "key:record:v1", Kind::Other, d, None);
        self.push("a device's key record", &record);
        let (hand, pen) = (p, self.actors[p].pen.clone());
        let (dev, dev_rec) = (self.actors[d].pen.clone(), self.actors[d].record);
        let head = self.actors[p].list_head;
        let at = self.lately();
        let dr = occurrence(
            &pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &pen.iss,
                occurrence_key_id: &dev.iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: ref32(&head),
                further_heads: &[],
                cites: &[dev_rec.0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("occurrence");
        let st = self.sign(hand, &dr);
        self.row(&st, "identity:occurrence:v1", Kind::Counted, p, None);
        self.push("a person adds a device", &st);
        self.voice("the device's voice on its add", &st, d, &dev);
        // A list of two keys or more wants a second voice.
        if let Some(o) = self.actors[p].devices.first().copied() {
            let as_person = Pen {
                kid: self.actors[o].pen.kid,
                iss: pen.iss.clone(),
            };
            self.voice("another device's voice on an add", &st, o, &as_person);
        }
        let id = RowId::of_statement(&st).expect("row id");
        let a = &mut self.actors[p];
        a.devices.push(d);
        a.list_head = id;
        a.cites.push(id.0);
        a.cites.push(dev_rec.0);
    }

    fn make_node(&mut self) {
        let n = if self.nodes.contains(&0) && !self.bound {
            self.bound = true;
            0
        } else {
            let (n, record) = self.actor(&["node"], None);
            self.nodes.push(n);
            self.row(&record, "key:record:v1", Kind::Other, n, None);
            self.push("a node's key record", &record);
            n
        };
        let owner = *self.rng.of(&self.persons);
        let pen = self.actors[owner].pen.clone();
        let node = self.actors[n].pen.clone();
        // An addressed row is taken by its recipient alone (`refuse_not_recipient`
        // at the doors `Put` and `Engine`): most are for the node of the test.
        let contact = if self.rng.chance(70) {
            node_ref()
        } else {
            self.actors[*self.rng.of(&self.persons)].pen.iss.clone()
        };
        let to = Addressed {
            contact: &contact,
            contact_code: None,
        };
        let addressed = self.rng.chance(40) && contact != pen.iss;
        let at = if !addressed && self.rng.chance(50) {
            BindingScope::Federation
        } else {
            BindingScope::SelfScope
        };
        let when = self.lately();
        let d = owner_binding_for(
            &pen,
            &node.iss,
            &["infra:serve".to_owned(), "infra:relay".to_owned()],
            &at,
            addressed.then_some(&to),
            when,
        )
        .expect("owner binding");
        let st = self.sign(owner, &d);
        self.row(&st, "ownership:v1", Kind::Claim, owner, None);
        self.push("an owner binds a node", &st);
        self.voice("the node's voice on its binding", &st, n, &node);
        // The node's own route.
        let head = self.actors[n].list_head;
        let d = occurrence(
            &node,
            &Occurrence {
                kind: OccurrenceKind::SelfRoute,
                identity_key_id: &node.iss,
                occurrence_key_id: &node.iss,
                device_class: "server",
                asserted_at_ms: when,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: ref32(&head),
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: addressed.then_some(contact.as_str()),
                at,
            },
        );
        if let Ok(d) = d {
            let st = self.sign(n, &d);
            self.push("a node's own route", &st);
        }
    }

    fn some_persons(&mut self, most: u64) -> Vec<usize> {
        let mut all = self.persons.clone();
        self.rng.shuffle(&mut all);
        all.truncate(usize::try_from(1 + self.rng.below(most)).expect("small"));
        all
    }

    fn make_room(&mut self) {
        let kind = group_kind(self.rng.below(4));
        let who = self.some_persons(4);
        let founders: Vec<Founder> = who
            .iter()
            .map(|i| Founder {
                key: self.actors[*i].pen.iss.clone(),
                role: None,
            })
            .collect();
        let first = founders[0].key.clone();
        let holder = [first.as_str()];
        let duties: Vec<(&str, &[&str])> = vec![
            ("moderate", &holder),
            ("review", &holder),
            ("takedown", &holder),
        ];
        let pen = self.actors[who[0]].pen.clone();
        let name = format!("{}-{}", self.rng.of(&WORDS), self.rng.below(1000));
        let at = self.lately();
        let nonce = self.rng.array();
        let protocol = *self.rng.of(&["majority", "unanimous"]);
        let f = found_room(
            &pen,
            &Founding {
                kind,
                name: &name,
                founders: &founders,
                duty_holders: if kind == GroupKind::Community {
                    &duties
                } else {
                    &[]
                },
                consensus_protocol: protocol,
                founded_at_ms: at,
                nonce: &nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("a room is founded");
        let st = self.sign(who[0], &f.draft);
        let id = RowId::of_statement(&st).expect("row id");
        self.push(format!("a {kind:?} is founded by {}", who.len()), &st);
        for i in &who[1..] {
            let pen = self.actors[*i].pen.clone();
            self.voice("a founder's voice", &st, *i, &pen);
        }
        self.rooms.push(Room {
            kind,
            private: false,
            epoch: 0,
            packages: Vec::new(),
            commits: Vec::new(),
            changes: 0,
            changed: self.n,
            vouches: Vec::new(),
            unfollowed: Vec::new(),
            group: f.group,
            head: id,
            before: id,
            other: None,
            founding: st.clone(),
            members: who.clone(),
            content: Vec::new(),
        });
        let r = self.rooms.len() - 1;
        self.row(&st, "group:roster:v1", Kind::Other, who[0], Some(r));
    }

    /// A room: half of the time one of the newest three.
    fn a_room(&mut self) -> usize {
        let len = self.rooms.len() as u64;
        let i = if self.rng.chance(50) {
            len - 1 - self.rng.below(len.min(3))
        } else {
            self.rng.below(len)
        };
        usize::try_from(i).expect("index")
    }

    /// What the next roster change of the room is counted over: its head and
    /// its second head, if it has one. One in eight is counted over the row
    /// before the head, as by somebody who has not heard of the newest change;
    /// the room has two heads then.
    fn counted_over(&mut self, r: usize) -> (RowId, Vec<[u8; 32]>) {
        let room = &self.rooms[r];
        let (head, before, other) = (room.head, room.before, room.other);
        if other.is_none() && before != head && self.rng.chance(12) {
            return (before, Vec::new());
        }
        (head, other.iter().map(|o| *ref32(o)).collect())
    }

    /// The room after a roster change that was counted over `over`.
    fn new_head(&mut self, r: usize, st: &[u8], over: RowId) {
        self.rooms[r].changes += 1;
        self.rooms[r].changed = self.n;
        let room = &mut self.rooms[r];
        let id = RowId::of_statement(st).expect("row id");
        room.other = (over != room.head).then_some(room.head);
        room.before = over;
        room.head = id;
    }

    fn a_member(&mut self, room: usize) -> usize {
        // Now and then somebody who is not in the room.
        if self.rng.chance(6) || self.rooms[room].members.is_empty() {
            return *self.rng.of(&self.persons);
        }
        *self.rng.of(&self.rooms[room].members)
    }

    /// The other voices a counted row of the room wants (some may be missing).
    fn count(&mut self, room: usize, st: &[u8], first: usize, but: Option<usize>) {
        for m in self.rooms[room].members.clone() {
            if m == first || Some(m) == but || self.rng.chance(12) {
                continue;
            }
            let (hand, pen) = self.hand(m);
            self.voice("a member's voice on a counted row", st, hand, &pen);
        }
    }

    fn make_invitation(&mut self) {
        let r = self.a_room();
        let by = self.a_member(r);
        let who = *self.rng.of(&self.persons);
        if who == by {
            return;
        }
        let who = if self.rooms[r].private {
            self.room_key(r, who)
        } else {
            who
        };
        let (kind, group) = (self.rooms[r].kind, self.rooms[r].group.clone());
        let (head, further) = self.counted_over(r);
        let voice = self.voice_head(r, by);
        let invited = self.voice_head(r, who);
        let at = self.lately();
        let (hand, pen) = self.hand(by);
        let invitee = self.actors[who].pen.iss.clone();
        let d = propose_member(
            &pen,
            &invitee,
            &Proposal {
                kind,
                group: &group,
                head: ref32(&head),
                role: None,
                asserted_at_ms: at,
                expires_at_ms: at + 86_400_000 * (1 + self.rng.below(20)),
                voice: said(&voice),
                voice_entries: VoiceEntries::NoneCited,
            },
        )
        .expect("proposal");
        let prop = self.sign(hand, &d);
        self.row(&prop, "membership:proposal:v1", Kind::Claim, by, Some(r));
        self.push("a member is proposed", &prop);
        let prop_id = RowId::of_statement(&prop).expect("row id");
        let (hand, pen) = self.hand(who);
        let at = self.now();
        if self.rng.chance(15) {
            let d = decline_invitation(&pen, kind, &group, &prop_id.0, &said(&invited), at)
                .expect("decline");
            let st = self.sign(hand, &d);
            return self.push("an invitation is declined", &st);
        }
        let d = accept_invitation(&pen, kind, &group, &prop_id.0, None, &said(&invited), at)
            .expect("acceptance");
        let acc = self.sign(hand, &d);
        self.row(&acc, "membership:acceptance:v1", Kind::Claim, who, Some(r));
        self.push("an invitation is accepted", &acc);
        let acc_id = RowId::of_statement(&acc).expect("row id");
        let (hand, pen) = self.hand(by);
        let d = counted_widening(
            &pen,
            &Change {
                kind,
                group: &group,
                member: &invitee,
                head: ref32(&head),
                further_heads: &further,
                effective_at_ms: at,
                asserted_at_ms: at,
                voice: said(&voice),
                voice_entries: VoiceEntries::NoneCited,
            },
            &acc_id.0,
            None,
            at,
        )
        .expect("widening");
        let st = self.sign(hand, &d);
        self.row(&st, "membership:widening:v1", Kind::Counted, by, Some(r));
        self.push("a member is seated", &st);
        self.count(r, &st, by, None);
        self.new_head(r, &st, head);
        let room = &mut self.rooms[r];
        if !room.members.contains(&who) && room.members.len() < 8 {
            room.members.push(who);
        }
    }

    fn make_leaving(&mut self) {
        let r = self.a_room();
        if self.rooms[r].members.len() < 2 {
            return;
        }
        let who = *self.rng.of(&self.rooms[r].members);
        let (kind, group) = (self.rooms[r].kind, self.rooms[r].group.clone());
        let (head, further) = self.counted_over(r);
        let at = self.now();
        let st = if self.rng.chance(50) {
            let pen = self.actors[who].pen.clone();
            let voice = self.actors[who].list_head;
            let refs = if self.rooms[r].private {
                ResignRefs::PrivateRoom {
                    head: ref32(&head),
                    voice: ref32(&voice),
                    trusted_through: &[],
                }
            } else {
                ResignRefs::PublicRoom {
                    head: ref32(&head),
                    voice: ref32(&voice),
                    voice_cites: &[],
                    trusted_through: &[],
                }
            };
            let d = resign(&pen, kind, &group, &refs, None, at).expect("resignation");
            let st = self.sign(who, &d);
            self.push("a member leaves", &st);
            st
        } else {
            let others: Vec<usize> = self.rooms[r]
                .members
                .iter()
                .copied()
                .filter(|m| *m != who)
                .collect();
            let by = *self.rng.of(&others);
            let (hand, pen) = self.hand(by);
            let voice = self.voice_head(r, by);
            let member = self.actors[who].pen.iss.clone();
            let d = counted_removal(
                &pen,
                &Change {
                    kind,
                    group: &group,
                    member: &member,
                    head: ref32(&head),
                    further_heads: &further,
                    effective_at_ms: at,
                    asserted_at_ms: at,
                    voice: said(&voice),
                    voice_entries: VoiceEntries::NoneCited,
                },
                at,
                &[],
                None,
            )
            .expect("removal");
            let st = self.sign(hand, &d);
            self.row(&st, "membership:removal:v1", Kind::Counted, by, Some(r));
            self.push("a member is removed", &st);
            self.count(r, &st, by, Some(who));
            st
        };
        self.new_head(r, &st, head);
        self.rooms[r].members.retain(|m| *m != who);
    }

    /// The rows a content row names: (previous, answered).
    fn threads(&mut self, r: usize, by: usize) -> (Option<RowId>, Option<RowId>) {
        let prev = self.rooms[r]
            .content
            .iter()
            .rev()
            .find(|i| self.rows[**i].author == by)
            .map(|i| self.rows[*i].id)
            .filter(|_| self.rng.chance(60));
        let answers = if self.rng.chance(40) && !self.rooms[r].content.is_empty() {
            let c = &self.rooms[r].content;
            let back = self.rng.below((c.len() as u64).min(12));
            Some(self.rows[c[c.len() - 1 - usize::try_from(back).expect("small")]].id)
        } else {
            None
        };
        (prev, answers)
    }

    fn words(&mut self) -> String {
        let k = 1 + self.rng.below(8);
        (0..k)
            .map(|_| *self.rng.of(&WORDS))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn make_content(&mut self) {
        let r = self.a_room();
        let by = self.a_member(r);
        let (hand, pen) = self.hand(by);
        let (prev, answers) = self.threads(r, by);
        let at = self.lately();
        let words = self.words();
        let n = self.rng.below(1 << 30);
        let clear = vec![(t("n"), Value::Uint(n))];
        let dimension = *self
            .rng
            .of(&["chat:message:v1", "chat:message:v1", "chat:call:v1"]);
        let (body, disclosure) = if self.rng.chance(70) {
            let (b, d) = blind(&mut self.rng, clear, "text", t(&words));
            (b, Some(d))
        } else {
            (Value::Map(clear), None)
        };
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let voice = self.voice_head(r, by);
        let d = content_row(
            &pen,
            dimension,
            &body,
            &ContentFacts {
                kind,
                group: &group,
                head: ref32(&head),
                prev: prev.as_ref().map(ref32),
                further_prev: &[],
                answers: answers.as_ref().map(ref32),
                voice: said(&voice),
                asserted_at_ms: at,
            },
        )
        .expect("content");
        let bare = self.sign(hand, &d.draft);
        let i = self.row(&bare, dimension, Kind::Content, by, Some(r));
        self.rooms[r].content.push(i);
        let st = match disclosure {
            // Presented with its words or bare: the row id is the same.
            Some(d) if self.rng.chance(80) => {
                with_disclosures(&bare, &[d]).expect("with its words")
            }
            Some(d) => {
                // The words come later, from the author or from somebody else.
                let from = if self.rng.chance(60) {
                    by
                } else {
                    self.a_member(r)
                };
                let own = json!({ "words": hex::encode(d), "of": self.rows[i].id.hex(),
                                  "from": self.actors[from].pen.iss });
                let what = "the words of a row come later";
                let due = self.n + 3 + self.rng.below(30);
                self.later
                    .push((due, files::step(what, Op::Own(own.to_string()))));
                bare
            }
            None => bare,
        };
        self.push(format!("a content row ({dimension})"), &st);
    }

    fn make_file(&mut self) {
        let r = self.a_room();
        let by = self.a_member(r);
        let k = usize::try_from(1 + self.rng.below(600)).expect("small");
        // Some files have the same bytes, so the same address.
        let bytes = if self.rng.chance(20) {
            vec![b'x'; 1 + k % 4]
        } else {
            self.rng.bytes(k)
        };
        let sha: [u8; 32] = Sha256::digest(&bytes).into();
        let address = format!("sha256:{}", hex::encode(sha));
        let address = FileAddress::Digest(&address);
        let (hand, pen) = self.hand(by);
        let i = self.file_statement(
            r,
            by,
            (hand, &pen),
            address,
            bytes.len() as u64,
            Some(&bytes),
        );
        self.rows[i].sha = Some(sha);
    }

    /// Make a public file row and push it; its place in `rows`.
    fn file_statement(
        &mut self,
        r: usize,
        by: usize,
        (hand, pen): (usize, &Pen),
        address: FileAddress<'_>,
        size: u64,
        bytes: Option<&[u8]>,
    ) -> usize {
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let at = self.lately();
        let voice = self.voice_head(r, by);
        let facts = ContentFacts {
            kind,
            group: &group,
            head: ref32(&head),
            prev: None,
            further_prev: &[],
            answers: None,
            voice: said(&voice),
            asserted_at_ms: at,
        };
        let (bare, disclosure) = if voice.is_some() {
            let sealed = self.rng.bytes(60);
            let body = FileBody::Private {
                epoch: self.rooms[r].epoch,
                minter: &pen.iss,
                sealed: &sealed,
            };
            let d = file_row(pen, address, size, bytes, &body, &facts).expect("file row");
            let (d, disclosure) =
                self.reblind(&d.draft, pen, "sealed", Value::Bytes(sealed.clone()));
            (self.sign(hand, &d), disclosure)
        } else {
            // `name` is a blind member: the producer would draw its salt from
            // the system. So the row is drafted with it, and its body made here.
            let name = format!("{}.txt", self.rng.of(&WORDS));
            let body = FileBody::Public {
                format: "text/plain",
                name: &name,
                codec: None,
            };
            let d = file_row(pen, address, size, bytes, &body, &facts).expect("file row");
            let (d, disclosure) = self.reblind(&d.draft, pen, "name", t(&name));
            (self.sign(hand, &d), disclosure)
        };
        let i = self.row(&bare, "file:v1", Kind::File, by, Some(r));
        self.rooms[r].content.push(i);
        let st = with_disclosures(&bare, &[disclosure]).expect("with its words");
        self.push(
            if bytes.is_some() {
                "a small file"
            } else {
                "a file with its bytes apart"
            },
            &st,
        );
        i
    }

    /// `d` with the blind member `key` of its body minted again, with a salt
    /// of the seed.
    fn reblind(&mut self, d: &Draft, pen: &Pen, key: &str, value: Value) -> (Draft, Vec<u8>) {
        let Ok(Value::Map(mut m)) = cde::decode(&d.payload) else {
            panic!("a payload is a map");
        };
        let mut disclosure = Vec::new();
        for (k, v) in &mut m {
            if k.as_text() == Some("body") {
                let Value::Map(body) = v else {
                    panic!("a body is a map");
                };
                let clear: Vec<_> = body
                    .iter()
                    .filter(|(k, _)| *k != Value::Simple(59) && k.as_text() != Some(key))
                    .cloned()
                    .collect();
                let (b, dis) = blind(&mut self.rng, clear, key, value.clone());
                *v = b;
                disclosure = dis;
            }
        }
        let protected = cde::decode(&d.protected).expect("protected");
        let text = |v: Option<&Value>| v.and_then(Value::as_text).expect("text").to_owned();
        let claims = protected.get_int(15).expect("claims");
        let d = draft_row(
            &pen.kid,
            &pen.iss,
            &text(claims.get_int(2)),
            &text(protected.get_int(-70001)),
            &text(protected.get_int(-70002)),
            &Value::Map(m),
        )
        .expect("draft");
        (d, disclosure)
    }

    /// A row of one of `kinds`, more often a new one.
    fn a_row(&mut self, kinds: &[Kind]) -> Option<usize> {
        let len = self.rows.len() as u64;
        for _ in 0..24 {
            let i = if self.rng.chance(60) {
                len - 1 - self.rng.below(len.min(60))
            } else {
                self.rng.below(len)
            };
            let i = usize::try_from(i).expect("index");
            if kinds.contains(&self.rows[i].kind) {
                return Some(i);
            }
        }
        None
    }

    fn make_edit(&mut self) {
        let Some(i) = self.a_row(&[Kind::Content]) else {
            return;
        };
        let (by, r) = (self.rows[i].author, self.rows[i].room.expect("in a room"));
        let (hand, pen) = self.hand(by);
        let n = self.rng.below(1 << 30);
        let words = self.words();
        let (body, _) = blind(
            &mut self.rng,
            vec![(t("n"), Value::Uint(n))],
            "text",
            t(&words),
        );
        let at = self.now();
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let voice = self.voice_head(r, by);
        let d = content_edit(
            &pen,
            self.rows[i].dimension,
            &self.rows[i].statement,
            &body,
            &ContentFacts {
                kind,
                group: &group,
                head: ref32(&head),
                prev: None,
                further_prev: &[],
                answers: None,
                voice: said(&voice),
                asserted_at_ms: at,
            },
        );
        // A row that edits a row that edits is refused by the producer.
        if let Ok(d) = d {
            let st = self.sign(hand, &d.draft);
            self.push("a row is edited", &st);
        }
    }

    fn make_withdrawal(&mut self) {
        // A file is erased whole, so files are withdrawn more often.
        let kinds: &[Kind] = if self.rng.chance(35) {
            &[Kind::File]
        } else {
            &[Kind::Content, Kind::File, Kind::Claim, Kind::Counted]
        };
        if let Some(i) = self.a_row(kinds) {
            self.withdraw(i);
        }
    }

    fn withdraw(&mut self, i: usize) {
        let by = self.rows[i].author;
        let (hand, pen) = self.hand(by);
        let at = self.now();
        let st = self.rows[i].statement.clone();
        match self.rows[i].kind {
            Kind::Content | Kind::File => {
                let room = self.rows[i].room.expect("in a room");
                let head = self.rooms[room].head;
                let voice = self.voice_head(room, by);
                let r = Retraction {
                    target_statement: &st,
                    head: ref32(&head),
                    voice: said(&voice),
                    asserted_at_ms: at,
                };
                let recant = self.rng.chance(15);
                let d = if recant {
                    content_recant(&pen, &r)
                } else {
                    content_withdraw(&pen, &r)
                }
                .expect("withdrawal");
                let w = self.sign(hand, &d);
                self.push(
                    if recant {
                        "a row is recanted"
                    } else if self.big.iter().any(|f| f.row == self.rows[i].id) {
                        BIG_FILE_WITHDRAWN
                    } else {
                        "a content row is withdrawn"
                    },
                    &w,
                );
                self.after_withdrawal(self.rows[i].id);
                // Sometimes the row is offered again after it.
                if self.rng.chance(40) {
                    self.push("a withdrawn row comes again", &st);
                }
            }
            Kind::Claim => {
                let d = claim_withdraw(&pen, &st, None, at).expect("withdrawal");
                let w = self.sign(hand, &d);
                self.push("a claim is withdrawn", &w);
            }
            _ => {
                let d = counted_withdraw(&pen, &st, None, at, &VoiceEntries::NoneCited)
                    .expect("withdrawal");
                let w = self.sign(hand, &d);
                self.push("a counted row is withdrawn", &w);
                if let Some(r) = self.rows[i].room {
                    self.count(r, &w, by, None);
                }
            }
        }
    }

    fn make_grant(&mut self) {
        let owner = *self.rng.of(&self.persons);
        let who = self.rng.usize(self.actors.len());
        if self.actors[who].pen.iss == self.actors[owner].pen.iss {
            return;
        }
        let client = self.actors[who].pen.clone();
        let (hand, pen) = self.hand(owner);
        let at = self.lately();
        let scope: &[&str] = if self.rng.chance(50) {
            &["read"]
        } else {
            &["read", "send"]
        };
        let until = at + 60_000 + self.rng.below(86_400_000 * 9);
        let d = device_grant(
            &pen,
            &DeviceGrant {
                delegate: &client.iss,
                scope,
                purpose: Some("reader"),
                valid_from_ms: None,
                valid_until_ms: until,
                at: BindingScope::SelfScope,
                head: None,
                asserted_at_ms: at,
            },
        )
        .expect("grant");
        let st = self.sign(hand, &d);
        self.row(&st, "self:delegates_to:v1", Kind::Claim, owner, None);
        self.push("a device grant", &st);
        if self.rng.chance(80) {
            self.voice("the client's voice on its grant", &st, who, &client);
        }
    }

    fn make_consent(&mut self) {
        let who = *self.rng.of(&self.persons);
        let pen = self.actors[who].pen.clone();
        let at = self.lately();
        let d = if self.nodes.is_empty() || self.rng.chance(50) {
            consent_row(
                &pen,
                &ConsentStatement {
                    dimension: "consent:state:granted:v1",
                    subject: &pen.iss,
                    consent_scope: Some("capacity"),
                    for_key: None,
                    body: None,
                    scope: ClaimScope::SelfCollective,
                    valid_until_ms: None,
                    replaces: None,
                    head: None,
                    voice: None,
                    prev: None,
                    cites: &[],
                    asserted_at_ms: at,
                },
            )
        } else {
            let peer = self.actors[*self.rng.of(&self.nodes)].pen.iss.clone();
            consent_grant(
                &pen,
                &ReplicationGrant {
                    peer: &peer,
                    classes: &["chat:", "file:"],
                    for_key: None,
                    valid_until_ms: None,
                    scope: ClaimScope::SelfCollective,
                    cites: &[],
                    cohorts: None,
                    asserted_at_ms: at,
                    replaces: None,
                },
            )
        }
        .expect("consent");
        let st = self.sign(who, &d);
        self.row(&st, "consent:v1", Kind::Claim, who, None);
        self.push("a consent", &st);
    }

    /// What somebody says of themselves. A row of these families is erased
    /// whole when it is withdrawn, under a tombstone.
    fn make_own_claim(&mut self) {
        let who = *self.rng.of(&self.persons);
        let pen = self.actors[who].pen.clone();
        let at = self.lately();
        let split = if lean_of(self.seed) == Lean::Small {
            40
        } else {
            6
        };
        if self.rng.chance(split) {
            // Two proofs that differ and are signed for one instant: Persist
            // calls that a contradiction.
            for more in [1_000, 2_000_000] {
                let facts = LocationProofFacts {
                    cell_id: "85283473fffffff",
                    cell_resolution: 5,
                    asserted_at_ms: at,
                    valid_until_ms: Some(at + more),
                    placement: LocationPlacement::Commons,
                };
                let d = location_proof(&pen, &facts).expect("a proof");
                let st = self.sign(who, &d);
                self.row(&st, "claim:v1", Kind::Claim, who, None);
                self.push("a location proof, one of two for one instant", &st);
            }
            return;
        }
        let mut by = who;
        let (what, d) = match self.rng.below(4) {
            0 => {
                let band = *self.rng.of(&["minor", "16_17", "adult"]);
                ("an age band", age_self_declared(&pen, band, at, None))
            }
            1 => {
                let r = self.a_room();
                let group = self.rooms[r].group.clone();
                let session = format!("session-{}", self.rng.below(5));
                let facts = SessionClaimFacts {
                    community_id: &group,
                    session_id: &session,
                    claimed_at_ms: at,
                    valid_until_ms: at + 1 + self.rng.below(80_000_000),
                    replaces: None,
                    voice: said(&None),
                    asserted_at_ms: at,
                };
                ("a session claim", session_claim(&pen, &facts))
            }
            2 if !self.nodes.is_empty() => {
                by = *self.rng.of(&self.nodes);
                let node = self.actors[by].pen.clone();
                let value = Value::Map(vec![(t("n"), Value::Uint(self.rng.below(1 << 20)))]);
                let key = *self.rng.of(&["relay", "store"]);
                let set = ConfigSet {
                    node: &node.iss,
                    key,
                    value: &value,
                    scope: ClaimScope::SelfCollective,
                    head: None,
                    replaces: None,
                    asserted_at_ms: at,
                };
                ("a node's config", config_set(&node, &set))
            }
            _ => {
                let facts = LocationProofFacts {
                    cell_id: "85283473fffffff",
                    cell_resolution: 5,
                    asserted_at_ms: at,
                    valid_until_ms: Some(at + 1 + self.rng.below(900_000_000)),
                    placement: LocationPlacement::Commons,
                };
                ("a location proof", location_proof(&pen, &facts))
            }
        };
        let d = d.unwrap_or_else(|e| panic!("{what}: {e}"));
        let st = self.sign(by, &d);
        self.row(&st, "claim:v1", Kind::Claim, by, None);
        self.push(what, &st);
        // Half of them are taken back soon.
        if self.rng.chance(50) {
            let pen = self.actors[by].pen.clone();
            let d = claim_withdraw(&pen, &st, None, self.now()).expect("withdrawal");
            let w = self.sign(by, &d);
            self.push("a claim is withdrawn", &w);
            if self.rng.chance(50) {
                self.push("a withdrawn row comes again", &st);
            }
        }
    }

    fn make_duty(&mut self) {
        let r = self.a_room();
        if self.rooms[r].kind != GroupKind::Community || self.rooms[r].members.is_empty() {
            return;
        }
        let holder = self.rooms[r].members[0];
        let to = self.a_member(r);
        let (group, head) = (self.rooms[r].group.clone(), self.rooms[r].head);
        let pen = self.actors[holder].pen.clone();
        let delegate = self.actors[to].pen.clone();
        let duty = *self.rng.of(&["moderate", "review", "takedown"]);
        let at = self.lately();
        let d = duty_conferral(
            &pen,
            &DutyConferral {
                delegate: &delegate.iss,
                duty,
                valid_until_ms: None,
                room: &group,
                head: ref32(&head),
                asserted_at_ms: at,
                voice_entries: VoiceEntries::NoneCited,
            },
        )
        .expect("conferral");
        let st = self.sign(holder, &d);
        self.row(&st, "self:delegates_to:v1", Kind::Counted, holder, Some(r));
        self.push("a duty is conferred", &st);
        self.voice("the new holder's voice", &st, to, &delegate);
    }

    /// A row of a community whose roster is young: there the founder's word on it
    /// counts. If a few tries find none, any row.
    fn a_calm_row(&mut self, kinds: &[Kind]) -> Option<usize> {
        for _ in 0..6 {
            let i = self.a_row(kinds)?;
            let room = &self.rooms[self.rows[i].room?];
            if room.kind == GroupKind::Community && room.changes <= 1 {
                return Some(i);
            }
        }
        self.a_row(kinds)
    }

    fn make_takedown(&mut self) {
        if let Some(i) = self.a_calm_row(&[Kind::File]) {
            self.take_down(i);
        }
    }

    fn take_down(&mut self, i: usize) {
        let r = self.rows[i].room.expect("in a room");
        let Some(first) = self.rooms[r].members.first().copied() else {
            return;
        };
        if self.rooms[r].kind != GroupKind::Community && !self.rng.chance(5) {
            return;
        }
        // The founder's notices count while the roster is young.
        let calm = self.rooms[r].changes <= 1;
        if !calm && !self.rng.chance(15) {
            return;
        }
        let by = first;
        let pen = self.actors[by].pen.clone();
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let at = self.now();
        let drawn = *self
            .rng
            .of(&["community_standards", "dmca512", "ncmec_csam"]);
        // A run that spoils the headers of one law has the takedowns of that law.
        let lose = std::env::var("BESIDE_LOSE").unwrap_or_default();
        let law = lose.strip_prefix("headers:").and_then(|law| {
            let known = ["community_standards", "dmca512", "ncmec_csam"];
            known.into_iter().find(|b| *b == law)
        });
        let basis = law.unwrap_or(drawn);
        let row = self.rows[i].id;
        // Mostly the address the row states.
        let sha = self.rows[i].sha.filter(|_| self.rng.chance(95));
        let sha = sha.or_else(|| self.an_address(row)).or(self.rows[i].sha);
        let sha = sha.expect("a file has an address");
        let voice = self.voice_head(r, by);
        let d = takedown_notice(
            &pen,
            &TakedownNotice {
                legal_basis: basis,
                kind,
                group: &group,
                head: ref32(&head),
                content_row: ref32(&row),
                content_sha256: &sha,
                content_holders: &[],
                claimant: &pen.iss,
                jurisdiction: "US",
                good_faith_statement: "made by a test",
                claim_text: "made by a test",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: said(&voice),
                asserted_at_ms: at,
            },
        );
        let Ok(d) = d else { return };
        let st = self.sign(by, &d);
        self.row(&st, "takedown_notice:v1", Kind::Notice, by, Some(r));
        let id = RowId::of_statement(&st).expect("row id");
        self.notices.push(id);
        self.push(format!("a takedown notice ({basis})"), &st);
        let what = match calm {
            true => "carry out a founder's takedown",
            false => "carry out a takedown",
        };
        self.plan(id, Op::Takedown(id), what);
        self.bytes_later(row, 40);
    }

    /// The holders of the genesis take some rows down everywhere.
    fn make_purge(&mut self) {
        let Some(bundle) = self.bundle else { return };
        let mut sel = Vec::new();
        for _ in 0..1 + self.rng.below(6) {
            if let Some(i) = self.a_row(&[Kind::Content, Kind::File, Kind::Claim]) {
                let r = row_record(&self.rows[i].id);
                if !sel.contains(&r) {
                    sel.push(r);
                }
                // The bytes themselves, by their address.
                if let Some(sha) = self.an_address(self.rows[i].id) {
                    let b = blob_record(&sha);
                    if self.rng.chance(60) && !sel.contains(&b) {
                        sel.push(b);
                    }
                    self.bytes_later(self.rows[i].id, 40);
                }
            }
        }
        if !sel.is_empty() {
            let id = self.purge_notice(&bundle, &sel);
            self.plan(id, Op::Purge(id, sel.clone()), "carry out a steward purge");
            self.purges.push((id, sel));
            self.notices.push(id);
        }
    }

    /// The notice of a steward's purge over these records, by its first holder and
    /// mostly a second.
    fn purge_notice(&mut self, bundle: &[u8; 32], sel: &[String]) -> RowId {
        let at = self.now();
        let pen = |seed| Pen {
            kid: kid_of(seed),
            iss: identity_ref_of(seed),
        };
        let holder =
            |d: &Draft, seed| d.assemble(test_key(seed).sign(&d.sig_structure).expect("sign"));
        let d = steward_purge_notice(
            &pen(HOLDER_SEEDS[0]),
            &StewardPurgeNotice {
                lineage: FAMILY_KEY_ID,
                bundle,
                selection: sel,
                selection_counts: None,
                content_holders: &[],
                jurisdiction: "US",
                good_faith_statement: "made by a test",
                claim_text: "made by a test",
                expires_at_ms: None,
                placement: PurgePlacement::Commons,
                asserted_at_ms: at,
            },
        )
        .expect("a purge notice");
        let st = holder(&d, HOLDER_SEEDS[0]);
        let id = RowId::of_statement(&st).expect("row id");
        self.push("a steward purge notice", &st);
        // Two of three count; one alone does not.
        if self.rng.chance(85) {
            let d = further_voice(&st, &pen(HOLDER_SEEDS[1])).expect("voice");
            let st = holder(&d, HOLDER_SEEDS[1]);
            self.push("a second holder's voice on a purge", &st);
        }
        id
    }

    /// The node carries out a notice soon, and now and then finalizes it when
    /// its window has closed.
    fn plan(&mut self, notice: RowId, act: Op, what: &'static str) {
        let soon = self.n + 6 + self.rng.below(20);
        // The others are left to the sweep.
        if self.rng.chance(75) {
            self.plans.push((soon, 0, what, act));
        }
        if self.rng.chance(60) {
            let then = soon + 1 + self.rng.below(20);
            // Most windows are 10 or 30 days long.
            let days = i64::try_from(8 + self.rng.below(28)).expect("small");
            self.plans
                .push((then, days, "finalize a takedown", Op::Finalize(notice)));
        }
    }

    fn make_flag(&mut self) {
        let kinds: &[Kind] = if self.rng.chance(70) {
            &[Kind::File]
        } else {
            &[Kind::Content]
        };
        if let Some(i) = self.a_calm_row(kinds) {
            self.flag(i);
        }
    }

    fn flag(&mut self, i: usize) {
        let r = self.rows[i].room.expect("in a room");
        // The report of one who moderates the room is a decision, and no question
        // to the members: mostly somebody else's.
        let mut by = self.a_member(r);
        if self.rooms[r].members.len() > 1 && self.rng.chance(85) {
            by = *self.rng.of(&self.rooms[r].members[1..]);
        }
        let (hand, pen) = self.hand(by);
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let at = self.now();
        let author = self.actors[self.rows[i].author].pen.iss.clone();
        let item = self.rows[i].id;
        let class = *self.rng.of(&["reported", "infohazard"]);
        // A flag after a flag that was taken back names its end, or does not.
        let after = self.ended.get(&item).cloned().unwrap_or_default();
        let after = if self.rng.chance(70) { after } else { vec![] };
        let voice = self.voice_head(r, by);
        let d = content_class_flag(
            &pen,
            &RoomAct {
                kind,
                group: &group,
                head: ref32(&head),
                voice: said(&voice),
                asserted_at_ms: at,
            },
            &Flag {
                item: ref32(&item),
                author: &author,
                class,
                after: &after,
            },
        );
        let Ok(d) = d else { return };
        let st = self.sign(hand, &d);
        self.row(&st, "content_class:v1", Kind::Other, by, Some(r));
        self.push("a row is flagged", &st);
        // Nobody defends most of them; when the window has closed the node carries
        // the members' removal out.
        let calm = self.rooms[r].changes <= 1 || self.rng.chance(8);
        let first = self.flagged.insert(item);
        if class == "reported"
            && kind == GroupKind::Community
            && first
            && calm
            && self.rng.chance(70)
        {
            let id = RowId::of_statement(&st).expect("row id");
            let soon = self.n + 4 + self.rng.below(12);
            let what = "the members remove a reported row";
            let days = 15 + i64::try_from(self.rng.below(20)).expect("small");
            self.plans
                .push((soon, days, what, Op::Remove(group.clone(), id)));
            if self.rng.chance(50) {
                // Once more: the first can have come too soon, or did it all.
                let later = soon + 1 + self.rng.below(30);
                self.plans
                    .push((later, 8, what, Op::Remove(group.clone(), id)));
            }
            if self.rng.chance(50) {
                let then = soon + 1 + self.rng.below(20);
                let days = i64::try_from(self.rng.below(32)).expect("small");
                self.plans
                    .push((then, days, "finalize a removal", Op::Finalize(id)));
            }
            if self.rng.chance(40) {
                self.bytes_later(item, 40);
            }
            // Three of four stand.
            if self.rng.chance(75) {
                return;
            }
        }
        if self.rng.chance(35) {
            let end = Retraction {
                target_statement: &st,
                head: ref32(&head),
                voice: said(&voice),
                asserted_at_ms: at + 1,
            };
            let Ok(d) = content_withdraw(&pen, &end) else {
                return;
            };
            let w = self.sign(hand, &d);
            self.push("a flag is withdrawn", &w);
            let id = RowId::of_statement(&w).expect("row id");
            let ended = self.ended.entry(item).or_default();
            ended.push(id.0);
            ended.sort_unstable();
            if self.rng.chance(50) {
                self.flag(i);
            }
        }
    }

    fn make_window(&mut self) {
        let Some(i) = self.a_row(&[Kind::Counted]) else {
            return;
        };
        let by = *self.rng.of(&self.persons);
        let pen = self.actors[by].pen.clone();
        let at = self.now();
        let target = self.rows[i].id;
        let d = window_held(
            &pen,
            &WindowAt {
                cohort_scope: "self",
                group: None,
            },
            ref32(&target),
            at,
        );
        let Ok(d) = d else { return };
        let st = self.sign(by, &d);
        self.push("a window row", &st);
    }

    fn make_eviction(&mut self) {
        let with: Vec<usize> = self
            .persons
            .iter()
            .copied()
            .filter(|p| !self.actors[*p].devices.is_empty())
            .collect();
        if with.is_empty() {
            return;
        }
        let p = *self.rng.of(&with);
        let k = self.rng.usize(self.actors[p].devices.len());
        let dev = self.actors[p].devices[k];
        let (pen, head) = (self.actors[p].pen.clone(), self.actors[p].list_head);
        let gone = self.actors[dev].pen.iss.clone();
        let at = self.now();
        let mut cites = self.actors[p].cites.clone();
        cites.truncate(8);
        let d = evict_device(
            &pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &pen.iss,
                occurrence_key_id: &gone,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: ref32(&head),
                further_heads: &[],
                cites: &cites,
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .expect("eviction");
        let st = self.sign(p, &d);
        self.row(
            &st,
            "identity:occurrence_revocation:v1",
            Kind::Counted,
            p,
            None,
        );
        let id = RowId::of_statement(&st).expect("row id");
        self.asked_to_go.push(id);
        self.push("a device is evicted", &st);
        for o in self.actors[p].devices.clone() {
            if o != dev && self.rng.chance(80) {
                let as_person = Pen {
                    kid: self.actors[o].pen.kid,
                    iss: pen.iss.clone(),
                };
                self.voice("a device's voice on an eviction", &st, o, &as_person);
            }
        }
        self.actors[p].devices.remove(k);
        self.actors[p].list_head = RowId::of_statement(&st).expect("row id");
    }

    /// A further record of a key: a renewal by the key itself, or a rotation to
    /// a new key, with the old key's voice.
    fn make_newer_record(&mut self) {
        let who = *self.rng.of(&self.persons);
        let (iss, old) = (self.actors[who].pen.iss.clone(), self.actors[who].record);
        let at = self.now();
        if self.rng.chance(40) {
            let key = self.actors[who].key.public_key().clone();
            let d = self_key_record_payload(&key, &["user"], at, None, None)
                .and_then(|p| key_record_naming(p, &[old.0]))
                .and_then(|p| key_record_statement_draft(&key, &p))
                .expect("renewal");
            let st = self.sign(who, &d);
            self.row(&st, "key:record:v1", Kind::Other, who, None);
            return self.push("a key's record is renewed", &st);
        }
        let new = CompositeSigningKey::from_seeds(&self.rng.array(), &self.rng.array());
        let kid = thumbprint(new.public_key());
        let p = key_record_payload(new.public_key(), &["user"], &iss, at, None, None)
            .and_then(|p| with_member(p, "refs", refs_target(&old.0)))
            .expect("rotation");
        let d = draft_row(&kid, &iss, &identity_ref(&kid), "scores", "key:record", &p)
            .expect("rotation");
        let st = d.assemble(new.sign(&d.sig_structure).expect("sign"));
        self.row(&st, "key:record:v1", Kind::Other, who, None);
        self.push("a key is rotated", &st);
        if self.rng.chance(80) {
            let pen = self.actors[who].pen.clone();
            self.voice("the old key's voice on a rotation", &st, who, &pen);
        }
    }

    /// The stores' own node refuses a peer: from then on its door does not
    /// take that peer's rows. It is lifted again later.
    ///
    /// In one world of eight, and few there: a door with a refusal to read is ten
    /// times as slow at every admission after it.
    fn make_refusal(&mut self) {
        if self.seed % 8 != 3 || self.refusals >= 3 {
            return;
        }
        self.refusals += 1;
        // Its own record may be late: then the refusal waits too.
        let node = self.actors[0].pen.clone();
        let peer = self.rng.usize(self.actors.len());
        if peer == 0 {
            return;
        }
        let peer = self.actors[peer].pen.iss.clone();
        let r = RefusedPeer {
            node: &node.iss,
            peer: &peer,
            head: None,
            asserted_at_ms: self.now(),
        };
        let st = self.sign(0, &refuse_peer(&node, &r).expect("refusal"));
        self.push("the node refuses a peer", &st);
        if self.rng.chance(90) {
            let d = claim_withdraw(&node, &st, None, self.now()).expect("withdrawal");
            let w = self.sign(0, &d);
            let due = self.n + 20 + self.rng.below(100);
            let what = "a refusal is lifted".to_owned();
            self.later.push((
                due,
                Made {
                    what,
                    bytes: w,
                    op: None,
                },
            ));
        }
    }

    fn make_revocation(&mut self) {
        // A device's own key, a node's, or (rarely) a person's.
        let who = 1 + self.rng.usize(self.actors.len() - 1);
        let person = self.actors[who].of.is_none() && !self.actors[who].node;
        if person && self.rng.chance(80) {
            return;
        }
        let pen = self.actors[who].pen.clone();
        let after = self.rng.chance(50).then(|| self.now());
        let at = self.now();
        let record = self.actors[who].record.0;
        let d = revoke_key(
            &pen,
            &KeyRevocation {
                revoked_key: &pen.iss,
                revoked_after_ms: after,
                placement: GrantPlacement::Federation,
                cites: &[record],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .expect("revocation");
        let st = self.sign(who, &d);
        self.row(&st, "key:revocation:v1", Kind::Other, who, None);
        self.push("a key revokes itself", &st);
    }

    fn make_dissolution(&mut self) {
        let r = self.a_room();
        if self.rooms.len() < 4 || self.rooms[r].members.is_empty() {
            return;
        }
        let by = self.rooms[r].members[0];
        let pen = self.actors[by].pen.clone();
        let at = self.now();
        let voice = self.voice_head(r, by);
        let d = dissolve_room(
            &pen,
            &self.rooms[r].founding,
            at,
            at,
            &said(&voice),
            &VoiceEntries::NoneCited,
        );
        let Ok(d) = d else { return };
        let st = self.sign(by, &d);
        self.row(&st, "group:roster:v1", Kind::Counted, by, Some(r));
        self.push("a room is dissolved", &st);
        self.count(r, &st, by, None);
    }

    /// A row of a person nobody has heard of: it waits for its key for good,
    /// or its record comes later.
    fn make_stray(&mut self) {
        let (i, record) = self.actor(&["user"], None);
        let st = self.plain(i, None, 0);
        self.push("a row of a stranger", &st);
        if self.rng.chance(60) {
            self.persons.push(i);
            self.push("the stranger's key record", &record);
        }
    }
}
