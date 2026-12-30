//! What the world has shown so far, and which reads to make about it.

use super::reads::{read, Read};
use super::rng::Rng;
use super::secrets::{VOUCHED, VOUCHED_NOW};
use super::world::root::{PROJECT, VERSIONS};
use super::world::{node_ref, Op, Step};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::index_reads::ATTACHED_ROLE;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::store::{address_of, placement_of};
use ciris_persist::federation::erasable::{digests, split};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, IDENTITY_REF_PREFIX};
use ciris_verify_core::transparency::SignedTreeHead;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

/// A list that keeps the order things came in and holds each once.
pub struct Once<T> {
    pub all: Vec<T>,
    known: BTreeSet<T>,
}

impl<T> Default for Once<T> {
    fn default() -> Self {
        Once {
            all: Vec::new(),
            known: BTreeSet::new(),
        }
    }
}

impl<T: Ord + Clone> Once<T> {
    fn add(&mut self, v: T) {
        if self.known.insert(v.clone()) {
            self.all.push(v);
        }
    }

    /// One of them, more often a late one.
    fn some(&self, rng: &mut Rng) -> Option<&T> {
        if self.all.is_empty() {
            return None;
        }
        let len = self.all.len();
        let i = if rng.chance(50) {
            len - 1 - rng.usize(len.min(40))
        } else {
            rng.usize(len)
        };
        Some(&self.all[i])
    }
}

/// Somebody a grant is about, or by: one of the last few.
fn of_grant<'a>(v: &'a Once<(String, String)>, rng: &mut Rng) -> Option<&'a String> {
    let grants = v.all.iter().rev().filter(|(f, _)| f == "self:delegates_to");
    grants.map(|(_, k)| k).nth(rng.usize(8))
}

/// What one statement touches: the things its admission can change reads of.
pub struct Touch {
    pub a: AdmittedRow,
    pub signer: String,
    pub keys: Vec<String>,
    pub groups: Vec<String>,
    pub address: Option<String>,
    pub recipient: Option<String>,
}

fn texts_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Text(s) if s.starts_with(IDENTITY_REF_PREFIX) || s.starts_with("group-") => {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
        Value::Array(a) => a.iter().for_each(|x| texts_in(x, out)),
        Value::Map(m) => m.iter().for_each(|(_, x)| texts_in(x, out)),
        _ => {}
    }
}

impl Touch {
    pub fn of(bytes: &[u8]) -> Option<Touch> {
        let a = decode_statement(bytes).ok()?;
        let signer = identity_ref(&a.kid);
        let mut named = vec![signer.clone()];
        for k in [&a.iss, &a.sub] {
            texts_in(&Value::Text(k.clone()), &mut named);
        }
        texts_in(&a.payload, &mut named);
        let (groups, keys) = named.into_iter().partition(|s| s.starts_with("group-"));
        Some(Touch {
            signer,
            keys,
            groups,
            address: address_of(&a),
            recipient: placement_of(&a).1,
            a,
        })
    }

    /// Does the statement have to do with one of these?
    pub fn concerns(&self, rows: &BTreeSet<RowId>, texts: &BTreeSet<String>) -> bool {
        rows.contains(&self.a.row_id)
            || rows.contains(&RowId(self.a.statement_id))
            || texts.contains(&self.a.family)
            || texts.contains(&self.a.sub)
            || self
                .keys
                .iter()
                .chain(&self.groups)
                .any(|k| texts.contains(k))
    }
}

/// A vouch for a leaf in a room's MLS group.
struct LeafVouch {
    room: String,
    row: RowId,
    /// The key that signed: it is the leaf's in the reader's tree.
    signer: String,
    until: i64,
}

impl LeafVouch {
    /// Read from a statement as it was offered: the room is in a blind entry.
    fn of(bytes: &[u8], t: &Touch) -> Option<LeafVouch> {
        let (_, words) = split(bytes)?;
        let entry = words.disclosures.first()?;
        let mut rooms = Vec::new();
        texts_in(&cde::decode(entry).ok()?, &mut rooms);
        let until = t.a.payload.get_text("valid_until")?.as_i64()?;
        Some(LeafVouch {
            room: rooms.into_iter().find(|s| s.starts_with("group-"))?,
            row: t.a.row_id,
            signer: t.signer.clone(),
            until,
        })
    }
}

/// Which epoch key: the room, its minter, the epoch.
type Mint = (String, String, u64);

#[derive(Default)]
pub struct Seen {
    rows: Once<RowId>,
    /// Of them, those that add a key to somebody.
    occurrences: Once<RowId>,
    /// Ids that a row names, held or not.
    named: Once<RowId>,
    statements: Once<[u8; 32]>,
    families: Once<String>,
    keys: Once<String>,
    groups: Once<String>,
    /// `(family, address)`.
    addresses: Once<(String, String)>,
    /// `(family, author)` and `(family, sub)`.
    authored: Once<(String, String)>,
    about: Once<(String, String)>,
    /// `(named, role)`.
    roles: Once<(RowId, String)>,
    recipients: Once<String>,
    notices: Once<RowId>,
    shas: Once<RowId>,
    /// The digests of words that a row states.
    digests: Once<RowId>,
    /// Files whose bytes are apart: `(row, an address of its bytes)`.
    files: Once<(RowId, RowId)>,
    streams: Once<String>,
    /// The roots of their signed heads, as hex, and whose file it is.
    heads: Vec<(RowId, String)>,
    /// The stream each chunked file's row names.
    stream_of: BTreeMap<RowId, String>,
    /// Who wrote each file row.
    wrote: BTreeMap<RowId, String>,
    /// Who signed a receipt of custody.
    custodians: Once<(RowId, String)>,
    /// Key grants: the row, to whom, and `(room, minter, epoch)`.
    grants: Once<(RowId, String, Option<Mint>)>,
    /// MLS rows: `(room, family, row)`.
    mls: Once<(String, String, RowId)>,
    /// The leaf vouches that came with the entry that names their room.
    vouches: Vec<LeafVouch>,
    /// The hour of the last step.
    now_ms: i64,
    /// Who wrote them: `(room, author)`.
    mls_by: Once<(String, String)>,
    /// Rows of builds and of file trees.
    builds: Once<RowId>,
    trees: Once<RowId>,
    withdrawn: Once<RowId>,
    /// The accord was invoked.
    accord: bool,
    /// Nodes of the graph and their scopes.
    nodes: Once<(String, String)>,
    /// Nodes that somebody said how to dial, and symbols: record and number.
    dialled: Once<String>,
    symbols: Once<(RowId, u64)>,
    /// Where routes lead, and for whom a blob's key is wrapped: its address and who.
    places: Once<String>,
    wraps: Once<(RowId, String)>,
    marks: Vec<u64>,
}

fn rows_of_sha(address: &str) -> Option<RowId> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(address.strip_prefix("sha256:")?, &mut b).ok()?;
    Some(RowId(b))
}

impl Seen {
    pub fn note(&mut self, s: &Step, t: Option<&Touch>) {
        self.now_ms = s.now_ms;
        match &s.op {
            Op::Mark => self.marks.push(s.n),
            Op::Takedown(n) | Op::Purge(n, _) | Op::Finalize(n) | Op::Remove(_, n) => {
                self.notices.add(*n)
            }
            _ => {}
        }
        if let Some((row, Some(sha))) = s.op.file() {
            self.files.add((row, sha));
            self.shas.add(sha);
        }
        if let Op::Manifest(row, _, head) = &s.op {
            let head: Json = serde_json::from_str(head).expect("a head");
            let sth = serde_json::from_value(head.clone());
            let sth: SignedTreeHead = sth.expect("a signed head");
            self.heads.push((*row, hex::encode(sth.root_hash)));
            let id = head["log_id"]
                .as_str()
                .and_then(|s| s.strip_prefix("stream:"));
            self.streams.add(id.expect("a stream").to_owned());
        }
        let node = |v: &Json, k: &str| {
            let text = |k: &str| v[k].as_str().expect("a text").to_owned();
            (text(k), text("scope"))
        };
        match &s.op {
            Op::Node(n, _) => {
                let n = serde_json::from_str(n).expect("a node");
                self.nodes.add(node(&n, "node_id"));
            }
            Op::Edge(e) => {
                let e = serde_json::from_str(e).expect("an edge");
                self.nodes.add(node(&e, "source_node_id"));
                self.nodes.add(node(&e, "target_node_id"));
            }
            Op::Accord(_) => self.accord = true,
            Op::Dial(h) => {
                let h: Json = serde_json::from_str(h).expect("a dial hint");
                self.dialled.add(h["node"].as_str().expect("a node").into());
            }
            Op::Undial(n) => self.dialled.add(n.clone()),
            Op::Own(o) => {
                let o: Json = serde_json::from_str(o).expect("JSON");
                if let Some(n) = o["route"].as_str() {
                    self.dialled.add(n.to_owned());
                }
                if let Some(to) = o["to"].as_str().filter(|_| o["route"].is_string()) {
                    self.places.add(to.to_owned());
                }
                if let Some(at) = o["wrap"]
                    .as_str()
                    .and_then(|a| rows_of_sha(&format!("sha256:{a}")))
                {
                    let to = o["to"].as_str().expect("a recipient").to_owned();
                    self.wraps.add((at, to));
                }
            }
            Op::Symbol(record, index, ..) => self.symbols.add((*record, *index)),
            _ => {}
        }
        let Some(t) = t else { return };
        let a = &t.a;
        self.rows.add(a.row_id);
        if a.family.starts_with("provenance:build") {
            self.builds.add(a.row_id);
        }
        if a.family.starts_with("provenance:file") {
            self.trees.add(a.row_id);
        }
        if a.family.starts_with("key_grant") {
            let text = |k: &str| Some(a.payload.get_text(k)?.as_text()?.to_owned());
            let epoch = a.payload.get_text("epoch").and_then(Value::as_u64);
            let room = t.groups.first().cloned();
            let mint = room.zip(text("minter")).zip(epoch);
            let mint = mint.map(|((r, m), e)| (r, m, e));
            self.grants.add((a.row_id, a.sub.clone(), mint));
        }
        if a.family == "mls:leaf_vouch" {
            let new = !self.vouches.iter().any(|v| v.row == a.row_id);
            let read = s.op.statement().and_then(|b| LeafVouch::of(b, t));
            self.vouches.extend(read.filter(|_| new));
        } else if a.family.starts_with("mls:") {
            // A Welcome names no room, but the Commit it is for.
            let commit = |m: &&(String, String, RowId)| a.names.iter().any(|n| n.row == m.2);
            let of_commit = self.mls.all.iter().find(commit).map(|m| m.0.clone());
            let room = t.groups.first().cloned().or(of_commit);
            let room = room.unwrap_or_default();
            self.mls_by.add((room.clone(), a.iss.clone()));
            self.mls.add((room, a.family.clone(), a.row_id));
        }
        if a.family.starts_with("identity:occurrence") {
            self.occurrences.add(a.row_id);
        }
        self.statements.add(a.statement_id);
        if a.family.starts_with("file") {
            let by = a.author.clone().unwrap_or_else(|| a.iss.clone());
            self.wrote.insert(a.row_id, by);
            let stream = t.address.clone().filter(|at| !at.starts_with("sha256:"));
            self.stream_of.extend(stream.map(|s| (a.row_id, s)));
        }
        if a.family.starts_with("custody") {
            if let Some(sha) = t.address.as_deref().and_then(rows_of_sha) {
                self.custodians.add((sha, a.iss.clone()));
            }
        }
        for d in digests(&a.payload) {
            self.digests.add(RowId(d));
        }
        self.families.add(a.family.clone());
        t.keys.iter().for_each(|k| self.keys.add(k.clone()));
        t.groups.iter().for_each(|k| self.groups.add(k.clone()));
        if let Some(at) = &t.address {
            self.addresses.add((a.family.clone(), at.clone()));
            if let Some(r) = rows_of_sha(at) {
                self.shas.add(r);
            }
        }
        if let Some(r) = &t.recipient {
            self.recipients.add(r.clone());
        }
        if let Some(w) = &a.author {
            self.authored.add((a.family.clone(), w.clone()));
        }
        self.about.add((a.family.clone(), a.sub.clone()));
        for n in &a.names {
            if a.row_type == "withdraws" && n.role == "target" {
                self.withdrawn.add(n.row);
            }
            self.named.add(n.row);
            self.roles.add((n.row, n.role.clone()));
        }
    }

    fn mark(&self, rng: &mut Rng) -> u64 {
        // The last one, or one long ago (the change log ends somewhere).
        match self.marks.len() {
            0 => 0,
            k if rng.chance(80) => self.marks[k - 1 - rng.usize(k.min(4))],
            k => self.marks[rng.usize(k)],
        }
    }

    /// The reads a step can have changed.
    pub fn touched(&self, rng: &mut Rng, op: &Op, t: Option<&Touch>) -> Vec<Read> {
        let last = self.marks.last().copied().unwrap_or(0);
        let mut out = vec![
            read("generation", &[], &[], &[last]),
            read("changed_since", &[], &[], &[last]),
        ];
        // A notice carried out: the bytes and rows it takes down.
        if let Op::Takedown(n) | Op::Purge(n, _) | Op::Finalize(n) | Op::Remove(_, n) = op {
            out.push(read("purge_execution", &[], &[&n.hex()], &[]));
            out.push(read("steward_purge_counted", &[*n], &[], &[]));
            out.push(read("tombstones_of", &[], &[&n.hex()], &[]));
            out.push(read("purge_executions_since", &[], &[], &[1000]));
            for s in self.shas.all.iter().rev().take(6) {
                out.push(read("withheld_bytes", &[*s], &[], &[]));
            }
            for r in self.rows.all.iter().rev().take(20) {
                out.push(read("withheld_row", &[*r], &[], &[]));
                out.push(read("tombstoned", &[*r], &[], &[]));
                out.push(read(
                    "tombstone_notices",
                    &[],
                    &["attestation", &r.hex()],
                    &[],
                ));
            }
        }
        self.bytes_touched(rng, op, t, &mut out);
        self.root_touched(rng, op, &mut out);
        let Some(t) = t else { return out };
        let a = &t.a;
        let id = a.row_id;
        let (fam, sub) = (a.family.as_str(), a.sub.as_str());
        let mut heads = vec![id];
        heads.extend(a.names.iter().map(|n| n.row));
        out.extend([
            read("statement", &[RowId(a.statement_id)], &[], &[]),
            read("voices", &[id], &[], &[]),
            read("first_held", &[id], &[], &[]),
            read("first_held_each", &[id], &[], &[]),
            read("heads", &heads, &[], &[]),
            read("where_sub", &[], &[sub], &[]),
            read("where_signer", &[], &[&t.signer], &[]),
            read("family", &[], &[fam], &[]),
            read("about", &[], &[fam, sub], &[]),
            read("of_key", &[], &[sub], &[1000]),
            read("open_of_key", &[], &[sub], &[1000]),
            read("load_row", &[id], &[], &[]),
            read("waiting_on", &[id], &[], &[]),
            read("tombstoned", &[id], &[], &[]),
        ]);
        for n in a.names.iter().take(4) {
            out.push(read("naming", &[n.row], &[&n.role], &[]));
            out.push(read("where_naming", &[n.row], &[], &[]));
        }
        if let Some(w) = &a.author {
            out.push(read("authored_in_family", &[], &[fam, w], &[]));
            out.push(read("of_key", &[], &[w], &[1000]));
        }
        if let Some(at) = &t.address {
            out.push(read("at_address", &[], &[fam, at], &[]));
        }
        if let Some(r) = &t.recipient {
            out.push(read("addressed_to", &[], &[r], &[1000]));
        }
        // A row withdrawn: what is left of the row it names.
        if matches!(a.row_type.as_str(), "withdraws" | "recants") {
            for n in a.names.iter().filter(|n| n.role == "target") {
                for name in ["voices", "load_row", "row_stub", "erased_row", "tombstoned"] {
                    out.push(read(name, &[n.row], &[], &[]));
                }
            }
        }
        match fam {
            "key:revocation" => {
                out.push(read("revocations_for", &[], &[sub], &[]));
                out.push(read("key_ends", &[], &[sub], &[]));
            }
            "self:delegates_to" => {
                out.push(read("device_grants_to", &[], &[sub], &[]));
                if let Some(w) = &a.author {
                    out.push(read("device_grants_by", &[], &[w], &[]));
                }
            }
            f if f.starts_with("config:") => {
                out.push(read("refused_peers", &[], &[sub], &[]));
                out.push(read("live_config", &[], &[sub], &[]));
            }
            _ => {}
        }
        // An MLS row: what the group makes of it.
        if let Some((room, _, _)) = self.mls.all.iter().rev().find(|m| m.2 == id) {
            let names: &[&'static str] = match fam {
                f if f.contains("welcome") => &["mls_welcome_counts"],
                f if f.contains("commit") => &["mls_branch_standing", "mls_commit_head"],
                f if f.contains("package") => &["mls_package_servable", "mls_package_spent_by"],
                _ => &[],
            };
            out.extend(names.iter().map(|n| self.of_mls(n, room, Some(id))));
        }
        // Of the costly ones, some.
        let mut costly = vec![
            read("held_reason", &[id], &[], &[]),
            read("row_payload_opened", &[id], &[], &[]),
            read("where_lane", &[], &[sub], &[]),
            read("where_occurrence_key", &[], &[&t.signer], &[]),
            read("where_past", &[id], &[], &[]),
            read("where_over", &[id], &[], &[]),
            read("row_reading", &[id], &[], &[]),
            read("voice_status", &[id], &[], &[]),
            read("voice_readings", &[id], &[], &[]),
            read("placement", &[id], &[], &[]),
            read("person_keys", &[], &[&a.iss], &[]),
            read("person_of_key", &[], &[&t.signer], &[]),
            read("devices", &[], &[&a.iss], &[]),
            read("list_waiting", &[], &[&a.iss], &[]),
            read("lacks", &[id], &[], &[]),
        ];
        for g in &t.groups {
            costly.push(read("room", &[], &[g], &[]));
            costly.push(read("roster_heads", &[], &[g], &[]));
        }
        if let Some(k) = self.keys.some(rng) {
            costly.push(read("may_receive", &[id], &[k], &[]));
            costly.push(read("fetch_disclosures", &[id], &[k], &[]));
            costly.push(read("statement_for_peer", &[id], &[k], &[]));
        }
        rng.shuffle(&mut costly);
        costly.truncate(usize::from(rng.chance(50)));
        out.extend(costly);
        out
    }

    /// The reads of builds, trees, the accord and the graph a step can have
    /// changed.
    fn root_touched(&self, rng: &mut Rng, op: &Op, out: &mut Vec<Read>) {
        let version = VERSIONS[rng.usize(VERSIONS.len())];
        match op {
            Op::BuildBytes(row, _) => {
                out.push(read("build_standing", &[*row], &[], &[]));
                out.push(read("builds_of", &[], &[PROJECT, version], &[]));
            }
            Op::TreeBytes(row, _) => {
                out.push(read("tree_standing", &[*row], &[], &[]));
                out.push(read("trees_of", &[], &[PROJECT, version], &[]));
                out.push(read("tree_cache_bytes", &[], &[], &[]));
            }
            Op::Evict(_) => {
                out.push(read("tree_cache_bytes", &[], &[], &[]));
                let trees: BTreeSet<_> = self.trees.all.iter().collect();
                let bytes = self.files.all.iter().filter(|f| trees.contains(&f.0));
                out.extend(bytes.map(|f| read("blob_len", &[f.1], &[], &[])));
            }
            Op::Accord(_) | Op::Reopen | Op::Kill if self.accord => {
                for name in [
                    "halt_in_force",
                    "halt_latch",
                    "accord_history",
                    "active_halt",
                ] {
                    out.push(read(name, &[], &[], &[]));
                }
                out.push(read("held_rows", &[], &[], &[1000]));
                for r in self.rows.all.iter().rev().take(3) {
                    out.push(read("fold_state", &[*r], &[], &[]));
                    out.push(read("fold_held", &[*r], &[], &[]));
                }
            }
            Op::Dial(_) | Op::Undial(_) => {
                out.push(read("dial_hints", &[], &[], &[]));
                let last = self.dialled.all.iter().rev().take(4);
                out.extend(last.map(|n| read("dial_hints_for", &[], &[n], &[])));
            }
            Op::Own(_) => {
                for name in ["announced_peers", "shut_out", "routes", "hard_cases"] {
                    out.push(read(name, &[], &[], &[]));
                }
                if let Some((at, to)) = self.wraps.all.last() {
                    out.push(read("wrap_of", &[*at], &[to], &[]));
                    out.push(read("wraps_of", &[*at], &[], &[]));
                }
                if let Some(to) = self.places.all.last() {
                    out.push(read("routes_by_place", &[], &[to], &[]));
                }
                for k in self.keys.all.iter().rev().take(2) {
                    out.push(read("may_sign_by_itself", &[], &[k], &[]));
                    out.push(read("removal_asked_of", &[], &[k], &[]));
                }
            }
            Op::Symbol(record, index, ..) => {
                out.push(read("symbol", &[*record], &[], &[*index]));
                out.push(read("symbol", &[*record], &[], &[index + 1]));
            }
            Op::Node(..) | Op::Edge(_) | Op::Forget(..) => {
                for (id, scope) in self.nodes.all.iter().rev().take(6) {
                    out.push(read("graph_node", &[], &[id, scope], &[]));
                    out.push(read("graph_edges", &[], &[id, scope], &[]));
                }
            }
            _ => {}
        }
    }

    /// One of the store's own questions in [`super::small`].
    fn any_small(&self, rng: &mut Rng) -> Option<Read> {
        let alone = |name| Some(read(name, &[], &[], &[]));
        match rng.below(18) {
            16 => {
                let name = *rng.of(&["may_sign_by_itself", "removal_asked_of"]);
                return Some(read(name, &[], &[self.keys.some(rng)?], &[]));
            }
            17 => {
                let (at, to) = self.wraps.some(rng)?;
                return Some(read("wrap_of", &[*at], &[to], &[]));
            }
            0 => return Some(read("dial_hints_for", &[], &[self.dialled.some(rng)?], &[])),
            1 => {
                let (record, index) = self.symbols.some(rng)?;
                return Some(read("symbol", &[*record], &[], &[*index]));
            }
            2 => return alone("store_space"),
            3 => return alone("dial_hints"),
            4 => {
                return alone(rng.of(&[
                    "active_halt",
                    "announced_peers",
                    "hard_cases",
                    "canonical_withdrawals",
                ]))
            }
            5 => return Some(read("settled_proposals", &[], &[self.keys.some(rng)?], &[])),
            6 => return Some(read("stream_named", &[], &[self.streams.some(rng)?], &[])),
            7 | 8 => return Some(read("room_roster", &[], &[self.groups.some(rng)?], &[])),
            9 => {
                let some: Vec<RowId> = self.rows.all.iter().rev().take(20).copied().collect();
                return Some(read("root_edges", &some, &[], &[]));
            }
            10 | 11 => {
                let name = *rng.of(&["fold_state", "fold_held"]);
                return Some(read(name, &[*self.rows.some(rng)?], &[], &[]));
            }
            _ => {}
        }
        if rng.chance(40) {
            let name = *rng.of(&["first_row_stating", "seal_of", "seal_rows_of"]);
            return Some(read(name, &[*self.digests.some(rng)?], &[], &[]));
        }
        let name = *rng.of(&[
            "first_row_stating",
            "trace_id_of_blob",
            "manifests_of_chunk",
            "streams_naming",
        ]);
        Some(read(name, &[*self.shas.some(rng)?], &[], &[]))
    }

    /// One read of builds, trees, the accord or the graph.
    fn any_of_root(&self, rng: &mut Rng) -> Option<Read> {
        let version = VERSIONS[rng.usize(VERSIONS.len())];
        if rng.chance(50) {
            return self.any_small(rng);
        }
        Some(match rng.below(8) {
            0 => read("build_standing", &[*self.builds.some(rng)?], &[], &[]),
            1 => read("tree_standing", &[*self.trees.some(rng)?], &[], &[]),
            2 => read("builds_of", &[], &[PROJECT, version], &[]),
            3 => read("trees_of", &[], &[PROJECT, version], &[]),
            4 if self.accord => read("halt_in_force", &[], &[], &[]),
            5 if self.accord => read("accord_history", &[], &[], &[]),
            6 | 7 => {
                let (id, scope) = self.nodes.some(rng)?;
                read(
                    rng.of(&["graph_node", "graph_edges"]),
                    &[],
                    &[id, scope],
                    &[],
                )
            }
            _ => read("tree_cache_bytes", &[], &[], &[]),
        })
    }

    /// The reads of bytes that a step can have changed: those of the files it is
    /// about, and after a withdrawal, a sweep or a notice carried out, of some
    /// files whatever it was about.
    fn bytes_touched(&self, rng: &mut Rng, op: &Op, t: Option<&Touch>, out: &mut Vec<Read>) {
        let mut about: Vec<(RowId, RowId)> = Vec::new();
        if let Some((row, sha)) = op.file() {
            let of = |f: &&(RowId, RowId)| f.0 == row;
            about.extend(sha.map(|s| (row, s)));
            about.extend(self.files.all.iter().filter(of).take(6));
            if let Some(s) = sha {
                for name in ["blob_provenance", "blob_associations", "blob_first_seen"] {
                    out.push(read(name, &[s], &[], &[]));
                }
            }
            for name in ["file_manifest", "file_plan", "file_holdings", "read_file"] {
                out.push(read(name, &[row], &[], &[]));
            }
            // Dear: it looks at every file row held.
            if rng.chance(12) {
                out.push(read("owed_files", &[], &[], &[1000]));
            }
            if let Some(s) = self.streams.all.last() {
                out.push(read("stream_chunks", &[], &[s], &[]));
                out.push(read("stream_head", &[], &[s], &[]));
            }
        }
        let names = |f: &&(RowId, RowId)| {
            t.is_some_and(|t| t.a.row_id == f.0 || t.a.names.iter().any(|n| n.row == f.0))
        };
        about.extend(self.files.all.iter().filter(names).take(6));
        if matches!(
            op,
            Op::Takedown(_)
                | Op::Purge(..)
                | Op::Finalize(_)
                | Op::Remove(..)
                | Op::TakedownSweep
                | Op::WithdrawalSweep
                | Op::Reopen
                | Op::Kill
        ) {
            about.extend(self.files.all.iter().rev().take(12));
            out.push(read("seals", &[], &[], &[]));
        }
        about.sort_unstable();
        about.dedup();
        for (row, sha) in about {
            for name in ["blob", "blob_head", "blob_received_under", "file_blobs_of"] {
                out.push(read(name, &[sha], &[], &[]));
            }
            if rng.chance(15) {
                out.push(read("file_holders", &[row], &[], &[]));
                out.push(read("chunk_positions", &[sha], &[], &[]));
                out.push(read("dag_chunks", &[sha], &[], &[]));
            }
        }
    }

    /// One read about bytes seen so far.
    fn any_of_bytes(&self, rng: &mut Rng) -> Option<Read> {
        let (row, sha) = *self.files.some(rng)?;
        // Where a range begins and how long it is, around the edges too.
        let edge = |rng: &mut Rng| *rng.of(&[0, 1, 4_095, 4_096, 16_384, 16_385, 20_000, u64::MAX]);
        Some(match rng.below(22) {
            0 => read("blob", &[sha], &[], &[]),
            1 => read("blob_len", &[sha], &[], &[]),
            2 => {
                let all: Vec<RowId> = (0..1 + rng.below(6))
                    .filter_map(|_| self.shas.some(rng).copied())
                    .collect();
                read("has_blob", &all, &[], &[])
            }
            3 => read("file_bytes", &[*self.shas.some(rng)?], &[], &[]),
            4 | 5 => read("blob_range", &[sha], &[], &[edge(rng), edge(rng)]),
            6 | 7 => {
                // Turned round now and then; the end is the last byte.
                let (a, b) = (rng.below(20_000), rng.below(20_000));
                read("stored_range", &[sha], &[], &[a, b])
            }
            8 => {
                let name = *rng.of(&[
                    "blob_head",
                    "blob_provenance",
                    "blob_associations",
                    "blob_first_seen",
                    "blob_received_under",
                    "blob_is_a_disclosure",
                ]);
                read(name, &[*self.shas.some(rng)?], &[], &[])
            }
            9 => read("file_blobs_of", &[sha], &[], &[]),
            10 => read("dag_chunks", &[sha], &[], &[]),
            11 => read("chunk_positions", &[sha], &[], &[]),
            12 => {
                let name = *rng.of(&["file_manifest", "file_head", "file_plan"]);
                read(name, &[row], &[], &[])
            }
            13 => read("file_chunks", &[row], &[], &[rng.below(5), rng.below(5)]),
            14 => read("file_chunk", &[row], &[], &[rng.below(5)]),
            15 => read("file_holdings", &[row], &[], &[]),
            16 => read("read_file", &[row], &[], &[]),
            17 | 18 => {
                let name = *rng.of(&["stream_chunks", "stream_head", "file_rows_of_stream"]);
                read(name, &[], &[self.streams.some(rng)?], &[])
            }
            19 if rng.chance(50) => read("owed_files", &self.place(rng), &[], &[1 + rng.below(8)]),
            20 => read(rng.of(&["seals", "seal_recipients"]), &[], &[], &[]),
            _ => read("blob", &[sha], &[], &[]),
        })
    }

    /// A read of an MLS group: the row it is about, if any, then the room's
    /// Commits; the room, then the keys the group is said to hold.
    fn of_mls(&self, name: &'static str, room: &str, row: Option<RowId>) -> Read {
        let commits = self.mls.all.iter().filter(|m| m.0 == room);
        let commits = commits.filter(|m| m.1.contains("commit")).map(|m| m.2);
        let mut r: Vec<RowId> = row.into_iter().chain(commits.take(30)).collect();
        // Which trees the reader states goes by the row.
        let how = r.first().map_or(0, |r| u64::from(r.0[31] % 4));
        let of_room = |v: &&LeafVouch| v.room == room;
        let vouches: Vec<&LeafVouch> = self.vouches.iter().filter(of_room).collect();
        let ended = |v: &LeafVouch| v.until <= self.now_ms || self.withdrawn.all.contains(&v.row);
        let mut k = vec![room];
        if how == VOUCHED || how == VOUCHED_NOW {
            let leaves = vouches.iter().filter(|v| how == VOUCHED || !ended(v));
            k.extend(leaves.map(|v| v.signer.as_str()));
        } else {
            let of_room = self.mls_by.all.iter().filter(|m| m.0 == room);
            k.extend(of_room.take(8).map(|m| m.1.as_str()));
        }
        r.extend(vouches.iter().map(|v| v.row));
        let some_ended = u64::from(vouches.iter().any(|v| ended(v)));
        read(name, &r, &k, &[how, vouches.len() as u64, some_ended])
    }

    /// One read about key grants or an MLS group.
    fn any_secret(&self, rng: &mut Rng) -> Option<Read> {
        if rng.chance(50) {
            let (row, to, mint) = self.grants.some(rng)?;
            let kind = rng.below(4);
            return Some(match (kind, mint) {
                (0, Some((room, minter, epoch))) => {
                    read("grantable", &[], &[room, minter], &[*epoch])
                }
                (1, Some((room, minter, epoch))) => {
                    read("mint_is_open", &[], &[room, minter], &[*epoch])
                }
                (2, _) => read("grants_to", &[], &[to], &[]),
                _ => read("grant_reading", &[*row], &[], &[]),
            });
        }
        let (room, family, row) = self.mls.some(rng)?;
        if family.contains("welcome") {
            return Some(self.of_mls("mls_welcome_counts", room, Some(*row)));
        }
        if rng.chance(15) {
            return Some(read("mls_signer_voice", &[], &[self.keys.some(rng)?], &[]));
        }
        let names: &[&'static str] = if family.contains("commit") {
            &[
                "mls_commit_head",
                "mls_branch_standing",
                "mls_welcome_starts",
            ]
        } else {
            &["mls_package_spent_by", "mls_package_servable"]
        };
        Some(self.of_mls(rng.of(names), room, Some(*row)))
    }

    /// One of the gates and lists that say who holds and who may have bytes.
    fn any_gate(&self, rng: &mut Rng) -> Option<Read> {
        let (row, sha) = *self.files.some(rng)?;
        // Half of the time somebody the file is for: who wrote a row that names it.
        let author = |s: &RowId| {
            let of = |f: &&(RowId, RowId)| f.1 == *s;
            self.files
                .all
                .iter()
                .find(of)
                .and_then(|f| self.wrote.get(&f.0))
        };
        let anybody = self.keys.some(rng)?;
        let one = rng.chance(50);
        // Half of the time as somebody who said that they hold a file: without
        // such a receipt nothing is offered.
        let holder = self.custodians.some(rng).filter(|_| rng.chance(50));
        let sha = holder.map_or(sha, |h| h.0);
        let peer = author(&sha).filter(|_| one).unwrap_or(anybody).clone();
        // Three times of four the stream that the file's own row names.
        let files = self.files.all.iter().filter(|f| f.1 == sha);
        let of_it = files.filter_map(|f| self.stream_of.get(&f.0)).next();
        let of_it = of_it.filter(|_| rng.chance(75));
        let with = |mut q: Read| {
            q.k.extend(holder.map(|h| h.1.clone()));
            q
        };
        let from = |mut q: Read| {
            if let Some((_, who)) = holder {
                let me = std::mem::replace(&mut q.k[0], who.clone());
                q.k.push(me);
            }
            q
        };
        Some(match rng.below(7) {
            0 => with(read("may_offer_blob", &[sha], &[&peer], &[])),
            // The sender has to have said that they hold it, so here the one
            // who signed is the peer.
            1 => from(read("may_receive_blob", &[sha], &[&peer], &[])),
            2 => {
                let s = of_it.or(self.streams.some(rng))?;
                with(read("may_offer_file_blob", &[sha], &[&peer, s], &[]))
            }
            3 => {
                let s = of_it.or(self.streams.some(rng))?;
                from(read("may_receive_file_blob", &[sha], &[&peer, s], &[]))
            }
            4 => read("may_serve", &[row, sha], &[&peer], &[]),
            5 => read("file_received_by", &[row], &[], &[]),
            _ => read("file_holders", &[row], &[], &[]),
        })
    }

    /// A place to begin a page after: a row that was, or no row at all.
    fn place(&self, rng: &mut Rng) -> Vec<RowId> {
        match rng.below(10) {
            0 => vec![],
            1 | 2 => vec![RowId(rng.array())],
            _ => self.rows.some(rng).copied().into_iter().collect(),
        }
    }

    /// One read of the store, about anything seen so far.
    pub fn any_of_store(&self, rng: &mut Rng) -> Option<Read> {
        if rng.chance(12) {
            return self.any_of_bytes(rng);
        }
        let kind = rng.below(45);
        self.any(rng, kind)
    }

    /// One reading above the store: these cost a hundred times as much.
    pub fn any_above(&self, rng: &mut Rng) -> Option<Read> {
        if rng.chance(20) {
            return self.any_gate(rng);
        }
        if rng.chance(20) {
            return self.any_secret(rng);
        }
        if rng.chance(15) {
            return self.any_of_root(rng);
        }
        let kind = 45 + rng.below(19);
        self.any(rng, kind)
    }

    fn any(&self, rng: &mut Rng, kind: u64) -> Option<Read> {
        let row = |rng: &mut Rng| -> Option<RowId> {
            if rng.chance(70) {
                self.rows.some(rng).copied()
            } else {
                self.named.some(rng).copied()
            }
        };
        let key = |rng: &mut Rng| self.keys.some(rng);
        let of = |name, r: RowId| read(name, &[r], &[], &[]);
        let by = |name, k: &str| read(name, &[], &[k], &[]);
        Some(match kind {
            0 => read("statement", &[RowId(*self.statements.some(rng)?)], &[], &[]),
            1 => of("voices", row(rng)?),
            2 => of("first_held_each", row(rng)?),
            3 | 4 => {
                let k = 1 + rng.below(12);
                let r: Vec<RowId> = (0..k).filter_map(|_| row(rng)).collect();
                read("heads", &r, &[], &[])
            }
            5 => by("where_sub", &self.about.some(rng)?.1),
            6 => by("where_signer", key(rng)?),
            7 => by("where_occurrence_key", key(rng)?),
            8 => by("where_lane", key(rng)?),
            9 => of("where_naming", row(rng)?),
            // Asked about a row a key record names, or about any.
            10 => {
                let of_record = |r: &&(RowId, String)| r.1 == "target";
                let named = self
                    .roles
                    .all
                    .iter()
                    .rev()
                    .filter(of_record)
                    .nth(rng.usize(6));
                let r = match named {
                    Some((r, _)) if rng.chance(70) => *r,
                    _ => row(rng)?,
                };
                of("where_targeted_by_record", r)
            }
            11 if rng.chance(25) => read("where_targeting", &[], &[], &[]),
            12 | 13 => {
                let r: Vec<RowId> = (0..1 + rng.below(4)).filter_map(|_| row(rng)).collect();
                read("where_past", &r, &[], &[])
            }
            14 | 15 => {
                let r: Vec<RowId> = (0..1 + rng.below(3)).filter_map(|_| row(rng)).collect();
                read("where_over", &r, &[], &[])
            }
            16 => {
                let f = self.families.some(rng)?.clone();
                read("where_over_in", &[row(rng)?], &[&f], &[])
            }
            17 => by("family", self.families.some(rng)?),
            18 | 19 => {
                let (f, s) = self.about.some(rng)?;
                let k: &[&str] = if rng.chance(70) { &[f, s] } else { &[f] };
                read("subs_of_family", &[], k, &[1 + rng.below(8)])
            }
            20 => {
                let (r, role) = self.roles.some(rng)?;
                read("naming", &[*r], &[role], &[])
            }
            21 => read("naming", &[row(rng)?], &[ATTACHED_ROLE], &[]),
            22..=24 => {
                let k = key(rng)?;
                read("of_key", &self.place(rng), &[k], &[1 + rng.below(9)])
            }
            25 | 26 => {
                let k = key(rng)?;
                read("open_of_key", &self.place(rng), &[k], &[1 + rng.below(9)])
            }
            27 | 28 => {
                let k = self.recipients.some(rng)?;
                read("addressed_to", &self.place(rng), &[k], &[1 + rng.below(9)])
            }
            29 => {
                let (f, at) = self.addresses.some(rng)?;
                read("at_address", &[], &[f, at], &[])
            }
            30 => {
                let (f, w) = self.authored.some(rng)?;
                read("authored_in_family", &[], &[f, w], &[])
            }
            31 => {
                let (f, s) = self.about.some(rng)?;
                read("about", &[], &[f, s], &[])
            }
            32 | 33 => {
                let m = self.mark(rng);
                read("statements_since", &[], &[], &[m, 1 + rng.below(40)])
            }
            34 => {
                let after = if rng.chance(50) {
                    self.statements.some(rng).map(|s| RowId(*s))
                } else {
                    None
                };
                let r: Vec<RowId> = after.into_iter().collect();
                read("statement_ids_since", &r, &[], &[1 + rng.below(40)])
            }
            35 => by("objects", "ceg-genesis-bundle/2"),
            36 => read("changed_since", &[], &[], &[self.mark(rng)]),
            37 => read("changed_since_foreign", &[], &[], &[self.mark(rng)]),
            38 => {
                let r = row(rng)?;
                read("tombstone_notices", &[], &["attestation", &r.hex()], &[])
            }
            39 => by("tombstones_of", &self.notices.some(rng)?.hex()),
            40 => by("purge_execution", &self.notices.some(rng)?.hex()),
            41 => read("purge_executions_since", &[], &[], &[1 + rng.below(200)]),
            42 => of("row_stub", row(rng)?),
            43 => by("public_key", key(rng)?),
            44 => by("revocations_for", key(rng)?),
            45 => read("held_rows", &self.place(rng), &[], &[1 + rng.below(20)]),
            46 => of("held_reason", row(rng)?),
            47 => of("load_row", row(rng)?),
            48 => {
                let (f, s) = self.about.some(rng)?;
                read("rows_about_in_family", &[], &[f, s], &[])
            }
            49 => by("key_lane", key(rng)?),
            50 => by("over_key", key(rng)?),
            51 => of("occurrence_concluded", *self.occurrences.some(rng)?),
            52 => {
                let name = *rng.of(&["may_receive", "fetch_disclosures"]);
                read(name, &[row(rng)?], &[key(rng)?], &[])
            }
            53 => of("withdrawals", row(rng)?),
            54 => of("erased_row", row(rng)?),
            55 => of("withheld_row", row(rng)?),
            56 => {
                let name = *rng.of(&["person_keys", "devices", "key_ends", "linked_keys"]);
                by(name, key(rng)?)
            }
            57 => {
                let name = *rng.of(&["rooms_of", "contacts", "person_directory", "list_waiting"]);
                by(name, key(rng)?)
            }
            58 => {
                let (a, b) = (key(rng)?.clone(), key(rng)?.clone());
                read(
                    "person_rows",
                    &self.place(rng),
                    &[&a, &b],
                    &[1 + rng.below(20)],
                )
            }
            59 => match rng.below(5) {
                0 | 1 => by("device_grants_to", of_grant(&self.about, rng)?),
                2 | 3 => by("device_grants_by", of_grant(&self.authored, rng)?),
                _ => by("refused_peers", &node_ref()),
            },
            60 | 61 => {
                let name = *rng.of(&["room", "roster_heads", "pending_of", "duty_holders"]);
                by(name, self.groups.some(rng)?)
            }
            62 => of("withheld_bytes", *self.shas.some(rng)?),
            63 => read("statement_for_peer", &[row(rng)?], &[key(rng)?], &[]),
            _ => return None,
        })
    }

    /// The keys seen so far.
    #[cfg(feature = "ceg")]
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.keys.all.iter()
    }

    /// The roots of the heads of files that were withdrawn.
    #[cfg(feature = "ceg")]
    pub fn withdrawn_heads(&self) -> Vec<String> {
        let gone = |h: &&(RowId, String)| self.withdrawn.all.contains(&h.0);
        let heads = self.heads.iter().filter(gone);
        heads.map(|h| h.1.clone()).collect()
    }

    /// The rows that a withdrawal names as its target.
    #[cfg(feature = "ceg")]
    pub fn withdrawn(&self) -> BTreeSet<RowId> {
        self.withdrawn.all.iter().copied().collect()
    }

    /// The rows seen so far.
    #[cfg(feature = "ceg")]
    pub fn rows(&self) -> impl Iterator<Item = &RowId> {
        self.rows.all.iter()
    }

    /// The files: a row, and an address of its bytes.
    #[cfg(feature = "ceg")]
    pub fn files(&self) -> impl Iterator<Item = &(RowId, RowId)> {
        self.files.all.iter()
    }

    #[cfg(feature = "ceg")]
    pub fn custodians(&self) -> impl Iterator<Item = &(RowId, String)> {
        self.custodians.all.iter()
    }

    #[cfg(feature = "ceg")]
    pub fn streams(&self) -> impl Iterator<Item = &String> {
        self.streams.all.iter()
    }

    /// Every read about everything seen so far.
    ///
    /// Of the costly ones, one in four: `held_reason`, who holds a file, and the
    /// readings of an epoch's grants.
    pub fn everything(&self) -> Vec<Read> {
        let mut out = Vec::new();
        let of = |name, r: &RowId| read(name, &[*r], &[], &[]);
        for (i, r) in self.rows.all.iter().enumerate() {
            if i % 4 == 0 {
                out.push(of("held_reason", r));
            }
            for name in [
                "voices",
                "first_held",
                "first_held_each",
                "where_naming",
                "where_targeted_by_record",
                "load_row",
                "lacks",
                "waiting_on",
                "tombstoned",
                "row_stub",
                "withdrawals",
                "erased_row",
                "withheld_row",
                "placement",
            ] {
                out.push(of(name, r));
            }
        }
        for (i, s) in self.statements.all.iter().enumerate() {
            if i % 4 == 0 {
                out.push(of("recheck", &RowId(*s)));
            }
            out.push(of("statement", &RowId(*s)));
        }
        for ids in self.rows.all.chunks(100).chain(self.named.all.chunks(100)) {
            for name in ["heads", "where_past", "where_over"] {
                out.push(read(name, ids, &[], &[]));
            }
        }
        for (r, role) in &self.roles.all {
            out.push(read("naming", &[*r], &[role], &[]));
        }
        for f in &self.families.all {
            out.push(read("family", &[], &[f], &[]));
            out.push(read("subs_of_family", &[], &[f], &[100_000]));
        }
        for k in &self.keys.all {
            for name in [
                "where_sub",
                "where_signer",
                "where_occurrence_key",
                "where_lane",
                "public_key",
                "revocations_for",
                "key_lane",
                "person_keys",
                "person_of_key",
                "devices",
                "key_ends",
                "linked_keys",
                "rooms_of",
                "contacts",
                "person_directory",
                "list_waiting",
                "device_grants_to",
                "device_grants_by",
            ] {
                out.push(read(name, &[], &[k], &[]));
            }
            for name in ["of_key", "open_of_key", "addressed_to"] {
                out.push(read(name, &[], &[k], &[100_000]));
            }
        }
        for g in &self.groups.all {
            for name in ["room", "roster_heads", "pending_of", "duty_holders"] {
                out.push(read(name, &[], &[g], &[]));
            }
        }
        for (f, at) in &self.addresses.all {
            out.push(read("at_address", &[], &[f, at], &[]));
        }
        for (f, w) in &self.authored.all {
            out.push(read("authored_in_family", &[], &[f, w], &[]));
        }
        for (f, s) in &self.about.all {
            out.push(read("about", &[], &[f, s], &[]));
        }
        for n in &self.notices.all {
            out.push(read("purge_execution", &[], &[&n.hex()], &[]));
            out.push(read("steward_purge_counted", &[*n], &[], &[]));
            out.push(read("tombstones_of", &[], &[&n.hex()], &[]));
        }
        for s in &self.shas.all {
            out.push(of("withheld_bytes", s));
        }
        for (row, sha) in &self.files.all {
            out.push(read("may_serve", &[*row, *sha], &[&node_ref()], &[]));
            out.push(read("file_bytes", &[*sha], &[], &[]));
            out.push(read("blob_range", &[*sha], &[], &[100, 5_000]));
            for name in [
                "blob",
                "blob_len",
                "has_blob",
                "blob_head",
                "blob_provenance",
                "blob_associations",
                "blob_first_seen",
                "blob_received_under",
                "blob_is_a_disclosure",
                "file_blobs_of",
                "dag_chunks",
                "chunk_positions",
            ] {
                out.push(of(name, sha));
            }
        }
        let rows: BTreeSet<RowId> = self.files.all.iter().map(|f| f.0).collect();
        for (i, row) in rows.iter().enumerate() {
            for name in [
                "file_manifest",
                "file_head",
                "file_plan",
                "file_holdings",
                "read_file",
            ] {
                out.push(of(name, row));
            }
            if i % 4 == 0 {
                out.push(of("file_received_by", row));
                out.push(of("file_holders", row));
            }
            out.push(read("file_chunks", &[*row], &[], &[0, 1000]));
        }
        for s in &self.streams.all {
            for name in ["stream_chunks", "stream_head", "file_rows_of_stream"] {
                out.push(read(name, &[], &[s], &[]));
            }
        }
        out.push(read("owed_files", &[], &[], &[100_000]));
        out.push(read("seals", &[], &[], &[]));
        out.push(read("seal_recipients", &[], &[], &[]));
        for r in &self.builds.all {
            out.push(of("build_standing", r));
        }
        for r in &self.trees.all {
            out.push(of("tree_standing", r));
        }
        if !self.trees.all.is_empty() {
            out.push(read("tree_cache_bytes", &[], &[], &[]));
            for v in VERSIONS {
                out.push(read("builds_of", &[], &[PROJECT, v], &[]));
                out.push(read("trees_of", &[], &[PROJECT, v], &[]));
            }
        }
        if self.accord {
            for name in ["halt_in_force", "halt_latch", "accord_history"] {
                out.push(read(name, &[], &[], &[]));
            }
        }
        for s in &self.shas.all {
            for name in [
                "first_row_stating",
                "trace_id_of_blob",
                "manifests_of_chunk",
                "streams_naming",
            ] {
                out.push(of(name, s));
            }
        }
        for d in &self.digests.all {
            for name in ["first_row_stating", "seal_of", "seal_rows_of"] {
                out.push(of(name, d));
            }
        }
        for s in &self.streams.all {
            out.push(read("stream_named", &[], &[s], &[]));
        }
        for g in &self.groups.all {
            out.push(read("room_roster", &[], &[g], &[]));
        }
        for n in &self.dialled.all {
            out.push(read("dial_hints_for", &[], &[n], &[]));
            out.push(read("routes_to", &[], &[n], &[]));
        }
        for (record, index) in &self.symbols.all {
            out.push(read("symbol", &[*record], &[], &[*index]));
        }
        for ids in self.rows.all.chunks(100) {
            out.push(read("root_edges", ids, &[], &[]));
        }
        if self.accord {
            for r in &self.rows.all {
                out.push(of("fold_state", r));
                out.push(of("fold_held", r));
            }
        }
        for name in [
            "active_halt",
            "dial_hints",
            "announced_peers",
            "hard_cases",
            "canonical_withdrawals",
            "store_space",
            "shut_out",
            "routes",
        ] {
            out.push(read(name, &[], &[], &[]));
        }
        for (id, scope) in &self.nodes.all {
            out.push(read("graph_node", &[], &[id, scope], &[]));
            out.push(read("graph_edges", &[], &[id, scope], &[]));
        }
        for (at, to) in &self.wraps.all {
            out.push(read("wrap_of", &[*at], &[to], &[]));
            out.push(read("wraps_of", &[*at], &[], &[]));
        }
        for to in &self.places.all {
            out.push(read("routes_by_place", &[], &[to], &[]));
        }
        for k in &self.keys.all {
            out.push(read("removal_asked_of", &[], &[k], &[]));
            out.push(read("may_sign_by_itself", &[], &[k], &[]));
        }
        let mut mints = BTreeSet::new();
        let mut to = BTreeSet::new();
        for (row, voice, mint) in &self.grants.all {
            out.push(of("grant_reading", row));
            to.insert(voice);
            mints.extend(mint);
        }
        for v in to {
            out.push(read("grants_to", &[], &[v], &[]));
        }
        for (room, minter, epoch) in mints.into_iter().step_by(4) {
            for name in ["grantable", "mint_is_open"] {
                out.push(read(name, &[], &[room, minter], &[*epoch]));
            }
        }
        for (room, family, row) in &self.mls.all {
            let name = match family {
                f if f.contains("welcome") => "mls_welcome_counts",
                f if f.contains("commit") => "mls_branch_standing",
                _ => "mls_package_spent_by",
            };
            out.push(self.of_mls(name, room, Some(*row)));
        }
        for m in &self.marks {
            out.push(read("changed_since", &[], &[], &[*m]));
        }
        out.push(read("where_targeting", &[], &[], &[]));
        out.push(read("held_rows", &[], &[], &[1000]));
        out.push(read("statement_ids_since", &[], &[], &[100_000]));
        out.push(read("purge_executions_since", &[], &[], &[100_000]));
        out.push(read("objects", &[], &["ceg-genesis-bundle/2"], &[]));
        out
    }
}
