//! What stands on the test's genesis, in the worlds that have one: a pipeline
//! that its holders let attest, its builds and file trees, and the accord's
//! invocations. And, with the feature `cirisgraph`, the agent's graph.

use super::files::step;
use super::{Kind, Op, World};
use ciris_persist::ask::produce::{
    build_manifest, file_manifest, further_voice, grant_acceptance, owner_binding, pipeline_grant,
    BindingScope, BuildManifest, FileManifest, Pen,
};
use ciris_persist::federation::edition2::emit::{sorted_map, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{
    identity_ref_of, kid_of, test_key, FAMILY_KEY_ID, HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::halt::{
    invocation_draft, lifecycle_draft, InvocationTerms, LifecycleTerms,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::accord_halt::{InvokeKind, LifecycleKind};
use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
use serde_json::{json, Value as Json};
use sha2::{Digest as _, Sha256};

/// The project all pipelines build.
pub const PROJECT: &str = "agent";
pub const VERSIONS: [&str; 3] = ["3.0.2", "3.0.3", "3.1.0"];
const TARGETS: [&str; 3] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

struct Pipeline {
    /// Its key.
    who: usize,
    acceptance: RowId,
    /// Its rows: `(is it a tree, version, target, statement)`.
    rows: Vec<(bool, &'static str, &'static str, Vec<u8>)>,
}

#[derive(Default)]
pub struct Root {
    pipelines: Vec<Pipeline>,
    /// The halts invoked.
    halts: Vec<RowId>,
    /// The steps that brought a manifest's bytes.
    bytes: Vec<Op>,
}

fn holder(i: usize) -> Pen {
    Pen {
        kid: kid_of(HOLDER_SEEDS[i]),
        iss: identity_ref_of(HOLDER_SEEDS[i]),
    }
}

fn by_holder(i: usize, d: &Draft) -> Vec<u8> {
    let key = test_key(HOLDER_SEEDS[i]);
    d.assemble(key.sign(&d.sig_structure).expect("sign"))
}

fn tree_blob(version: &str, target: &str, files: &[u8]) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.to_owned());
    let list = files.iter().enumerate().map(|(i, h)| {
        sorted_map(vec![
            (t("path"), t(&format!("bin/{i:03}"))),
            (t("size"), Value::Uint(100 + i as u64)),
            (t("sha256"), Value::Bytes(vec![*h; 32])),
        ])
    });
    cde::encode(&sorted_map(vec![
        (t("format"), t("ciris-file-manifest/1")),
        (t("project"), t(PROJECT)),
        (t("version"), t(version)),
        (t("target"), t(target)),
        (t("tool"), t("ciris-manifest-tool/23.6.0")),
        (t("files"), Value::Array(list.collect())),
    ]))
}

fn build_blob(version: &str, target: &str, parts: &[u8]) -> Vec<u8> {
    let functions = parts.iter().enumerate().map(|(i, h)| FunctionLeaf {
        name: format!("function_{i:05}"),
        offset: (i as u64) * 32,
        size: 32,
        hash: [*h; 32],
    });
    let m = BinaryManifest::new(
        PROJECT,
        version,
        target,
        [2; 32],
        functions.collect(),
        true,
        "ciris-manifest-tool/23.6.0",
    );
    encode(&m.expect("a manifest")).expect("a manifest")
}

impl World {
    /// `accord`: of the accord alone.
    pub(super) fn make_of_root(&mut self, accord: bool) {
        let Some(bundle) = self.bundle else { return };
        if accord {
            return self.make_invocation(&bundle);
        }
        match self.rng.below(10) {
            _ if self.root.pipelines.is_empty() => self.make_pipeline(&bundle),
            0 => self.make_pipeline(&bundle),
            1..=3 => self.make_invocation(&bundle),
            4 if !self.root.bytes.is_empty() => {
                let op = self.rng.of(&self.root.bytes).clone();
                self.ready.push_back(step("a manifest's bytes again", op));
            }
            5 => {
                let budget = *self.rng.of(&[0, 400, 1_500, 1 << 20]);
                self.ready
                    .push_back(step("make room among the file trees", Op::Evict(budget)));
            }
            _ => self.make_manifest(&bundle),
        }
    }

    /// A node that an owner binds, that two holders let attest, and whose owner
    /// takes it. One of the voices is missing now and then.
    fn make_pipeline(&mut self, bundle: &[u8; 32]) {
        let owner = *self.rng.of(&self.persons);
        let (who, record) = self.actor(&["node"], None);
        self.push("a pipeline's key record", &record);
        let node = self.actors[who].pen.clone();
        let pen = self.actors[owner].pen.clone();
        let at = self.now();
        let d = owner_binding(
            &pen,
            &node.iss,
            &["infra:attest".to_owned()],
            &BindingScope::Federation,
            at,
        )
        .expect("a binding");
        let st = self.sign(owner, &d);
        let binding = RowId::of_statement(&st).expect("row id");
        self.push("an owner binds a pipeline", &st);
        self.voice("the pipeline's voice on its binding", &st, who, &node);
        let d = pipeline_grant(
            &holder(0),
            &node.iss,
            &["infra:attest"],
            &[PROJECT],
            bundle,
            at,
        )
        .expect("a grant");
        let st = by_holder(0, &d);
        let grant = RowId::of_statement(&st).expect("row id");
        self.row(&st, "trust:confers:v1", Kind::Other, who, None);
        self.push("a pipeline is let attest", &st);
        if self.rng.chance(85) {
            let d = further_voice(&st, &holder(1)).expect("voice");
            self.push("a second holder lets a pipeline attest", &by_holder(1, &d));
        }
        let d = grant_acceptance(&pen, &node.iss, &grant.0, &binding.0, at + 1);
        let st = self.sign(owner, &d.expect("an acceptance"));
        if self.rng.chance(85) {
            self.push("an owner accepts a pipeline's grant", &st);
        }
        self.root.pipelines.push(Pipeline {
            who,
            acceptance: RowId::of_statement(&st).expect("row id"),
            rows: Vec::new(),
        });
    }

    /// A pipeline states a build or a file tree, and its manifest comes.
    fn make_manifest(&mut self, bundle: &[u8; 32]) {
        let p = self.rng.usize(self.root.pipelines.len());
        let (who, acceptance) = {
            let p = &self.root.pipelines[p];
            (p.who, p.acceptance)
        };
        let tree = self.rng.chance(60);
        let (version, target) = (*self.rng.of(&VERSIONS), *self.rng.of(&TARGETS));
        let k = 1 + self.rng.usize(12);
        let parts = self.rng.bytes(k);
        let blob = if tree {
            tree_blob(version, target, &parts)
        } else {
            build_blob(version, target, &parts)
        };
        let hash: [u8; 32] = Sha256::digest(&blob).into();
        let size = blob.len() as u64;
        let same =
            |r: &&(bool, &str, &str, Vec<u8>)| r.0 == tree && r.1 == version && r.2 == target;
        let before = self.root.pipelines[p].rows.iter().rev().find(same);
        let before = before.map(|r| r.3.clone()).filter(|_| self.rng.chance(60));
        let pen = self.actors[who].pen.clone();
        let at = self.now();
        let d = if tree {
            file_manifest(
                &pen,
                &FileManifest {
                    target,
                    project: PROJECT,
                    version,
                    manifest_hash: &hash,
                    manifest_size: size,
                    head: bundle,
                    stands_on: Some(&acceptance.0),
                    cites: &[],
                    supersedes: before.as_deref(),
                    asserted_at_ms: at,
                },
            )
        } else {
            build_manifest(
                &pen,
                &BuildManifest {
                    target,
                    project: PROJECT,
                    version,
                    manifest_hash: &hash,
                    manifest_size: size,
                    head: bundle,
                    stands_on: Some(&acceptance.0),
                    supersedes: before.as_deref(),
                    cites: &[],
                    asserted_at_ms: at,
                },
            )
        };
        let Ok(d) = d else { return };
        let st = self.sign(who, &d);
        let row = RowId::of_statement(&st).expect("row id");
        let (what, bytes) = if tree {
            ("a file tree", Op::TreeBytes(row, blob))
        } else {
            ("a build", Op::BuildBytes(row, blob))
        };
        self.row(&st, "provenance", Kind::Other, who, None);
        self.push(format!("{what} is stated"), &st);
        self.root.pipelines[p]
            .rows
            .push((tree, version, target, st));
        self.ready
            .push_back(step(&format!("the manifest of {what}"), bytes.clone()));
        self.root.bytes.push(bytes);
    }

    /// One holder alone confirms a halt: the row is short of its count.
    pub(super) fn lone_voice(&mut self, bundle: &[u8; 32]) {
        while self.root.halts.is_empty() {
            self.make_invocation(bundle);
        }
        let (at, pen, nonce) = (self.now(), holder(0), self.rng.array());
        let terms = LifecycleTerms {
            kind: LifecycleKind::Confirmed,
            accord_root: FAMILY_KEY_ID.to_owned(),
            halt: self.root.halts[0].0,
            head: *bundle,
            invocation_id: format!("inv-{}", hex::encode(&nonce[..8])),
            nonce,
            asserted_at_ms: at,
            valid_until_ms: at + 30 * 86_400_000,
        };
        let d = lifecycle_draft(&terms, &pen.iss, &pen.kid).expect("a lifecycle row");
        let st = by_holder(0, &d);
        self.ready
            .push_back(step("a halt is confirmed by one", Op::Accord(st)));
    }

    /// A holder invokes the accord, or two end or confirm a halt.
    fn make_invocation(&mut self, bundle: &[u8; 32]) {
        let i = self.rng.usize(HOLDER_SEEDS.len());
        let pen = holder(i);
        let at = self.now();
        let nonce = self.rng.array();
        let invocation_id = format!("inv-{}", self.rng.below(40));
        let until = at + 3_600_000 * (1 + self.rng.below(30));
        if !self.root.halts.is_empty() && self.rng.chance(60) {
            let halt = *self.rng.of(&self.root.halts);
            let ends = self.rng.chance(60);
            let terms = LifecycleTerms {
                kind: if ends {
                    LifecycleKind::Active
                } else {
                    LifecycleKind::Confirmed
                },
                accord_root: FAMILY_KEY_ID.to_owned(),
                halt: halt.0,
                head: *bundle,
                invocation_id,
                nonce,
                asserted_at_ms: at,
                valid_until_ms: until,
            };
            let d = lifecycle_draft(&terms, &pen.iss, &pen.kid).expect("a lifecycle row");
            let st = by_holder(i, &d);
            let what = if ends {
                "a halt is ended"
            } else {
                "a halt is confirmed"
            };
            self.ready.push_back(step(what, Op::Accord(st.clone())));
            // One voice alone is held for its window, and then lapses.
            if self.rng.chance(35) {
                let due = self.n + 2 + self.rng.below(12);
                let own = Op::Own(json!({ "lapse": true }).to_string());
                self.plans
                    .push((due, 4, "rows short of their count lapse", own));
            } else {
                let j = (i + 1) % HOLDER_SEEDS.len();
                let d = further_voice(&st, &holder(j)).expect("voice");
                let what = format!("{what}: a second voice");
                self.ready
                    .push_back(step(&what, Op::Accord(by_holder(j, &d))));
            }
            return;
        }
        let kind = *self.rng.of(&[
            InvokeKind::Constitutional,
            InvokeKind::Notify,
            InvokeKind::Drill,
        ]);
        let terms = InvocationTerms {
            kind,
            holder: pen.iss.clone(),
            accord_root: FAMILY_KEY_ID.to_owned(),
            invocation_id,
            nonce,
            asserted_at_ms: at,
            valid_until_ms: until,
            payload_digest: (kind == InvokeKind::Notify).then_some(nonce),
        };
        let d = invocation_draft(&terms, &pen.kid).expect("an invocation");
        let st = by_holder(i, &d);
        if kind == InvokeKind::Constitutional {
            self.root
                .halts
                .push(RowId::of_statement(&st).expect("row id"));
        }
        let what = format!("the accord is invoked: {kind:?}");
        self.ready.push_back(step(&what, Op::Accord(st)));
    }

    /// How to dial a node, one that is known or not; or a symbol of a record.
    pub(super) fn of_small(&mut self) -> (String, Op) {
        let who = self.rng.usize(self.actors.len());
        let node = self.actors[who].pen.iss.clone();
        match self.rng.below(16) {
            10..=15 => self.of_own(&node),
            0..=3 => {
                // Sometimes too short to be one, and sometimes too many.
                let len = if self.rng.chance(10) { 63 } else { 64 };
                let hints: Vec<Json> = (0..self.rng.below(5))
                    .map(|_| {
                        let body = self.rng.usize(40);
                        json!({ "tag": self.rng.below(12), "body": self.rng.bytes(body) })
                    })
                    .collect();
                let other = self.actors[self.rng.usize(self.actors.len())]
                    .pen
                    .iss
                    .clone();
                let hint = json!({
                    "node": node,
                    "transport_identity": self.rng.bytes(len),
                    "hints": hints,
                    "identity": self.rng.chance(50).then_some(other),
                    "kind": self.rng.of(&[Json::Null, json!("user"), json!("node")]),
                    "recorded_at_ms": self.now_ms,
                });
                ("how to dial a node".into(), Op::Dial(hint.to_string()))
            }
            4 | 5 => ("forget how to dial a node".into(), Op::Undial(node)),
            _ => {
                let record = super::super::small::record(self.rng.below(12) as u8);
                let (index, epoch) = (self.rng.below(5), self.rng.below(4));
                let len = self.rng.usize(60);
                let bytes = self.rng.bytes(len);
                (
                    "a symbol of a record".into(),
                    Op::Symbol(record, index, epoch, bytes),
                )
            }
        }
    }

    /// A peer that announces itself, a route to a node, a node that is shut out or
    /// let in, and the look for contradictions.
    fn of_own(&mut self, node: &str) -> (String, Op) {
        let who = self.rng.below(6) as u8;
        let at = self.now_ms;
        let (what, own) = match self.rng.below(24) {
            18 => ("rows short of their count lapse", json!({ "lapse": true })),
            21 => (
                "peers and routes not seen for a while go",
                json!({ "not_seen_since": at - 1_000 * i64::try_from(self.rng.below(90_000)).expect("small"),
                        "what": self.rng.of(&["peers", "routes"]), "most": 1 + self.rng.below(4) }),
            ),
            22 | 23 if !self.rooms.is_empty() => {
                let r = self.rng.usize(self.rooms.len());
                (
                    "how many past keys a room keeps",
                    json!({ "retain": self.rooms[r].group,
                            "epochs": self.rng.chance(70).then(|| self.rng.below(5)) }),
                )
            }
            19 | 20 | 22 | 23 => ("the store's own upkeep", json!({ "upkeep": true })),
            12 | 13 => {
                // The address of a file's bytes, or of nothing.
                let i = self.rng.usize(self.rows.len().max(1));
                let row = self.rows.get(i).map(|r| r.id);
                let at = row.and_then(|r| self.an_address(r));
                let at = at.unwrap_or_else(|| super::super::small::record(who).0);
                (
                    "a blob's key is wrapped",
                    json!({ "wrap": hex::encode(at), "to": node,
                            "how": self.rng.of(&["put", "replace", "replace", "stamp"]),
                            "dek": format!("a key, {}", self.rng.below(3)),
                            "row": self.rng.chance(50).then(|| "ab".repeat(32)) }),
                )
            }
            14 | 15 if !self.asked_to_go.is_empty() => {
                let row = *self.rng.of(&self.asked_to_go);
                (
                    "a person answers a removal request",
                    json!({ "answer": row.hex() }),
                )
            }
            14 | 15 => ("shut out nodes whose time is over", json!({ "prune": at })),
            16 => ("shut out nodes whose time is over", json!({ "prune": at })),
            17 => ("the node's content key", json!({ "kem": true })),
            0..=2 => (
                "a peer announces itself",
                json!({ "announce": who, "kind": self.rng.of(&["node", "user"]),
                        "key": self.rng.chance(90), "at": at }),
            ),
            3..=5 => (
                "a route to a node",
                json!({ "route": node, "by": self.rng.of(&["https", "reticulum"]),
                        "to": format!("place-{}", self.rng.below(5)),
                        "seen": self.rng.chance(75).then_some(at),
                        "at": at - 1_000 * i64::try_from(self.rng.below(3)).expect("small") }),
            ),
            6 => (
                "a route to a node is taken away",
                json!({ "no_route": node, "by": self.rng.of(&["https", "reticulum"]),
                        "to": format!("place-{}", self.rng.below(5)) }),
            ),
            7 | 8 => (
                "a node is shut out",
                json!({ "shut_out": who, "until": self.rng.chance(50).then_some(at + 3_600_000),
                        "why": self.rng.chance(50) }),
            ),
            9 => ("a node is let in again", json!({ "let_in": who })),
            10 => ("a shut out node knocks", json!({ "knock": who })),
            _ => (
                "the look for contradictions",
                json!({ "contradictions": true }),
            ),
        };
        // What was not seen since goes, and a node is let in when its time is over.
        let due = self.n + 1 + self.rng.below(12);
        let of = match what {
            "a peer announces itself" => "peers",
            "a route to a node" => "routes",
            _ => "",
        };
        if !of.is_empty() && self.rng.chance(45) {
            let go = json!({ "not_seen_since": at + 1_000, "what": of,
                             "most": 1 + self.rng.below(4) });
            let words = "peers and routes not seen for a while go";
            self.plans.push((due, 0, words, Op::Own(go.to_string())));
        }
        if what == "a node is shut out" && self.rng.chance(60) {
            let go = json!({ "prune": at + 86_400_000 });
            let words = "shut out nodes whose time is over";
            self.plans.push((due, 1, words, Op::Own(go.to_string())));
        }
        (what.into(), Op::Own(own.to_string()))
    }

    /// A step on the agent's graph. This device is no agent, so it is the graph
    /// alone; the records behind it are sealed under random keys, and two stores
    /// could not be compared there.
    pub(super) fn of_graph(&mut self) -> (String, Op) {
        let scope = *self.rng.of(&SCOPES);
        let id = self.rng.below(12);
        let name = format!("node-{id}");
        let at = chrono::DateTime::from_timestamp_millis(self.now_ms).expect("an instant");
        match self.rng.below(10) {
            0 => (
                "a node of the graph is forgotten".into(),
                Op::Forget(name, scope.into()),
            ),
            1..=4 => {
                let to = format!("node-{}", self.rng.below(12));
                let edge = json!({
                    "edge_id": format!("edge-{}", self.rng.below(40)),
                    "source_node_id": name,
                    "target_node_id": to,
                    "scope": scope,
                    "relationship": self.rng.of(&["OWNS", "HAS_MEMBER", "TEMPORAL_NEXT"]),
                    "weight": self.rng.below(8) as f64 / 4.0,
                    "attributes": { "n": self.rng.below(100) },
                    "created_at": at,
                });
                ("an edge of the graph".into(), Op::Edge(edge.to_string()))
            }
            _ => {
                let key = (scope, id);
                let version = self.graph.get(&key).copied().unwrap_or(0);
                let wrong = self.rng.chance(10);
                let node = json!({
                    "node_id": name,
                    "scope": scope,
                    "node_type": self.rng.of(&["agent", "user", "config"]),
                    "attributes": { "word": self.rng.of(&super::WORDS), "n": self.rng.below(100) },
                    "version": version + 1,
                    "updated_by": "a test",
                    "updated_at": at,
                    "created_at": at,
                });
                if !wrong {
                    self.graph.insert(key, version + 1);
                }
                let expected = version + i32::from(wrong);
                (
                    "a node of the graph".into(),
                    Op::Node(node.to_string(), expected),
                )
            }
        }
    }
}

pub const SCOPES: [&str; 4] = ["LOCAL", "IDENTITY", "ENVIRONMENT", "COMMUNITY"];
