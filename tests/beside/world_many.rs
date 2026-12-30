//! Worlds in which one erasing step has more to take than one list of the
//! stores gives at once: Persist's own pages hold 256, 500 or 1,000.

use super::files::step;
use super::{Door, Kind, Made, Op, Step, World};
use ciris_crypto::composite::CompositeSigningKey;
use ciris_persist::ask::chunks::plan_file;
use ciris_persist::ask::produce::{key_record, FileAddress, GroupKind, KeyRecord};
use ciris_persist::ask::steward::row_record;
use ciris_persist::federation::edition2::names::RowId;
use serde_json::json;
use sha2::{Digest as _, Sha256};

const DAY: i64 = 86_400_000;

/// The doors that erase, and how much each is given.
pub const MANY: [(&str, usize); 9] = [
    ("withdrawal sweep", 1_250),
    ("steward purge", 1_050),
    ("takedown sweep", 300),
    ("lapse", 1_050),
    ("upkeep", 600),
    ("routes not seen", 1_050),
    ("peers not seen", 600),
    ("shut out nodes", 600),
    ("cut of a file's chunks", 300),
];

impl World {
    /// What was made since, as steps a second apart, through a door that erases
    /// nothing by itself.
    fn given(&mut self, out: &mut Vec<Step>) {
        while let Some(m) = self.ready.pop_front() {
            self.now_ms += 1_000;
            let op = m.op.unwrap_or(Op::Admit {
                bytes: m.bytes,
                offered: None,
                door: Door::Put,
            });
            out.push(self.at(&m.what, op));
        }
    }

    fn at(&mut self, what: &str, op: Op) -> Step {
        self.n += 1;
        Step {
            n: self.n,
            now_ms: self.now_ms,
            what: what.to_owned(),
            op,
        }
    }

    /// A community of one person, so that its founding counts by itself.
    fn a_room_of_one(&mut self) -> usize {
        for _ in 0..500 {
            self.make_room();
            let r = self.rooms.len() - 1;
            let room = &self.rooms[r];
            if room.kind == GroupKind::Community && room.members.len() == 1 && !room.private {
                return r;
            }
            self.ready.clear();
            self.rooms.pop();
        }
        panic!("no such room");
    }

    /// The steps that fill the stores, and those that erase. `n`: how much there
    /// is to erase.
    pub fn many(seed: u64, what: &str, n: usize) -> (Vec<Step>, Vec<Step>) {
        assert!(super::begins_with_genesis(seed), "holders are needed");
        let mut w = World::new(seed);
        let (mut fill, mut erase) = (Vec::new(), Vec::new());
        // Each stage after what it stands on: a row is dated up to a minute back.
        w.make_person();
        w.given(&mut fill);
        w.now_ms += 120_000;
        let r = w.a_room_of_one();
        let by = w.rooms[r].members[0];
        w.given(&mut fill);
        w.now_ms += 120_000;
        let own = |o: serde_json::Value| Op::Own(o.to_string());
        let bundle = w.bundle.expect("a genesis");
        match what {
            "withdrawal sweep" | "steward purge" => {
                let from = w.rows.len();
                while w
                    .rows
                    .iter()
                    .skip(from)
                    .filter(|r| r.kind == Kind::Content)
                    .count()
                    < n
                {
                    w.make_content();
                    // The words of a bare row are of no use here.
                    w.later.clear();
                    w.given(&mut fill);
                }
                let all: Vec<usize> = (from..w.rows.len())
                    .filter(|i| w.rows[*i].kind == Kind::Content)
                    .collect();
                if what == "steward purge" {
                    let ids: Vec<RowId> = all.iter().map(|i| w.rows[*i].id).collect();
                    let sel: Vec<String> = ids.iter().map(row_record).collect();
                    let id = w.purge_notice(&bundle, &sel);
                    w.given(&mut fill);
                    erase.push(w.at("carry out a steward purge", Op::Purge(id, sel)));
                    w.now_ms += 40 * DAY;
                    erase.push(w.at("finalize a takedown", Op::Finalize(id)));
                } else {
                    for i in all {
                        w.withdraw(i);
                        w.given(&mut fill);
                    }
                    erase.push(w.at("the withdrawal sweep", Op::WithdrawalSweep));
                }
            }
            "takedown sweep" => {
                for _ in 0..n {
                    let pen = w.actors[by].pen.clone();
                    let bytes = w.rng.bytes(200);
                    let sha: [u8; 32] = Sha256::digest(&bytes).into();
                    let address = format!("sha256:{}", hex::encode(sha));
                    let address = FileAddress::Digest(&address);
                    let i = w.file_statement(r, by, (by, &pen), address, 200, Some(&bytes));
                    w.rows[i].sha = Some(sha);
                    w.take_down(i);
                    w.given(&mut fill);
                }
                erase.push(w.at("the takedown sweep", Op::TakedownSweep));
                w.now_ms += 40 * DAY;
                erase.push(w.at("the takedown sweep", Op::TakedownSweep));
                let notices = w.notices.clone();
                for id in notices {
                    erase.push(w.at("finalize a takedown", Op::Finalize(id)));
                }
            }
            "lapse" => {
                for _ in 0..n {
                    w.lone_voice(&bundle);
                    w.given(&mut fill);
                }
                w.now_ms += 4 * DAY;
                erase.push(w.at(
                    "rows short of their count lapse",
                    own(json!({ "lapse": true })),
                ));
            }
            "upkeep" => {
                for _ in 0..n {
                    let key = CompositeSigningKey::from_seeds(&w.rng.array(), &w.rng.array());
                    let at = w.now();
                    let d = key_record(&KeyRecord {
                        key: key.public_key(),
                        identity_types: &["node"],
                        asserted_at_ms: at,
                        valid_until_ms: Some(at + 86_400_000),
                        evidence: None,
                        room: None,
                        issuer: None,
                    })
                    .expect("a key record");
                    let st = d.assemble(key.sign(&d.sig_structure).expect("sign"));
                    w.push("the record of a key that ends", &st);
                    w.given(&mut fill);
                }
                w.now_ms += 200 * DAY;
                erase.push(w.at("the store's own upkeep", own(json!({ "upkeep": true }))));
            }
            "routes not seen" | "peers not seen" => {
                let node = w.actors[by].pen.iss.clone();
                for i in 0..n {
                    let at = w.now_ms;
                    let o = if what == "routes not seen" {
                        json!({ "route": format!("{node}-{i}"), "by": "https", "to": format!("place-{i}"), "at": at, "seen": at })
                    } else {
                        json!({ "announce": 1_000 + i, "kind": "node", "key": false, "at": at })
                    };
                    w.ready.push_back(step("one more", own(o)));
                    w.given(&mut fill);
                }
                let kind = if what == "routes not seen" {
                    "routes"
                } else {
                    "peers"
                };
                for most in [n - 20, 100] {
                    let o = json!({ "not_seen_since": w.now_ms + DAY, "what": kind, "most": most });
                    erase.push(w.at("peers and routes not seen for a while go", own(o)));
                }
            }
            "shut out nodes" => {
                for i in 0..n {
                    let o = json!({ "shut_out": 1_000 + i, "until": w.now_ms + DAY, "why": false });
                    w.ready.push_back(step("a node is shut out", own(o)));
                    w.given(&mut fill);
                }
                w.now_ms += 2 * DAY;
                let o = json!({ "prune": w.now_ms });
                erase.push(w.at("shut out nodes whose time is over", own(o)));
            }
            "cut of a file's chunks" => {
                let pen = w.actors[by].pen.clone();
                let stream = format!("file-{}", hex::encode(w.rng.array()));
                let bytes = w.rng.bytes(4_096 * n);
                let plan = plan_file(&stream, &bytes, 4_096, None).expect("a plan");
                let address = FileAddress::Stream(&stream);
                let i = w.file_statement(r, by, (by, &pen), address, plan.size, None);
                let row = w.rows[i].id;
                let head = w.head(by, &stream, &plan.leaves());
                let mut steps: Vec<Made> = vec![step(
                    "a manifest",
                    Op::Manifest(row, plan.manifest.clone(), head),
                )];
                for (seq, c) in (0..).zip(&plan.chunks) {
                    steps.push(step("a chunk", Op::Chunk(row, seq, c.clone())));
                }
                w.ready.extend(steps);
                w.given(&mut fill);
                w.withdraw(i);
                w.ready.truncate(1);
                w.given(&mut fill);
                erase.push(w.at("cut a withdrawn file's bytes", Op::Cut(row)));
            }
            other => panic!("nothing is called {other}"),
        }
        (fill, erase)
    }
}
