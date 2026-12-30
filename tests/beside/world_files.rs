//! Files whose bytes are apart from their row: kept as one blob, or in chunks
//! with a manifest and a signed head. A file of at most 16,384 bytes carries
//! them in its row, so these are a little larger.

use super::private::said;
use super::{Ending, Kind, Made, Op, Row, World};
use ciris_persist::ask::chunks::{plan_file, StreamKey};
use ciris_persist::ask::produce::{
    chunk_custody_ack, custody_ack, FileAddress, GroupKind, Receipt, FILE_BYTES_IN_ROW_MAX,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::stream_sth::{log_id_for_stream, StreamChunkLeaf};
use ciris_persist::verify::utc::to_verify;
use ciris_verify_core::transparency::{
    InMemoryTransparencyStore, SignedTreeHead, TransparencyStore as _,
};
use sha2::{Digest as _, Sha256};

pub struct BigFile {
    pub(super) row: RowId,
    /// The addresses of its bytes: the blob; or the manifest and the chunks.
    addresses: Vec<[u8; 32]>,
    /// The steps that brought its bytes.
    steps: Vec<Made>,
    /// Its author signed the row and sealed the stream with one key.
    plain: bool,
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

pub fn step(what: &str, op: Op) -> Made {
    Made {
        what: what.to_owned(),
        bytes: Vec::new(),
        op: Some(op),
    }
}

impl World {
    fn big(&mut self, row: RowId) -> Option<&mut BigFile> {
        self.big.iter_mut().rev().find(|f| f.row == row)
    }

    /// One address of the bytes of `row`, when they are apart from it.
    pub(super) fn an_address(&mut self, row: RowId) -> Option<[u8; 32]> {
        let all = self.big(row)?.addresses.clone();
        Some(*self.rng.of(&all))
    }

    /// Some of the bytes of `row` come once more, after about `after` steps.
    pub(super) fn bytes_later(&mut self, row: RowId, after: u64) {
        let Some(f) = self.big(row) else { return };
        let steps = f.steps.clone();
        for _ in 0..self.rng.below(3) {
            let due = self.n + after + self.rng.below(30);
            self.later.push((due, self.rng.of(&steps).clone()));
        }
    }

    /// The row was withdrawn: its bytes are cut by the node, or by nobody
    /// until its sweep.
    pub(super) fn after_withdrawal(&mut self, row: RowId) {
        let Some(f) = self.big(row) else { return };
        // Bytes that were kept can be cut.
        let whole = [
            "a file's bytes, whole",
            "a blob in steps",
            "a chunk of a file, whole",
        ];
        let kept = f.steps.iter().any(|m| whole.contains(&m.what.as_str()));
        // A stream of another hand than the author's is not cut.
        let kept = kept && f.plain;
        if self.rng.chance(if kept { 85 } else { 6 }) {
            self.ready
                .push_back(step("cut a withdrawn file's bytes", Op::Cut(row)));
        }
        self.bytes_later(row, 10);
    }

    pub(super) fn bytes_again(&mut self) -> (String, Op) {
        let len = self.big.len() as u64;
        let i = len - 1 - self.rng.below(len.min(8));
        let f = &self.big[usize::try_from(i).expect("index")];
        let (row, steps) = (f.row, f.steps.clone());
        if self.rng.chance(2) {
            return ("cut a file that may stand".into(), Op::Cut(row));
        }
        let m = self.rng.of(&steps).clone();
        (format!("again: {}", m.what), m.op.expect("a step"))
    }

    pub(super) fn make_big_file(&mut self) {
        // A clear blob is not kept for a family: most are for a community, or
        // sealed.
        let mut r = self.a_room();
        for _ in 0..6 {
            if self.rooms[r].private || self.rooms[r].kind == GroupKind::Community {
                break;
            }
            r = self.a_room();
        }
        if !self.rooms[r].private
            && self.rooms[r].kind != GroupKind::Community
            && !self.rng.chance(8)
        {
            return;
        }
        let mut by = self.a_member(r);
        // The same content posted a second time, by the same person in another
        // room, under a new stream.
        let twice = if self.rng.chance(12) {
            self.a_second_post()
        } else {
            None
        };
        if let Some((again, who, ..)) = &twice {
            (r, by) = (*again, *who);
        }
        let (hand, pen) = if twice.is_some() {
            (by, self.actors[by].pen.clone())
        } else {
            self.hand(by)
        };
        let more = usize::try_from(1 + self.rng.below(1_500)).expect("small");
        let least = usize::try_from(FILE_BYTES_IN_ROW_MAX).expect("small");
        let chunked = twice.is_some() || self.rng.chance(60);
        // Some files have the bytes of an earlier one.
        let bytes = if let Some((_, _, bytes, _)) = &twice {
            bytes.clone()
        } else if self.rng.chance(20) {
            vec![b'y'; least + 1 + more % 3]
        } else if chunked && self.rng.chance(40) {
            // The same chunk at more than one position.
            let piece = self.rng.bytes(4_096);
            piece.iter().copied().cycle().take(least + more).collect()
        } else {
            self.rng.bytes(least + more)
        };
        if !chunked {
            let id = sha(&bytes);
            let address = format!("sha256:{}", hex::encode(id));
            let address = FileAddress::Digest(&address);
            let size = bytes.len() as u64;
            let i = self.file_statement(r, by, (hand, &pen), address, size, None);
            self.rows[i].sha = Some(id);
            let row = self.rows[i].id;
            let m = if self.rng.chance(50) {
                step(
                    "a file's bytes, whole",
                    Op::KeepBytes(row, self.perhaps_spoilt(&bytes)),
                )
            } else {
                self.in_steps(row, &bytes)
            };
            self.ready.push_back(m.clone());
            self.receipts(i, &[(id, size)], false);
            self.keep_in_mind(row, vec![id], vec![m], hand == by);
            return;
        }
        let each = match &twice {
            Some((.., each)) => *each,
            None => *self.rng.of(&[4_096, 6_000, 16_384]),
        };
        let stream = match self.streams().last() {
            // Two files that name one stream.
            Some(s) if twice.is_none() && self.rng.chance(6) => s.clone(),
            _ => format!("file-{}", hex::encode(self.rng.array())),
        };
        // The same key for the same bytes, so two such files share their chunks.
        let sealed = self.rooms[r].private.then(|| StreamKey {
            dek: sha(&bytes),
            epoch: self.rooms[r].epoch,
        });
        let plan = plan_file(&stream, &bytes, each, sealed.as_ref()).expect("a plan");
        let address = FileAddress::Stream(&stream);
        let i = self.file_statement(r, by, (hand, &pen), address, plan.size, None);
        self.rows[i].sha = Some(plan.manifest_sha256);
        let row = self.rows[i].id;
        // Sometimes somebody else seals the stream.
        if sealed.is_none() && hand == by {
            let group = self.rooms[r].group.clone();
            self.posted.push((by, group, bytes.clone(), each));
        }
        let sealer = if self.rng.chance(6) {
            *self.rng.of(&self.persons)
        } else {
            hand
        };
        let plain = sealer == by && hand == by;
        let head = self.head(sealer, &stream, &plan.leaves());
        let mut steps = vec![step(
            if twice.is_some() {
                "a chunked file's manifest, the same content posted twice"
            } else {
                "a chunked file's manifest"
            },
            Op::Manifest(row, self.perhaps_spoilt(&plan.manifest), head),
        )];
        let mut chunks: Vec<(u64, &Vec<u8>)> = (0..).zip(&plan.chunks).collect();
        self.rng.shuffle(&mut chunks);
        for (seq, c) in chunks {
            if self.rng.chance(12) {
                continue;
            }
            let m = if self.rng.chance(50) {
                let seq = if self.rng.chance(4) { seq + 1 } else { seq };
                step(
                    "a chunk of a file, whole",
                    Op::Chunk(row, seq, self.perhaps_spoilt(c)),
                )
            } else {
                self.in_steps(row, c)
            };
            steps.push(m);
        }
        self.ready.extend(steps.iter().cloned());
        let mut blobs = vec![(plan.manifest_sha256, plan.manifest.len() as u64)];
        blobs.extend(plan.chunks.iter().map(|c| (sha(c), c.len() as u64)));
        blobs.sort_unstable();
        blobs.dedup();
        self.receipts(i, &blobs, true);
        let ids = blobs.iter().map(|(id, _)| *id).collect();
        self.keep_in_mind(row, ids, steps, plain);
    }

    /// A clear file in chunks that was posted before, and another clear room its
    /// author is in: the room, the author, the bytes, the size of a chunk.
    fn a_second_post(&mut self) -> Option<(usize, usize, Vec<u8>, usize)> {
        let mut of: Vec<(usize, usize)> = Vec::new();
        for (p, (by, group, ..)) in self.posted.iter().enumerate() {
            for (r, room) in self.rooms.iter().enumerate() {
                let clear = !room.private && room.kind == GroupKind::Community;
                if clear && room.group != *group && room.members.contains(by) {
                    of.push((r, p));
                }
            }
        }
        if of.is_empty() {
            return None;
        }
        let (r, p) = *self.rng.of(&of);
        let (by, _, bytes, each) = self.posted[p].clone();
        Some((r, by, bytes, each))
    }

    fn keep_in_mind(
        &mut self,
        row: RowId,
        addresses: Vec<[u8; 32]>,
        steps: Vec<Made>,
        plain: bool,
    ) {
        self.big.push(BigFile {
            row,
            addresses,
            steps,
            plain,
        });
        // The row or a key may have been late: a sender tries again.
        self.bytes_later(row, 20);
    }

    /// The streams of the chunked files so far.
    fn streams(&self) -> Vec<String> {
        let heads = self.big.iter().flat_map(|f| &f.steps);
        heads
            .filter_map(|m| match &m.op {
                Some(Op::Manifest(_, _, h)) => {
                    let h: SignedTreeHead = serde_json::from_str(h).ok()?;
                    h.log_id.strip_prefix("stream:").map(str::to_owned)
                }
                _ => None,
            })
            .collect()
    }

    /// One in 25 has a wrong byte.
    fn perhaps_spoilt(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut b = bytes.to_vec();
        if self.rng.chance(4) {
            let i = self.rng.usize(b.len());
            b[i] ^= 1;
        }
        b
    }

    /// `bytes` through a receiver, cut anywhere, with now and then a fault.
    fn in_steps(&mut self, row: RowId, bytes: &[u8]) -> Made {
        let mut id = sha(bytes);
        let mut declared = bytes.len() as u64;
        let mut sent = bytes.to_vec();
        let mut end = Ending::Finish;
        let mut what = "a blob in steps";
        if self.rng.chance(25) {
            what = match self.rng.below(7) {
                0 => {
                    sent.push(7);
                    "a blob in steps, too long"
                }
                1 => {
                    sent.pop();
                    "a blob in steps, too short"
                }
                2 => {
                    let i = self.rng.usize(sent.len());
                    sent[i] ^= 1;
                    "a blob in steps, a wrong byte"
                }
                3 => {
                    declared -= 1;
                    "a blob in steps, a wrong length declared"
                }
                4 => {
                    id = self.rng.array();
                    "a blob in steps, not of the file"
                }
                5 => {
                    end = Ending::Abort;
                    "a blob in steps, given up"
                }
                _ => {
                    end = Ending::Drop;
                    sent.truncate(self.rng.usize(sent.len()));
                    "a blob in steps, dropped"
                }
            };
        }
        let mut parts = Vec::new();
        let mut left = &sent[..];
        for _ in 0..self.rng.below(5) {
            // An empty part is among them.
            let n = self.rng.usize(left.len() + 1);
            let (a, b) = left.split_at(n);
            parts.push(a.to_vec());
            left = b;
        }
        parts.push(left.to_vec());
        step(
            what,
            Op::Receive {
                row,
                id,
                declared,
                parts,
                end,
            },
        )
    }

    /// The head that seals `stream`, as JSON.
    pub(super) fn head(&mut self, signer: usize, stream: &str, leaves: &[[u8; 32]]) -> String {
        let store: InMemoryTransparencyStore<StreamChunkLeaf> =
            InMemoryTransparencyStore::new(None);
        for l in leaves {
            store.append(StreamChunkLeaf::new(*l)).expect("a leaf");
        }
        let root_hash = store.root().expect("a root");
        let log_id = log_id_for_stream(stream);
        let tree_size = leaves.len() as u64;
        let at = i64::try_from(self.lately()).expect("small");
        let at = chrono::DateTime::from_timestamp_millis(at).expect("an instant");
        let timestamp = to_verify(at).expect("an instant");
        let said = SignedTreeHead::signing_bytes(&log_id, tree_size, &root_hash, timestamp);
        let head = SignedTreeHead {
            log_id,
            tree_size,
            root_hash,
            timestamp,
            signature: self.actors[signer].key.sign(&said).expect("sign"),
            witness_signatures: Vec::new(),
        };
        serde_json::to_string(&head).expect("json")
    }

    /// Nodes and people say what they hold of the file.
    fn receipts(&mut self, i: usize, blobs: &[([u8; 32], u64)], chunked: bool) {
        let Row {
            statement, room, ..
        } = &self.rows[i];
        let (statement, room) = (statement.clone(), *room);
        for _ in 0..self.rng.below(3) {
            let who = if !self.nodes.is_empty() && self.rng.chance(60) {
                *self.rng.of(&self.nodes)
            } else {
                *self.rng.of(&self.persons)
            };
            let state = if self.rng.chance(80) {
                CustodyState::Here
            } else {
                CustodyState::None
            };
            // In a private room a key of the room signs.
            let (who, voice) = match room.filter(|r| self.rooms[*r].private) {
                Some(r) if !self.rooms[r].members.is_empty() => {
                    let m = *self.rng.of(&self.rooms[r].members);
                    (m, self.voice_head(r, m))
                }
                _ => (who, None),
            };
            let pen = self.actors[who].pen.clone();
            let r = Receipt {
                file_statement: &statement,
                state,
                voice: said(&voice),
                asserted_at_ms: self.now(),
            };
            // All of a file, or one blob of it.
            let some: Vec<_> = if self.rng.chance(50) {
                blobs.to_vec()
            } else {
                vec![*self.rng.of(blobs)]
            };
            for (id, size) in some {
                let d = if chunked {
                    chunk_custody_ack(&pen, &r, &id, size)
                } else {
                    custody_ack(&pen, &r)
                };
                let Ok(d) = d else { continue };
                let st = self.sign(who, &d);
                self.row(&st, "custody:ack:v1", Kind::Other, who, room);
                self.push("a receipt of custody", &st);
            }
        }
    }
}
