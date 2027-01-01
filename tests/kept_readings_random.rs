//! CIRISPersist#1389, step 3 — **a kept seat reading is what the store gives now, over worlds
//! made at random** (`ask::seats::kept_sets`). People who share rooms, devices let in and put
//! out, nodes and their owners, keys that end, votes, windows, receipts, reports, and a part of
//! it all arriving late or in another order. After each row some questions are asked; every kept
//! reading that is given out is made again and compared (`CIRIS_PERSIST_CHECK_KEPT_SETS`), and at
//! the end every answer is asked once more with nothing kept.
//!
//! A world is its number: people, rooms, rows and the order are made from it. Others than the
//! ones below: `KEPT_WORLDS=100..140`, and `KEPT_STEPS` rows for each.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

#[path = "common/big_stack.rs"]
mod big_stack;

use ciris_crypto::composite::CompositePublicKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::counters::counters;
use ciris_persist::ask::moderation::{
    content_class_flag, objection_raised, roster_vote, window_held, window_held_citing,
    window_landing, Flag, Landing, RoomAct, VoteState, WindowAt,
};
use ciris_persist::ask::produce::*;
use ciris_persist::ask::rows::{
    answers_touch_their_questions, forget_kept_for_tests, load_row, rows_about_in_family, Loaded,
};
use ciris_persist::ask::seats::{
    concluded_room, concluded_room_with, group_id32, owner_reading, person_at, person_keys,
    person_of_key, Reader,
};
use ciris_persist::ask::takedown::stub_inline_file_row;
use ciris_persist::federation::edition2::emit::{
    key_record_draft, key_record_naming, key_record_statement_draft, self_key_record_payload, Draft,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// The family of an owner's statement about a node, as the store has it.
const OWNERSHIP: &str = "ownership:.relation:.target_kind:.version";

/// Numbers from a number (splitmix64).
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn in_100(&mut self, n: usize) -> bool {
        self.below(100) < n
    }
    fn one<'a, T>(&mut self, of: &'a [T]) -> Option<&'a T> {
        (!of.is_empty()).then(|| &of[self.below(of.len())])
    }
    fn seed(&mut self) -> [u8; 32] {
        let mut b = [0; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_be_bytes());
        }
        b
    }
}

struct Who {
    engine: Engine,
    pen: Pen,
    key: CompositePublicKey,
}

async fn who(d: &mut Dice) -> Who {
    let seed = d.seed();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "kept-world").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("kept-world-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("kept-world".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Who {
        engine,
        pen: Pen { kid, iss },
        key,
    }
}

/// A row as another row names it.
fn name_of(row: &[u8; 32]) -> Value {
    let digest = vec![Value::int(-16), Value::Bytes(row.to_vec())];
    Value::Array(vec![Value::Uint(2), Value::Array(digest)])
}

async fn sign(p: &Who, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

struct Room {
    group: String,
    /// The heads so far, the newest last.
    heads: Vec<RowId>,
    /// Who sits there, by their place in `World::people`.
    seated: Vec<usize>,
}

/// A device: whose it is, itself, the row that adds it.
struct Device {
    owner: usize,
    who: Who,
    added: RowId,
    record: RowId,
}

struct World {
    d: Dice,
    store: Engine,
    people: Vec<Who>,
    records: Vec<RowId>,
    /// The newest row of each person's own list.
    lists: Vec<RowId>,
    nodes: Vec<Who>,
    devices: Vec<Device>,
    rooms: Vec<Room>,
    /// Rows a vote, a window or a receipt may name, and the room each is of.
    acts: Vec<(RowId, usize)>,
    /// Evictions, for the windows of a person's list.
    list_acts: Vec<(RowId, usize)>,
    held_windows: Vec<(RowId, RowId, usize)>,
    messages: Vec<(RowId, usize, usize)>,
    bindings: Vec<(Vec<u8>, usize)>,
    /// What is still on its way.
    late: Vec<Vec<u8>>,
    at: u64,
    kept: usize,
    /// What the door took, in order.
    journal: Vec<Vec<u8>>,
    refused: Vec<String>,
    /// The rows of the seat law it took, and how many there were when each room was asked last.
    seat_rows: u64,
    asked_at: Vec<Option<u64>>,
}

/// The rows of which any one ended every kept reading, before readings noted what they ask.
const SEAT_LAW: [&str; 6] = [
    "group:roster",
    "membership",
    "self:delegates_to",
    "ownership",
    "identity:occurrence",
    "key:",
];

impl World {
    async fn new(number: u64) -> Self {
        let mut d = Dice(number);
        let store = who(&mut d).await.engine;
        let mut w = World {
            d,
            store,
            people: vec![],
            records: vec![],
            lists: vec![],
            nodes: vec![],
            devices: vec![],
            rooms: vec![],
            acts: vec![],
            list_acts: vec![],
            held_windows: vec![],
            messages: vec![],
            bindings: vec![],
            late: vec![],
            at: 1_000_000,
            kept: 0,
            journal: vec![],
            seat_rows: 0,
            asked_at: vec![],
            refused: vec![],
        };
        for _ in 0..5 {
            let p = who(&mut w.d).await;
            let rec = key_record_draft(&p.key, &["user"], 0, None, None).expect("record");
            let rec = sign(&p, &rec).await;
            w.records.push(id(&rec));
            w.lists.push(id(&rec));
            w.people.push(p);
            w.send(rec).await;
        }
        for _ in 0..2 {
            let n = who(&mut w.d).await;
            let rec = key_record_draft(&n.key, &["node"], 0, None, None).expect("record");
            let rec = sign(&n, &rec).await;
            w.nodes.push(n);
            w.send(rec).await;
        }
        w.found().await;
        w.found().await;
        w
    }

    /// One statement goes on its way: most come at once, some later.
    async fn send(&mut self, st: Vec<u8>) {
        if self.d.in_100(20) {
            self.late.push(st);
        } else {
            self.put(st).await;
        }
    }

    async fn put(&mut self, st: Vec<u8>) {
        match self.store.put_edition2_statement(&st, None).await {
            Ok(_) => {
                self.kept += 1;
                let dir = self.store.federation_directory();
                if let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), &id(&st)).await {
                    self.seat_rows += u64::from(SEAT_LAW.iter().any(|f| r.family.starts_with(f)));
                }
                self.journal.push(st);
            }
            Err(e) => self.refused.push(e.to_string()),
        }
    }

    async fn one_comes_late(&mut self) {
        if !self.late.is_empty() {
            let n = self.d.below(self.late.len());
            let st = self.late.swap_remove(n);
            self.put(st).await;
        }
    }

    fn now(&mut self) -> u64 {
        self.at += 1_000;
        self.at
    }

    fn drafted(&mut self, d: Result<Draft, Error>) -> Option<Draft> {
        d.map_err(|e| self.refused.push(format!("draft: {e}"))).ok()
    }

    /// `d`, signed by the first of `by`, and a further voice of some of the others.
    async fn voiced(&mut self, d: &Draft, by: &[usize], all: bool) -> RowId {
        let first = sign(&self.people[by[0]], d).await;
        self.send(first.clone()).await;
        for n in &by[1..] {
            if all || self.d.in_100(75) {
                let v = further_voice(&first, &self.people[*n].pen).expect("voice");
                let v = sign(&self.people[*n], &v).await;
                self.send(v).await;
            }
        }
        id(&first)
    }

    async fn found(&mut self) {
        let mut seated: Vec<usize> = (0..self.people.len())
            .filter(|_| self.d.in_100(55))
            .collect();
        if seated.is_empty() {
            seated.push(0);
        }
        let founders: Vec<Founder> = seated
            .iter()
            .map(|n| Founder {
                key: self.people[*n].pen.iss.clone(),
                role: None,
            })
            .collect();
        let holder = [self.people[seated[0]].pen.iss.clone()];
        let holder: Vec<&str> = holder.iter().map(String::as_str).collect();
        let (nonce, at) = (self.d.seed(), self.now());
        // At times it names another room's newest row.
        let named = self.d.in_100(50);
        let named = self.d.one(&self.rooms).filter(|_| named);
        let named: Vec<[u8; 32]> = named.map(|r| r.heads[0].0).into_iter().collect();
        let founded = found_room(
            &self.people[seated[0]].pen,
            &Founding {
                kind: GroupKind::Community,
                name: "a room",
                founders: &founders,
                duty_holders: &[("moderate", &holder)],
                consensus_protocol: "majority",
                founded_at_ms: at,
                nonce: &nonce,
                membership: None,
                cites: &named,
                voice: None,
            },
        )
        .expect("found");
        let by = seated.clone();
        let head = self.voiced(&founded.draft, &by, true).await;
        self.rooms.push(Room {
            group: founded.group,
            heads: vec![head],
            seated,
        });
    }

    /// The head a row names: the newest one mostly.
    fn head(&mut self, room: usize) -> RowId {
        let heads = &self.rooms[room].heads;
        let last = heads[heads.len() - 1];
        if self.d.in_100(85) {
            last
        } else {
            *self.d.one(&self.rooms[room].heads).expect("a head")
        }
    }

    /// One row, or a few that go together.
    async fn step(&mut self) {
        let at = self.now();
        let room = self.d.below(self.rooms.len());
        let head = self.head(room);
        let group = self.rooms[room].group.clone();
        let by = *self.d.one(&self.rooms[room].seated).expect("somebody");
        let any = self.d.below(self.people.len());
        let act = RoomAct {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let in_room = WindowAt {
            cohort_scope: "community",
            group: Some(("community_id", &group)),
        };
        match self.d.below(33) {
            // A message, and at times over an earlier one.
            0..=2 => {
                let prev = self
                    .d
                    .one(&self.messages)
                    .filter(|m| m.1 == room)
                    .map(|m| m.0);
                let answers = self.d.one(&self.messages).map(|m| m.0);
                let facts = ContentFacts {
                    kind: GroupKind::Community,
                    group: &group,
                    head: &head.0,
                    prev: prev.as_ref().map(|p| &p.0),
                    further_prev: &[],
                    answers: answers.as_ref().filter(|a| Some(**a) != prev).map(|a| &a.0),
                    voice: RoomVoice::Public,
                    asserted_at_ms: at,
                };
                let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(at))]);
                let d = content_row(&self.people[by].pen, "chat:message:v1", &words, &facts)
                    .map(|b| b.draft);
                if let Some(d) = self.drafted(d) {
                    let st = sign(&self.people[by], &d).await;
                    self.messages.push((id(&st), room, by));
                    self.send(st).await;
                }
            }
            // A report of a message.
            3 | 4 => {
                let Some((item, of, author)) = self.d.one(&self.messages).copied() else {
                    return;
                };
                let author = self.people[author].pen.iss.clone();
                let flag = Flag {
                    item: &item.0,
                    after: &[],
                    author: &author,
                    class: "reported",
                };
                let d = content_class_flag(&self.people[by].pen, &act, &flag);
                if let Some(d) = self.drafted(d) {
                    let st = sign(&self.people[by], &d).await;
                    if of == room {
                        self.acts.push((id(&st), room));
                    }
                    self.send(st).await;
                }
            }
            // An objection to an act, stated in this room whatever room the act is of.
            5 | 6 => {
                let Some((of, _)) = self.d.one(&self.acts).copied() else {
                    return;
                };
                let d = objection_raised(&self.people[by].pen, &act, &of.0, None);
                if let Some(d) = self.drafted(d) {
                    let st = sign(&self.people[by], &d).await;
                    self.send(st).await;
                }
            }
            // A window over an act, and its landing.
            7 | 8 => {
                let Some((of, r)) = self.d.one(&self.acts).copied() else {
                    return;
                };
                let d = window_held(&self.people[by].pen, &in_room, &of.0, at);
                if let Some(d) = self.drafted(d) {
                    let st = sign(&self.people[by], &d).await;
                    self.held_windows.push((of, id(&st), by));
                    self.acts.push((id(&st), r));
                    self.send(st).await;
                }
            }
            9 => {
                let Some((of, held, by)) = self.d.one(&self.held_windows).copied() else {
                    return;
                };
                let d = window_landing(
                    &self.people[by].pen,
                    &in_room,
                    Landing::Landed,
                    &of.0,
                    &held.0,
                    &[],
                    at + 200_000_000,
                );
                if let Some(d) = self.drafted(d) {
                    let st = sign(&self.people[by], &d).await;
                    self.send(st).await;
                }
            }
            // Somebody is asked in, says yes, and is let in.
            10..=12 => {
                let invited = self.people[any].pen.iss.clone();
                let d = propose_member(
                    &self.people[by].pen,
                    &invited,
                    &Proposal {
                        kind: GroupKind::Community,
                        group: &group,
                        head: &head.0,
                        role: None,
                        asserted_at_ms: at,
                        expires_at_ms: at + 86_400_000,
                        voice: RoomVoice::Public,
                        voice_entries: VoiceEntries::NoneCited,
                    },
                );
                let Some(d) = self.drafted(d) else { return };
                let prop = sign(&self.people[by], &d).await;
                self.acts.push((id(&prop), room));
                self.send(prop.clone()).await;
                let d = accept_invitation(
                    &self.people[any].pen,
                    GroupKind::Community,
                    &group,
                    &id(&prop).0,
                    None,
                    &RoomVoice::Public,
                    &[],
                    at + 1,
                );
                let Some(d) = self.drafted(d) else { return };
                let yes = sign(&self.people[any], &d).await;
                self.send(yes.clone()).await;
                let change = Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &invited,
                    head: &head.0,
                    further_heads: &[],
                    effective_at_ms: at + 2,
                    asserted_at_ms: at + 2,
                    voice: RoomVoice::Public,
                    voice_entries: VoiceEntries::NoneCited,
                };
                let voices = self.rooms[room].seated.clone();
                let first = &self.people[voices[0]].pen;
                let d = counted_widening(first, &change, &id(&yes).0, None, at + 2);
                let Some(d) = self.drafted(d) else { return };
                let new = self.voiced(&d, &voices, false).await;
                self.acts.push((new, room));
                self.rooms[room].heads.push(new);
                if !self.rooms[room].seated.contains(&any) {
                    self.rooms[room].seated.push(any);
                }
            }
            // Somebody is put out.
            13 => {
                let voices: Vec<usize> = self.rooms[room].seated.clone();
                if voices.len() < 3 {
                    return;
                }
                let gone = self.people[by].pen.iss.clone();
                let change = Change {
                    kind: GroupKind::Community,
                    group: &group,
                    member: &gone,
                    head: &head.0,
                    further_heads: &[],
                    effective_at_ms: at,
                    asserted_at_ms: at,
                    voice: RoomVoice::Public,
                    voice_entries: VoiceEntries::NoneCited,
                };
                let voices: Vec<usize> = voices.into_iter().filter(|n| *n != by).collect();
                let d = counted_removal(&self.people[voices[0]].pen, &change, at, &[], None);
                let Some(d) = self.drafted(d) else { return };
                let new = self.voiced(&d, &voices, false).await;
                self.acts.push((new, room));
                self.rooms[room].heads.push(new);
                self.rooms[room].seated.retain(|n| *n != by);
            }
            // Somebody leaves.
            14 => {
                if self.rooms[room].seated.len() < 2 {
                    return;
                }
                let d = resign(
                    &self.people[by].pen,
                    GroupKind::Community,
                    &group,
                    &ResignRefs::PublicRoom {
                        head: &head.0,
                        voice: None,
                        cites: &[],
                        trusted_through: &[],
                    },
                    None,
                    at,
                );
                let Some(d) = self.drafted(d) else { return };
                let st = sign(&self.people[by], &d).await;
                self.send(st).await;
                self.rooms[room].seated.retain(|n| *n != by);
            }
            // A duty is given.
            15 | 16 => {
                let holder = self.rooms[room].seated[0];
                let delegate = self.people[by].pen.iss.clone();
                let d = duty_conferral(
                    &self.people[holder].pen,
                    &DutyConferral {
                        room: &group,
                        delegate: &delegate,
                        duty: "moderate",
                        head: &head.0,
                        valid_until_ms: None,
                        asserted_at_ms: at,
                        voice_entries: VoiceEntries::NoneCited,
                    },
                );
                let Some(d) = self.drafted(d) else { return };
                let given = self.voiced(&d, &[holder, by], false).await;
                self.acts.push((given, room));
            }
            // A person adds a device to their list.
            17..=19 => {
                let dev = who(&mut self.d).await;
                let owner = &self.people[any].pen;
                let rec = key_record(&KeyRecord {
                    key: &dev.key,
                    identity_types: &["user"],
                    asserted_at_ms: at,
                    valid_until_ms: None,
                    evidence: None,
                    room: None,
                    issuer: Some(&owner.iss),
                })
                .expect("record");
                let list = self.lists[any];
                let occ = occurrence(
                    owner,
                    &Occurrence {
                        kind: OccurrenceKind::DeviceUnderPerson {
                            bound_key_types: &["user"],
                        },
                        identity_key_id: &owner.iss,
                        occurrence_key_id: &dev.pen.iss,
                        device_class: "phone",
                        asserted_at_ms: at + 1,
                        valid_until_ms: None,
                        hardware_attestation: None,
                        encryption_pubkeys: None,
                        transport: None,
                        dial_hints: &[],
                        head: &list.0,
                        further_heads: &[],
                        cites: &[],
                        room_binding_xwing_pubkey: None,
                        for_key_id: None,
                        at: BindingScope::SelfScope,
                    },
                );
                let Some(occ) = self.drafted(occ) else { return };
                let rec = sign(&dev, &rec).await;
                let one = sign(&self.people[any], &occ).await;
                let two = further_voice(&one, &dev.pen).expect("voice");
                let two = sign(&dev, &two).await;
                self.lists[any] = id(&one);
                self.list_acts.push((id(&one), any));
                self.devices.push(Device {
                    owner: any,
                    added: id(&one),
                    record: id(&rec),
                    who: dev,
                });
                for st in [rec, one, two] {
                    self.send(st).await;
                }
            }
            // A person puts a device off their list.
            20 => {
                if self.devices.is_empty() {
                    return;
                }
                let n = self.d.below(self.devices.len());
                let dev = &self.devices[n];
                let owner = dev.owner;
                let list = self.lists[owner];
                let further: Vec<[u8; 32]> =
                    [dev.added.0].into_iter().filter(|a| *a != list.0).collect();
                let d = evict_device(
                    &self.people[owner].pen,
                    &Eviction {
                        placement: GrantPlacement::SelfScope,
                        identity_key_id: &self.people[owner].pen.iss,
                        occurrence_key_id: &dev.who.pen.iss,
                        author: None,
                        for_key_id: None,
                        revoked_at_ms: at,
                        effective_at_ms: at,
                        head: &list.0,
                        further_heads: &[],
                        cites: &further
                            .iter()
                            .copied()
                            .chain([dev.record.0])
                            .collect::<Vec<_>>(),
                        trusted_through: &[],
                        asserted_at_ms: at,
                    },
                );
                let Some(d) = self.drafted(d) else { return };
                let st = sign(&self.people[owner], &d).await;
                self.list_acts.push((id(&st), owner));
                self.lists[owner] = id(&st);
                self.send(st).await;
            }
            // A device votes on a change of its person's list, or holds its window.
            21 | 22 => {
                let Some((of, owner)) = self.d.one(&self.list_acts).copied() else {
                    return;
                };
                let voter = self.devices.iter().find(|d| d.owner == owner);
                let voter = voter.map_or(&self.people[owner], |d| &d.who);
                let person = self.people[owner].pen.iss.clone();
                let d = if self.d.in_100(50) {
                    let at_self = WindowAt {
                        cohort_scope: "self",
                        group: None,
                    };
                    window_held(&voter.pen, &at_self, &of.0, at)
                } else {
                    let state = if self.d.in_100(70) {
                        VoteState::Assent
                    } else {
                        VoteState::Raised
                    };
                    let dir = self.store.federation_directory();
                    let (pen, of) = (&voter.pen, &of.0);
                    let v = roster_vote(dir.as_ref(), pen, state, &person, of, &person, None, at);
                    v.await
                        .map_err(|e| Error::InvalidArgument(format!("{e:?}")))
                };
                match d {
                    Ok(d) => {
                        let st = voter.engine.sign_draft(&d).await.expect("sign");
                        self.send(st).await;
                    }
                    Err(e) => self.refused.push(format!("draft: {e}")),
                }
            }
            // A node gets an owner, or the owner takes it back.
            23 | 24 => {
                if self.d.in_100(30) {
                    let Some((st, owner)) = self.d.one(&self.bindings).cloned() else {
                        return;
                    };
                    let d = claim_withdraw(&self.people[owner].pen, &st, None, at);
                    let Some(d) = self.drafted(d) else { return };
                    let st = sign(&self.people[owner], &d).await;
                    self.send(st).await;
                    return;
                }
                let n = self.d.below(self.nodes.len());
                let scope = if self.d.in_100(50) {
                    BindingScope::SelfScope
                } else {
                    BindingScope::Federation
                };
                let infra = ["infra:serve".to_owned()];
                let node = self.nodes[n].pen.iss.clone();
                let d = owner_binding(&self.people[any].pen, &node, &infra, &scope, at);
                let Some(d) = self.drafted(d) else { return };
                let one = sign(&self.people[any], &d).await;
                let two = further_voice(&one, &self.nodes[n].pen).expect("voice");
                let two = sign(&self.nodes[n], &two).await;
                self.bindings.push((one.clone(), any));
                self.send(one).await;
                self.send(two).await;
            }
            // A person states their key anew: the record names the one before, as what it
            // renews or as its target.
            25 | 26 => {
                let p = &self.people[any];
                let old = self.records[any].0;
                let payload = self_key_record_payload(&p.key, &["user"], at, None, None);
                let mut payload = payload.expect("payload");
                if self.d.in_100(50) {
                    payload = key_record_naming(payload, &[old]).expect("payload");
                } else if let Value::Map(m) = &mut payload {
                    let target = Value::Map(vec![(Value::Text("target".into()), name_of(&old))]);
                    m.push((Value::Text("refs".into()), target));
                }
                let d = key_record_statement_draft(&p.key, &payload).expect("record");
                let st = sign(p, &d).await;
                self.records[any] = id(&st);
                self.send(st).await;
            }
            // A device puts its person's first key off the list, and a day later that lands. The
            // key goes on writing: what it signs afterwards undoes it.
            27 | 28 => {
                let Some(dev) = self.d.one(&self.devices) else {
                    return;
                };
                let (owner, added, record) = (dev.owner, dev.added.0, dev.record.0);
                let person = self.people[owner].pen.iss.clone();
                let seen = self.messages.iter().rev().find(|m| m.2 == owner);
                let seen = seen.map_or(self.records[owner].0, |m| m.0 .0);
                let pen = Pen {
                    kid: dev.who.pen.kid,
                    iss: person.clone(),
                };
                let ask = Eviction {
                    placement: GrantPlacement::SelfScope,
                    identity_key_id: &person,
                    occurrence_key_id: &person,
                    author: None,
                    for_key_id: None,
                    revoked_at_ms: at,
                    effective_at_ms: at,
                    head: &added,
                    further_heads: &[],
                    cites: &[record, added],
                    trusted_through: &[],
                    asserted_at_ms: at,
                };
                let at_self = WindowAt {
                    cohort_scope: "self",
                    group: None,
                };
                let ask = evict_device(&pen, &ask).expect("a removal");
                let ask = sign(&dev.who, &ask).await;
                let of = id(&ask).0;
                let held = window_held_citing(&dev.who.pen, &at_self, &of, &[seen], at + 1);
                let held = sign(&dev.who, &held.expect("held")).await;
                let end = at + 1 + 86_400_000;
                let (landed, waited) = (Landing::Landed, id(&held).0);
                let land = window_landing(&dev.who.pen, &at_self, landed, &of, &waited, &[], end);
                let land = sign(&dev.who, &land.expect("landed")).await;
                for st in [ask, held, land] {
                    self.send(st).await;
                }
            }
            // A message or a report is erased here.
            29 => {
                let messages = self.messages.iter().map(|m| m.0);
                let rows: Vec<RowId> = messages.chain(self.acts.iter().map(|a| a.0)).collect();
                if let Some(gone) = self.d.one(&rows).copied() {
                    let notice = hex::encode(self.d.seed());
                    let stub = self.d.in_100(50);
                    self.erase(&gone, notice, stub).await;
                }
            }
            // A device's key is ended by itself, or another room begins.
            _ => {
                if self.d.in_100(50) || self.devices.is_empty() {
                    return self.found().await;
                }
                let n = self.d.below(self.devices.len());
                let dev = &self.devices[n].who;
                let d = revoke_key(
                    &dev.pen,
                    &KeyRevocation {
                        revoked_key: &dev.pen.iss,
                        revoked_after_ms: None,
                        placement: GrantPlacement::Federation,
                        cites: &[],
                        trusted_through: &[],
                        asserted_at_ms: at,
                    },
                );
                match d {
                    Ok(d) => {
                        let st = dev.engine.sign_draft(&d).await.expect("sign");
                        self.send(st).await;
                    }
                    Err(e) => self.refused.push(format!("draft: {e}")),
                }
            }
        }
    }

    /// Drop the row `gone`, if it is held, under a tombstone. At times what a rule
    /// reads of it is kept (its stub), as where a small file is taken down.
    async fn erase(&self, gone: &RowId, notice: String, stub: bool) {
        let of = if stub { "ab".repeat(32) } else { gone.hex() };
        let plane = if stub {
            PurgePlane::Blob
        } else {
            PurgePlane::Attestation
        };
        let dir = self.store.federation_directory();
        let now = chrono::Utc::now();
        let done = PurgeExecution {
            notice_id: notice.clone(),
            selection_digest: "cd".repeat(32),
            claimant_key_id: self.people[0].pen.iss.clone(),
            legal_basis: "steward_purge".into(),
            record_count: 1,
            notice_jcs: "{}".into(),
            cosignatures_json: "[]".into(),
            executed_by: self.people[0].pen.iss.clone(),
            origin: "local".into(),
            executed_at: now,
            admitted_at: now,
            finalized_at: None,
        };
        let stone = PurgeTombstone {
            notice_id: notice.clone(),
            ordinal: 0,
            plane,
            record_ref: of.clone(),
            derived_from: None,
        };
        let put = dir.purge_put_execution(&done, &[stone]).await;
        put.expect("a tombstone");
        if stub {
            let dir = dir.as_ref();
            stub_inline_file_row(dir, gone, &of, &notice)
                .await
                .expect("dropped");
            return;
        }
        let dropped = dir.purge_drop_tombstoned_row(&gone.0, "attestation", &of, &notice, None);
        dropped.await.expect("dropped");
    }

    fn questions(&self) -> usize {
        2 * (self.people.len() + self.devices.len())
            + self.nodes.len()
            + self.rooms.len()
            + self.acts.len()
            + self.messages.len()
    }

    /// The answer to question `n`.
    async fn ask(&self, n: usize) -> String {
        let dir = self.store.federation_directory();
        let dir = dir.as_ref();
        let keys: Vec<&String> = self
            .people
            .iter()
            .chain(self.devices.iter().map(|d| &d.who))
            .map(|p| &p.pen.iss)
            .collect();
        let of_room = |r: Result<ciris_persist::ask::seats::ConcludedRoom, _>| match r {
            Ok(r) => {
                let rows: Vec<RowId> = r.presented().rows().iter().map(|r| r.id).collect();
                format!(
                    "{} {rows:?} {:?} {:?} {:?}",
                    hex::encode(r.over()),
                    r.roster(),
                    r.keys_of(),
                    r.removals()
                )
            }
            Err(e) => {
                let e: ciris_persist::ask::seats::AskError = e;
                format!("{e:?}")
            }
        };
        let mut n = n;
        if n < keys.len() {
            return format!("{:?}", person_of_key(dir, keys[n], Reader::Everyone).await);
        }
        n -= keys.len();
        if n < keys.len() {
            return format!("{:?}", person_keys(dir, keys[n]).await);
        }
        n -= keys.len();
        if n < self.nodes.len() {
            let node = &self.nodes[n].pen.iss;
            let about = rows_about_in_family(dir, OWNERSHIP, node).await;
            let about = about.expect("the bindings");
            let r = owner_reading(dir, node, &about, Reader::Everyone).await;
            return format!("{:?}", r.map(|r| r.owner));
        }
        n -= self.nodes.len();
        let gid = |r: usize| group_id32(&self.rooms[r].group).expect("group id");
        if n < self.rooms.len() {
            return of_room(concluded_room(dir, &gid(n)).await);
        }
        n -= self.rooms.len();
        if n < self.acts.len() {
            let (row, room) = self.acts[n];
            return of_room(concluded_room_with(dir, &gid(room), vec![row]).await);
        }
        n -= self.acts.len();
        let (row, _, by) = self.messages[n % self.messages.len().max(1)];
        let key = &self.people[by].pen.iss;
        format!("{:?}", person_at(dir, key, &row).await)
    }

    async fn all(&self) -> Vec<String> {
        let mut out = vec![];
        for n in 0..self.questions() {
            out.push(self.ask(n).await);
        }
        out
    }
}

/// One world, row by row. Returns how many readings were given out as they were kept.
/// What happened in a world, by name: the rows kept of each family (of a window, by its state),
/// the rooms where somebody was put out, and what became of the kept readings.
type Happened = std::collections::BTreeMap<String, u64>;

/// A room asked again after a row of the seat law was stored, and nothing was made anew. Seen
/// only where kept readings are not checked, for the check makes them anew.
const ACROSS: &str = "rooms given as kept across a row of the seat law";

/// What two worlds of 60 steps bring at least: about half of what they brought when this was
/// written. Fewer worlds or steps (`KEPT_WORLDS`, `KEPT_STEPS`) do not reach it.
const FLOORS: [(&str, u64); 15] = [
    ("readings given as kept", 400),
    ("readings made", 400),
    ("changes that ended all: a row gone", 2),
    ("answers looked at", 4_000),
    ("rooms read", 5),
    ("removals in force", 2),
    ("group:roster", 5),
    ("membership:.stage", 17),
    ("identity:occurrence", 8),
    ("identity:occurrence_revocation", 3),
    ("key:record", 18),
    ("key:revocation", 4),
    ("objection:.state", 4),
    ("window held", 4),
    ("window landed", 2),
];

/// Each thing the worlds are about happened so often at least: a world in which nothing happens
/// shows nothing.
fn at_least(happened: &Happened, floors: &[(&str, u64)]) {
    println!("{happened:#?}");
    for (what, floor) in floors {
        let n = happened.get(*what).copied().unwrap_or(0);
        assert!(
            n >= *floor,
            "{what}: {n} times, and {floor} are wanted: too little was checked"
        );
    }
}

async fn happened(w: &World, h: &mut Happened) {
    let dir = w.store.federation_directory();
    let mut rows: Vec<RowId> = w.journal.iter().map(|st| id(st)).collect();
    rows.sort_unstable();
    rows.dedup();
    for row in rows {
        let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), &row).await else {
            continue;
        };
        let state = r.payload.as_ref().and_then(|p| p.get_text("dimension"));
        let state = state.and_then(Value::as_text).unwrap_or_default();
        let state = state
            .strip_prefix("window:")
            .and_then(|d| d.split(':').next());
        let what = state.map_or_else(|| r.family.clone(), |s| format!("window {s}"));
        *h.entry(what).or_default() += 1;
    }
    for room in &w.rooms {
        let Some(gid) = group_id32(&room.group) else {
            continue;
        };
        if let Ok(r) = concluded_room(dir.as_ref(), &gid).await {
            *h.entry("rooms read".into()).or_default() += 1;
            *h.entry("removals in force".into()).or_default() += r.removals().len() as u64;
        }
    }
}

async fn a_world(number: u64, steps: usize, h: &mut Happened) {
    let every = std::env::var_os("KEPT_EVERY").is_some();
    let mut w = World::new(number).await;
    let before = counters();
    for _ in 0..steps {
        w.step().await;
        if w.d.in_100(30) {
            w.one_comes_late().await;
        }
        // Every room after every row, and now and then a question of any kind. What is given
        // out as kept is made again and compared (the check this test switches on).
        let first_room = 2 * (w.people.len() + w.devices.len()) + w.nodes.len();
        for room in 0..w.rooms.len() {
            w.asked_at.resize(w.rooms.len(), None);
            let before = counters();
            w.ask(first_room + room).await;
            let after = counters();
            let last = w.asked_at[room].replace(w.seat_rows);
            let anew = after.seat_gathers - before.seat_gathers;
            // A room that is not known yet is answered with neither.
            let kept = after.seat_sets_shared > before.seat_sets_shared;
            if kept && anew == 0 && last.is_some_and(|n| n < w.seat_rows) {
                *h.entry(ACROSS.into()).or_default() += 1;
            }
        }
        for _ in 0..3 {
            let n = w.d.next() as usize % w.questions();
            w.ask(n).await;
        }
        if every {
            w.all().await;
        }
    }
    while !w.late.is_empty() {
        w.one_comes_late().await;
        let n = w.d.next() as usize % w.questions();
        w.ask(n).await;
    }
    let kept = w.all().await;
    let after = counters();
    forget_kept_for_tests();
    assert_eq!(
        kept,
        w.all().await,
        "world {number}: a kept reading is out of date"
    );
    let dir = w.store.federation_directory();
    let looked = answers_touch_their_questions(dir.as_ref()).await;
    let looked = looked.unwrap_or_else(|e| panic!("world {number}: {e}"));
    let shared = after.seat_sets_shared - before.seat_sets_shared;
    println!(
        "world {number}: {} statements kept, {} refused; {} rooms, {} devices; {shared} readings given as kept, \
         {} gathered; {looked} answers looked at",
        w.kept,
        w.refused.len(),
        w.rooms.len(),
        w.devices.len(),
        after.seat_gathers - before.seat_gathers,
    );
    if std::env::var_os("KEPT_SHOW_REFUSED").is_some() {
        let mut why: std::collections::BTreeMap<String, usize> = Default::default();
        for r in &w.refused {
            *why.entry(r.chars().take(150).collect()).or_default() += 1;
        }
        println!("{why:#?}");
    }
    assert!(w.kept > steps, "world {number}: {:?}", w.refused);
    for (what, n) in [
        ("readings given as kept", shared),
        ("readings made", after.seat_gathers - before.seat_gathers),
        (
            "changes that ended all: a row gone",
            after.seat_ends_gone - before.seat_ends_gone,
        ),
        ("answers looked at", looked as u64),
    ] {
        *h.entry(what.into()).or_default() += n;
    }
    happened(&w, h).await;
}

/// A writer puts a world's statements in, and three readers ask beside it. Now and then all
/// wait, and what is kept is compared with nothing kept.
async fn readers_and_a_writer(number: u64, steps: usize, h: &mut Happened) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let mut w = World::new(number).await;
    for _ in 0..steps {
        w.step().await;
    }
    while !w.late.is_empty() {
        w.one_comes_late().await;
    }
    let journal = std::mem::take(&mut w.journal);
    w.store = who(&mut Dice(number ^ 0xfeed)).await.engine;
    forget_kept_for_tests();
    let w = Arc::new(w);
    let all_wait = Arc::new(tokio::sync::RwLock::new(()));
    let (stop, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    // The rows stored so far, and the questions during which one was stored.
    let (stored, met) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let readers: Vec<_> = (0..3u64)
        .map(|r| {
            let (w, all_wait) = (w.clone(), all_wait.clone());
            let (stop, asked) = (stop.clone(), asked.clone());
            let (stored, met) = (stored.clone(), met.clone());
            tokio::spawn(async move {
                let mut d = Dice(number * 31 + r);
                while !stop.load(Relaxed) {
                    let _reads = all_wait.read().await;
                    let before = stored.load(Relaxed);
                    w.ask(d.below(w.questions())).await;
                    asked.fetch_add(1, Relaxed);
                    met.fetch_add(usize::from(stored.load(Relaxed) > before), Relaxed);
                }
            })
        })
        .collect();
    let before = counters();
    for (i, st) in journal.iter().enumerate() {
        let _ = w.store.put_edition2_statement(st, None).await;
        stored.fetch_add(1, Relaxed);
        if i % 9 == 8 || i + 1 == journal.len() {
            let _alone = all_wait.write().await;
            let kept = w.all().await;
            forget_kept_for_tests();
            assert_eq!(kept, w.all().await, "world {number}, after row {i}");
        }
    }
    stop.store(true, Relaxed);
    for r in readers {
        r.await.expect("a reader");
    }
    let (rows, asked) = (journal.len(), asked.load(Relaxed));
    let shared = counters().seat_sets_shared - before.seat_sets_shared;
    println!("world {number}: {rows} rows, {asked} questions beside them, {shared} readings given as kept");
    assert!(asked > rows && shared > 0, "nobody read beside the writer");
    for (what, n) in [
        (
            "questions during which a row was stored",
            met.load(Relaxed) as u64,
        ),
        ("readings given as kept", shared),
    ] {
        *h.entry(what.into()).or_default() += n;
    }
}

/// The same worlds as [`a_kept_reading_is_what_the_store_gives_now`], step for step, without its
/// check: that a reading STANDS while rows of the seat law come that it did not ask for. There
/// each reading that is given here is compared. The check is switched on for a whole process, so
/// this one runs in a process of its own.
#[test]
fn a_reading_stands_while_rows_come_that_it_did_not_ask_for() {
    const ALONE: &str = "KEPT_READINGS_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let name = "a_reading_stands_while_rows_come_that_it_did_not_ask_for";
        let ran = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", name, "--nocapture"])
            .env(ALONE, "1")
            .env_remove("CIRIS_PERSIST_CHECK_KEPT_SETS")
            .status()
            .expect("a process");
        assert!(ran.success(), "see above");
        return;
    }
    big_stack::big(|| async {
        let mut h = Happened::new();
        for n in 1..3 {
            a_world(n, 60, &mut h).await;
        }
        at_least(&h, &FLOORS);
        at_least(&h, &[(ACROSS, 20)]);
    });
}

/// The worlds and the steps, of the environment or these. What is kept is the process's: one
/// test runs at a time.
fn worlds<F, Fut>(of: std::ops::Range<u64>, steps: usize, run: F)
where
    F: FnOnce(std::ops::Range<u64>, usize) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Read once, at the first kept reading.
    std::env::set_var("CIRIS_PERSIST_CHECK_KEPT_SETS", "1");
    let var = |k: &str| std::env::var(k).ok();
    let steps = var("KEPT_STEPS")
        .and_then(|s| s.parse().ok())
        .unwrap_or(steps);
    let of = var("KEPT_WORLDS").map_or(of, |s| {
        let (a, b) = s.split_once("..").expect("KEPT_WORLDS=1..5");
        a.parse().expect("a number")..b.parse().expect("a number")
    });
    big_stack::big(move || run(of, steps));
}

#[test]
fn a_kept_reading_is_what_the_store_gives_now() {
    worlds(1..3, 60, |worlds, steps| async move {
        let mut h = Happened::new();
        for n in worlds {
            a_world(n, steps, &mut h).await;
        }
        at_least(&h, &FLOORS);
    });
}

#[test]
fn a_reading_begun_before_a_change_is_not_kept_after_it() {
    worlds(1..2, 40, |worlds, steps| async move {
        let mut h = Happened::new();
        for n in worlds {
            readers_and_a_writer(n, steps, &mut h).await;
        }
        // One world of 40 steps at least.
        at_least(
            &h,
            &[
                ("questions during which a row was stored", 30),
                ("readings given as kept", 200),
            ],
        );
    });
}
