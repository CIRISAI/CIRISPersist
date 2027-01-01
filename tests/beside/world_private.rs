//! Private rooms: their members act under keys made for the room alone, each a
//! voice with a list of its own. And what a room keeps secret with: key grants
//! by epoch, and MLS rows. The secrets themselves are random bytes: Persist
//! opens none of them.

use super::{group_kind, ref32, Actor, Kind, Room, World, WORDS};
use ciris_crypto::composite::CompositeSigningKey;
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, leaf_vouch_withdraw, welcome, CommitFacts, CommitMls,
    KeyPackageFacts, LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts, KEM_XWING_PUBKEY_LEN,
};
use ciris_persist::ask::produce::{
    forward_grant, found_room, further_voice, key_grant, key_record, occurrence, owner_binding,
    BindingScope, Founder, Founding, GrantAt, GrantAxis, GrantTo, GroupKind, KeyRecord, Occurrence,
    OccurrenceKind, Pen, RoomKeyFacts, RoomVoice, WRAP_ALGORITHMS,
};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::group_id::derive_group_id;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable::{digest_of, with_disclosures, TAG_REDACTED_ELEMENT};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::seat_commitment;
use ciris_verify_core::edition2::{identity_ref, thumbprint};

/// The privacy a row of a room states: the voice head, in a private room.
pub fn said(voice: &Option<[u8; 32]>) -> RoomVoice<'_> {
    voice.as_ref().map_or(RoomVoice::Public, RoomVoice::Private)
}

fn scope(kind: GroupKind, group: &str) -> BindingScope<'_> {
    if kind == GroupKind::Family {
        BindingScope::Family(group)
    } else {
        BindingScope::Community(group)
    }
}

impl World {
    /// The head of `who`'s list, where the room is private.
    pub(super) fn voice_head(&self, room: usize, who: usize) -> Option<[u8; 32]> {
        self.rooms[room]
            .private
            .then(|| *ref32(&self.actors[who].list_head))
    }

    /// A key for one room, of `person`; `voice`: a further key of that voice.
    /// The new actor and its record.
    fn key_for_room(
        &mut self,
        (kind, group): (GroupKind, &str),
        key: CompositeSigningKey,
        person: usize,
        voice: Option<usize>,
    ) -> (usize, RowId) {
        let kid = thumbprint(key.public_key());
        let person = self.actors[person].pen.iss.clone();
        let nonce = self.rng.array();
        let commitment = seat_commitment(group, &kid, &person, &nonce).expect("a commitment");
        let kem = self.rng.bytes(KEM_XWING_PUBKEY_LEN);
        let voice = voice.map(|v| self.actors[v].pen.iss.clone());
        let at = self.lately();
        let d = key_record(&KeyRecord {
            key: key.public_key(),
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: group,
                kind,
                kem_xwing_pubkey: &kem,
                seat_commitment: &commitment,
                voice: voice.as_deref(),
            }),
            issuer: None,
        })
        .expect("a room key's record");
        let st = d.assemble(key.sign(&d.sig_structure).expect("sign"));
        let record = RowId::of_statement(&st).expect("row id");
        self.push("a room key's record", &st);
        self.actors.push(Actor {
            key,
            pen: Pen {
                kid,
                iss: identity_ref(&kid),
            },
            record,
            of: None,
            list_head: record,
            cites: vec![record.0],
            node: false,
            devices: Vec::new(),
        });
        (self.actors.len() - 1, record)
    }

    fn fresh_key(&mut self) -> CompositeSigningKey {
        CompositeSigningKey::from_seeds(&self.rng.array(), &self.rng.array())
    }

    /// A room key for `person` in the private room `r`.
    pub(super) fn room_key(&mut self, r: usize, person: usize) -> usize {
        let key = self.fresh_key();
        let (kind, group) = (self.rooms[r].kind, self.rooms[r].group.clone());
        self.key_for_room((kind, &group), key, person, None).0
    }

    pub(super) fn make_private_room(&mut self) {
        let kind = group_kind(self.rng.below(4));
        let person = *self.rng.of(&self.persons);
        let key = self.fresh_key();
        let iss = identity_ref(&thumbprint(key.public_key()));
        let at = self.lately();
        let nonce = self.rng.array();
        let word = if kind == GroupKind::Family {
            "family"
        } else {
            "community"
        };
        let group = derive_group_id(word, &[iss.as_str()], at, &nonce);
        let (who, record) = self.key_for_room((kind, &group), key, person, None);
        let pen = self.actors[who].pen.clone();
        let founders = [Founder {
            key: iss.clone(),
            role: None,
        }];
        let holder = [iss.as_str()];
        let duties: [(&str, &[&str]); 3] = [
            ("moderate", &holder),
            ("review", &holder),
            ("takedown", &holder),
        ];
        let name = format!("{}-{}", self.rng.of(&WORDS), self.rng.below(1000));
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
                consensus_protocol: "majority",
                founded_at_ms: at,
                nonce: &nonce,
                membership: Some("private"),
                cites: &[record.0],
                voice: Some(&record.0),
            },
        )
        .expect("a private room is founded");
        assert_eq!(f.group, group, "the room's id is the one its key names");
        let st = self.sign(who, &f.draft);
        let id = RowId::of_statement(&st).expect("row id");
        self.push("a private room is founded", &st);
        self.rooms.push(Room {
            kind,
            private: true,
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
            members: vec![who],
            content: Vec::new(),
        });
        let r = self.rooms.len() - 1;
        self.row(&st, "group:roster:v1", Kind::Other, who, Some(r));
        // The key owns a node in the room: often the one of the test.
        if self.rng.chance(70) {
            let node = match self.nodes.len() as u64 {
                0 => 0,
                k if self.rng.chance(50) => {
                    self.nodes[usize::try_from(self.rng.below(k)).expect("index")]
                }
                _ => 0,
            };
            let to = self.actors[node].pen.clone();
            let at = self.now();
            let d = owner_binding(
                &pen,
                &to.iss,
                &["infra:serve".to_owned()],
                &scope(kind, &self.rooms[r].group),
                at,
            )
            .expect("a binding in the room");
            let st = self.sign(who, &d);
            self.push("a room key owns a node in the room", &st);
            self.voice("the node's voice on its binding", &st, node, &to);
        }
    }

    /// A further key of a voice in a private room, added to its list there.
    pub(super) fn make_room_device(&mut self) {
        let private: Vec<usize> = (0..self.rooms.len())
            .filter(|r| self.rooms[*r].private && !self.rooms[*r].members.is_empty())
            .collect();
        if private.is_empty() {
            return;
        }
        let r = *self.rng.of(&private);
        let voice = *self.rng.of(&self.rooms[r].members);
        let (kind, group) = (self.rooms[r].kind, self.rooms[r].group.clone());
        let person = *self.rng.of(&self.persons);
        let key = self.fresh_key();
        let (dev, record) = self.key_for_room((kind, &group), key, person, Some(voice));
        let pen = self.actors[voice].pen.clone();
        let dev_iss = self.actors[dev].pen.iss.clone();
        let head = self.actors[voice].list_head;
        let kem = self.rng.bytes(KEM_XWING_PUBKEY_LEN);
        let at = self.now();
        let d = occurrence(
            &pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &pen.iss,
                occurrence_key_id: &dev_iss,
                device_class: "phone",
                asserted_at_ms: at,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: ref32(&head),
                further_heads: &[],
                cites: &[record.0],
                room_binding_xwing_pubkey: Some(&kem),
                for_key_id: None,
                at: scope(kind, &group),
            },
        );
        let Ok(d) = d else { return };
        let st = self.sign(voice, &d);
        self.push("a voice adds a key in a private room", &st);
        // The new key speaks for itself, under its own name.
        let own = self.actors[dev].pen.clone();
        let b = further_voice(&st, &own).expect("further voice");
        let b = self.sign(dev, &b);
        self.push("the new room key's voice on its add", &b);
        let a = &mut self.actors[voice];
        a.list_head = RowId::of_statement(&st).expect("row id");
        a.cites.push(record.0);
        a.devices.push(dev);
    }

    /// Somebody of a room gives its members the key of an epoch.
    pub(super) fn make_key_grants(&mut self) {
        let r = self.a_room();
        let by = self.a_member(r);
        let (hand, pen) = self.hand(by);
        if self.rng.chance(60) {
            self.rooms[r].epoch += 1;
        }
        let voice = self.voice_head(r, by);
        let Room {
            kind,
            group,
            head,
            other,
            epoch,
            members,
            ..
        } = &self.rooms[r];
        let (kind, group, head, epoch) = (*kind, group.clone(), *head, *epoch);
        let further: Vec<[u8; 32]> = other.iter().map(|o| o.0).collect();
        let members = members.clone();
        let at = self.now();
        let mut given = Vec::new();
        for m in members {
            if self.rng.chance(15) {
                continue;
            }
            let a = &self.actors[m];
            // The voice's first key, or a later one of its list.
            let key = match a.devices.last() {
                Some(d) if self.rng.chance(40) => self.actors[*d].pen.iss.clone(),
                _ => a.pen.iss.clone(),
            };
            let (iss, list) = (a.pen.iss.clone(), a.list_head);
            let secret = self.rng.bytes(60);
            let d = key_grant(
                &pen,
                &GrantTo {
                    voice: &iss,
                    key: &key,
                    roster: &[list],
                },
                &GrantAxis::Epoch {
                    community: &group,
                    minter: &pen.iss,
                    epoch,
                },
                &match &voice {
                    Some(voice) => GrantAt::PrivateRoom {
                        kind,
                        id: &group,
                        head: ref32(&head),
                        further_heads: &further,
                        voice,
                    },
                    None => GrantAt::Room {
                        kind,
                        id: &group,
                        head: ref32(&head),
                        further_heads: &further,
                    },
                },
                WRAP_ALGORITHMS[usize::from(voice.is_some())],
                &secret,
                at,
            );
            let Ok(d) = d else { continue };
            let st = self.sign(hand, &d);
            self.row(&st, "key_grant", Kind::Other, by, Some(r));
            self.push("a member is given an epoch's key", &st);
            given.push((m, RowId::of_statement(&st).expect("row id")));
        }
        // A member hands it on to a further key of its own.
        for (m, grant) in given {
            let a = &self.actors[m];
            let most = usize::try_from(self.hands_on(1, 100)).expect("small");
            let devices: Vec<usize> = a.devices.iter().rev().take(most).copied().collect();
            if self.rng.chance(self.hands_on(40, 5)) {
                continue;
            }
            for dev in devices {
                let own = self.actors[m].pen.clone();
                let key = self.actors[dev].pen.iss.clone();
                let list = self.actors[m].list_head;
                let voice = self.voice_head(r, m);
                let secret = self.rng.bytes(60);
                let d = forward_grant(
                    &own,
                    &[],
                    &GrantTo {
                        voice: &own.iss,
                        key: &key,
                        roster: &[list],
                    },
                    &grant,
                    &GrantAxis::Epoch {
                        community: &group,
                        minter: &pen.iss,
                        epoch,
                    },
                    &match &voice {
                        Some(voice) => GrantAt::PrivateRoom {
                            kind,
                            id: &group,
                            head: ref32(&head),
                            further_heads: &further,
                            voice,
                        },
                        None => GrantAt::Room {
                            kind,
                            id: &group,
                            head: ref32(&head),
                            further_heads: &further,
                        },
                    },
                    WRAP_ALGORITHMS[usize::from(voice.is_some())],
                    &secret,
                    at,
                );
                let Ok(d) = d else { continue };
                let st = self.sign(m, &d);
                self.row(&st, "key_grant", Kind::Other, m, Some(r));
                self.push("a key is handed on to a further key", &st);
            }
        }
    }

    /// The rows of a room's MLS group.
    pub(super) fn make_mls(&mut self) {
        let r = self.a_room();
        let by = self.a_member(r);
        let (hand, pen) = self.hand(by);
        let voice = self.voice_head(r, by);
        let (kind, group, head) = (
            self.rooms[r].kind,
            self.rooms[r].group.clone(),
            self.rooms[r].head,
        );
        let further: Vec<[u8; 32]> = self.rooms[r].other.iter().map(|o| o.0).collect();
        let room = MlsRoom {
            kind,
            group: &group,
        };
        let at = self.now();
        let message = self.rng.bytes(80);
        let packages = self.rooms[r].packages.clone();
        let last = self.rooms[r].commits.last().copied();
        if self.rng.chance(35) {
            return self.make_leaf_vouch(r, by, (hand, &pen, voice));
        }
        let what = self.rng.below(10);
        if packages.is_empty() || what < 4 {
            let kem = self.rng.bytes(KEM_XWING_PUBKEY_LEN);
            let d = key_package(
                &pen,
                &KeyPackageFacts {
                    room,
                    message: &message,
                    voice: said(&voice),
                    suite: 77,
                    last_resort: self.rng.chance(20),
                    kem_xwing_pubkey: self.rng.chance(50).then_some(&kem[..]),
                    joined_at: last.as_ref().filter(|_| self.rng.chance(20)).map(ref32),
                    asserted_at_ms: at,
                },
            );
            let Ok(d) = d else { return };
            let st = self.sign(hand, &d);
            self.row(&st, "mls:key_package:v1", Kind::Other, by, Some(r));
            self.push("an MLS key package", &st);
            let id = RowId::of_statement(&st).expect("row id");
            self.rooms[r].packages.push((id, by));
            return;
        }
        let Some(last) = last.filter(|_| what >= 7) else {
            let (spent, owner) = *self.rng.of(&packages);
            // Now and then over the Commit before the last, so two stand.
            let commits = &self.rooms[r].commits;
            let back = usize::from(commits.len() > 1 && self.rng.chance(20));
            let prev = commits.iter().rev().nth(back).copied();
            // The Commit names the ends of vouches that none has named yet, or
            // passes them over: only an end it names binds it.
            let ends = std::mem::take(&mut self.rooms[r].unfollowed);
            let follows: Vec<[u8; 32]> = if self.rng.chance(70) {
                ends.iter().map(|e| e.0).collect()
            } else {
                Vec::new()
            };
            let d = commit(
                &pen,
                &CommitFacts {
                    room,
                    message: &message,
                    head: ref32(&head),
                    further_heads: &further,
                    prev: prev.as_ref().map(ref32),
                    further_prev: &[],
                    spends: &[spent.0],
                    follows: &follows,
                    mls: CommitMls { gen: 0, suite: 77 },
                    call: None,
                    tree: None,
                    voice: said(&voice),
                    asserted_at_ms: at,
                },
            );
            let Ok(d) = d else { return };
            let st = self.sign(hand, &d);
            self.row(&st, "mls:commit:v1", Kind::Other, by, Some(r));
            self.push("an MLS commit", &st);
            let id = RowId::of_statement(&st).expect("row id");
            self.rooms[r].commits.push(id);
            // The one who made it welcomes the owner of the package it spends.
            if self.rng.chance(60) {
                self.welcome(r, (hand, &pen, voice), owner, id);
            }
            return;
        };
        let (_, to) = *self.rng.of(&packages);
        self.welcome(r, (hand, &pen, voice), to, last);
    }

    /// `who` vouches for the leaf that one of their keys has in the room's group,
    /// for a term that is short now and then; or takes such a vouch back.
    fn make_leaf_vouch(
        &mut self,
        r: usize,
        who: usize,
        (hand, pen, voice): (usize, &Pen, Option<[u8; 32]>),
    ) {
        let room = &self.rooms[r];
        let (kind, group, private) = (room.kind, room.group.clone(), room.private);
        let at_room = MlsRoom {
            kind,
            group: &group,
        };
        let at = self.now();
        if !self.rooms[r].vouches.is_empty() && self.rng.chance(25) {
            let i = self.rng.usize(self.rooms[r].vouches.len());
            let (vouch, hand, pen) = self.rooms[r].vouches.remove(i);
            let Ok(d) = leaf_vouch_withdraw(&pen, &vouch, at_room, at) else {
                return;
            };
            let st = self.sign(hand, &d);
            self.push("a leaf vouch is taken back", &st);
            let id = RowId::of_statement(&st).expect("row id");
            self.rooms[r].unfollowed.push(id);
            return;
        }
        let term = if self.rng.chance(25) {
            60_000 + self.rng.below(3_600_000)
        } else {
            86_400_000 * (5 + self.rng.below(24))
        };
        let leaf = self.rng.bytes(32);
        let made = leaf_vouch(
            pen,
            &LeafVouchFacts {
                suite: 77,
                rooms: &[(&leaf, &group)],
                valid_from_ms: at.saturating_sub(1_000),
                valid_until_ms: at + term,
                placement: if private {
                    VouchPlacement::Room(at_room)
                } else {
                    VouchPlacement::SelfCollective
                },
                voice: said(&voice),
                asserted_at_ms: at,
            },
        );
        let Ok(made) = made else { return };
        // `leaf_vouch` draws its salt at random. One seed makes one world, so the
        // one entry is made blind again under a salt of the world.
        let old = &made.disclosures.disclosures[0];
        let Ok(Value::Array(entry)) = cde::decode(old) else {
            panic!("a disclosure is a list")
        };
        let entry = entry.into_iter().last().expect("its value");
        let salt = Value::Bytes(self.rng.bytes(16));
        let new = cde::encode(&Value::Array(vec![salt, entry]));
        let Ok(Value::Map(mut payload)) = cde::decode(&made.draft.payload) else {
            panic!("a payload is a map")
        };
        let leaves = payload
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("leaves"));
        leaves.expect("it has leaves").1 = Value::Array(vec![Value::Tag(
            TAG_REDACTED_ELEMENT,
            Box::new(Value::Bytes(digest_of(&new).to_vec())),
        )]);
        let payload = cde::encode(&Value::Map(payload));
        let protected = made.draft.protected.clone();
        let d = Draft {
            sig_structure: ciris_verify_core::edition2::sig_structure(&protected, &payload),
            protected,
            payload,
        };
        let bare = self.sign(hand, &d);
        self.row(&bare, "mls:leaf_vouch:v1", Kind::Other, who, Some(r));
        self.rooms[r]
            .vouches
            .push((bare.clone(), hand, pen.clone()));
        // Without its entry nobody can say which room it is for.
        let st = if self.rng.chance(90) {
            with_disclosures(&bare, &[new]).expect("with its entry")
        } else {
            bare
        };
        self.push("a leaf vouch", &st);
    }

    /// `pen` welcomes `to` into the group as the Commit `at` leaves it.
    fn welcome(
        &mut self,
        r: usize,
        (hand, pen, voice): (usize, &Pen, Option<[u8; 32]>),
        to: usize,
        at: RowId,
    ) {
        let member = self.actors[to].pen.iss.clone();
        // In the form of a sealed Welcome (its key's share, its words); nobody
        // can open it. One in ten is in no form.
        let sealed = Value::Array(vec![
            Value::Bytes(self.rng.bytes(1_120)),
            Value::Bytes(self.rng.bytes(80)),
        ]);
        let message = if self.rng.chance(10) {
            self.rng.bytes(80)
        } else {
            cde::encode(&sealed)
        };
        let d = welcome(
            pen,
            &WelcomeFacts {
                member: &member,
                message: &message,
                commit: ref32(&at),
                voice: said(&voice),
                asserted_at_ms: self.now(),
            },
        );
        let Ok(d) = d else { return };
        let st = self.sign(hand, &d);
        self.row(&st, "mls:welcome:v1", Kind::Other, hand, Some(r));
        self.push("an MLS welcome", &st);
    }
}
