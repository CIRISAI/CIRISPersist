//! v63.8.0 -- **a device's key comes off its list, and the room closes behind
//! it** (CC 3.3.6.4, CC 3.1.3.2, CC 4.4.3.22): the person's list, which an open
//! room reads (`device_removal_next`), and the voice's own list in a private
//! room, which a removal from the person's list does not touch
//! (`room_key_removal_next`).
//!
//! Three ways lead there: one key alone after its day; another key's signature
//! on the held request; another key's answer in a row of its own. Each is taken
//! for a further device and for the first one, the key the room seats.
//!
//! What a removal is for is read through the doors a host asks: the key is on no
//! reading of the list, the content key every member held is closed, the next
//! one is not granted to it, and the encrypted group is told to take its leaf
//! out. The person stays a member, and the members are not asked.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::key_grants::{grantable_all, mint_is_open, GrantSigner};
use ciris_persist::ask::mls::{MlsGroup, MlsState, Trees};
use ciris_persist::ask::moderation::object_to_removal;
use ciris_persist::ask::produce::mls::{
    commit, leaf_vouch, CommitFacts, CommitMls, LeafVouchFacts, MlsRoom, VouchPlacement,
};
use ciris_persist::ask::produce::{
    accept_invitation, claim_withdraw, claim_withdraw_voiced, counted_widening, evict_device,
    found_room, further_voice, key_grant, key_record, occurrence, propose_member, revoke_key,
    BindingScope, Change, Eviction, Founder, Founding, GrantAt, GrantAxis, GrantPlacement, GrantTo,
    GroupKind, KeyRecord, KeyRevocation, Occurrence, OccurrenceKind, Pen, Proposal, RoomKeyFacts,
    RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{
    concluded_room, device_removal_next, devices_of, group_id32, next_list_change,
    removal_requests_against, room_key_removal_next, wrap_set_to, Reader, RemovalStep,
};
use ciris_persist::federation::edition2::emit::{draft_row, key_record_draft, Draft};
use ciris_persist::federation::edition2::names::{names_of, RowId};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const DAY_MS: u64 = 86_400_000;
const KIND: GroupKind = GroupKind::Community;
const YES: &str = "objection:assent:v1";
const NO: &str = "objection:raised:v1";

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// One key with an engine of its own (used to sign only) and its record.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "table").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("table-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("table".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

async fn key() -> Person {
    person_at("sqlite::memory:", "user").await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row")
}

/// Which list the phone is on, and so which room this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    /// The person's own devices: an open room reads it.
    Devices,
    /// The voice's room keys in a private room.
    RoomKeys,
}

/// How a row signed by the first key of a list names its voice in the room.
fn voice(list: List, head: &RowId) -> RoomVoice<'_> {
    match list {
        List::Devices => RoomVoice::Public,
        List::RoomKeys => RoomVoice::Private(&head.0),
    }
}

/// Which device goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goes {
    /// The list's first key: the room seats the person, or the voice, by it.
    TheFirst,
    /// A further key.
    ThePhone,
}

/// A room of `a` (its founder) and `b`. `a` has a `phone` and, where asked for,
/// a `tablet`: further keys of the one list.
struct World {
    list: List,
    goes: Goes,
    a: Person,
    phone: Person,
    tablet: Person,
    b: Person,
    store: Engine,
    group: String,
    gid: [u8; 32],
    /// The record of `a`'s first key and of `b`'s: in a private room the head
    /// of their voice.
    head_a: RowId,
    head_b: RowId,
    /// The roster row that seats `b`.
    seated: RowId,
    /// The row that put the phone's key on the list.
    phone_add: RowId,
    /// A request's withdrawal in a private room, which is served to nobody yet.
    untold: std::sync::Mutex<BTreeSet<RowId>>,
}

/// The record of a further key of the list whose first key is `first`; in a
/// private room also of a first key (`first` is `None`).
fn key_of(list: List, p: &Person, group: &str, first: Option<&str>, at: u64) -> Draft {
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &p.pen.kid, &p.pen.iss, &fresh())
            .expect("commitment");
    let room = RoomKeyFacts {
        room: group,
        kind: KIND,
        kem_xwing_pubkey: &[0x42u8; 1216],
        seat_commitment: &commitment,
        voice: first,
    };
    let in_room = list == List::RoomKeys;
    key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: in_room.then_some(room),
        issuer: first.filter(|_| !in_room),
    })
    .expect("key record")
}

async fn world(dsn: &str, list: List, goes: Goes, tablet_too: bool) -> World {
    let (a, b, phone, tablet) = (key().await, key().await, key().await, key().await);
    let store = person_at(dsn, "node").await.engine;
    let nonce = fresh();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        1_000,
        &nonce,
    );
    let (head_a, head_b) = match list {
        List::Devices => (keep(&store, &a.record).await, keep(&store, &b.record).await),
        List::RoomKeys => (
            put(&store, &a, &key_of(list, &a, &group, None, 900)).await,
            put(&store, &b, &key_of(list, &b, &group, None, 1_100)).await,
        ),
    };
    let private = list == List::RoomKeys;
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: Some("founder".into()),
    }];
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let cites = [head_a.0];
    let f = found_room(
        &a.pen,
        &Founding {
            kind: KIND,
            name: "chat",
            founders: &founders,
            duty_holders: &[("moderate", &holders)],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: private.then_some("private"),
            cites: if private { &cites } else { &[] },
            voice: private.then_some(&head_a.0),
        },
    )
    .expect("a room");
    assert_eq!(f.group, group);
    let founding = put(&store, &a, &f.draft).await;
    let ask = propose_member(
        &a.pen,
        &b.pen.iss,
        &Proposal {
            voice_entries: VoiceEntries::NoneCited,
            kind: KIND,
            group: &group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 1_200 + 7 * DAY_MS,
            voice: voice(list, &head_a),
        },
    )
    .expect("proposal");
    let ask = put(&store, &a, &ask).await;
    let yes = accept_invitation(
        &b.pen,
        KIND,
        &group,
        &ask.0,
        None,
        &voice(list, &head_b),
        1_300,
    );
    let yes = put(&store, &b, &yes.expect("acceptance")).await;
    let change = Change {
        voice_entries: VoiceEntries::NoneCited,
        kind: KIND,
        group: &group,
        member: &b.pen.iss,
        head: &founding.0,
        further_heads: &[],
        effective_at_ms: 1_400,
        asserted_at_ms: 1_400,
        voice: voice(list, &head_a),
    };
    let wid = counted_widening(&a.pen, &change, &yes.0, None, 1_400).expect("widening");
    let seated = put(&store, &a, &wid).await;
    let mut w = World {
        list,
        goes,
        gid: group_id32(&group).expect("a group id"),
        a,
        phone,
        tablet,
        b,
        store,
        group,
        head_a,
        head_b,
        seated,
        phone_add: seated,
        untold: std::sync::Mutex::default(),
    };
    w.phone_add = w.add(&w.phone, &[], 2_000).await;
    if tablet_too {
        w.add(&w.tablet, &[&w.phone], 2_500).await;
    }
    w
}

async fn put(store: &Engine, by: &Person, d: &Draft) -> RowId {
    let st = by.engine.sign_draft(d).await.expect("sign");
    keep(store, &st).await
}

async fn keep(store: &Engine, st: &[u8]) -> RowId {
    store
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("the door keeps it: {e:?}"));
    row(st)
}

impl World {
    /// The device that goes, and the one that asks for it.
    fn who(&self) -> (&Person, &Person) {
        match self.goes {
            Goes::TheFirst => (&self.a, &self.phone),
            Goes::ThePhone => (&self.phone, &self.a),
        }
    }

    /// `p` signing as `a`: the person, or the voice.
    fn as_a(&self, p: &Person) -> Pen {
        Pen {
            kid: p.pen.kid,
            iss: self.a.pen.iss.clone(),
        }
    }

    /// `by` asks for `new` to join the list, and `new` accepts.
    async fn ask_for(&self, by: &Person, new: &Person, at: u64) -> Vec<u8> {
        let first = &self.a.pen.iss;
        let rec = key_of(self.list, new, &self.group, Some(first), at);
        let rec = put(&self.store, new, &rec).await;
        let dir = self.store.federation_directory();
        let c = next_list_change(dir.as_ref(), first, &by.pen.iss, &[])
            .await
            .expect("what the change names");
        let mut cites = c.cites;
        cites.push(rec.0);
        let d = occurrence(
            &self.as_a(by),
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: first,
                occurrence_key_id: &new.pen.iss,
                device_class: "phone",
                asserted_at_ms: at + 100,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &c.head,
                further_heads: &c.further_heads,
                cites: &cites,
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: match self.list {
                    List::Devices => BindingScope::SelfScope,
                    List::RoomKeys => BindingScope::Community(&self.group),
                },
            },
        )
        .expect("occurrence draft");
        let st = by.engine.sign_draft(&d).await.expect("sign");
        keep(&self.store, &st).await;
        let own = further_voice(&st, &new.pen).expect("voice");
        put(&self.store, new, &own).await;
        st
    }

    /// `new` joins the list: asked for by its first key, voiced by `others`.
    async fn add(&self, new: &Person, others: &[&Person], at: u64) -> RowId {
        let st = self.ask_for(&self.a, new, at).await;
        for o in others {
            let more = further_voice(&st, &self.as_a(o)).expect("voice");
            put(&self.store, o, &more).await;
        }
        assert!(self.keys().await.contains(&new.pen.iss), "on the list");
        row(&st)
    }

    /// The keys of the list, as everybody reads them.
    async fn keys(&self) -> BTreeSet<String> {
        let dir = self.store.federation_directory();
        let l = devices_of(dir.as_ref(), &self.a.pen.iss, false, Reader::Everyone);
        l.await.expect("list").into_iter().map(|d| d.key).collect()
    }

    /// The next step of `by` against the device that goes.
    async fn next(&self, by: &Person, at: u64) -> RemovalStep {
        let dir = self.store.federation_directory();
        let (dir, at) = (dir.as_ref(), at as i64);
        let (first, goes) = (&self.a.pen.iss, &self.who().0.pen.iss);
        let room = (KIND, self.group.as_str());
        match self.list {
            List::Devices => device_removal_next(dir, first, goes, &by.pen, &[], at).await,
            List::RoomKeys => room_key_removal_next(dir, room, first, goes, &by.pen, &[], at).await,
        }
        .expect("the next step")
    }

    /// `b`'s epoch 1, granted to every key of the room.
    async fn grant_epoch_1(&self) {
        let dir = self.store.federation_directory();
        let all = wrap_set_to(dir.as_ref(), &self.gid)
            .await
            .expect("wrap set");
        for to in &all {
            let g = key_grant(
                &self.b.pen,
                &to.grant_to(),
                &GrantAxis::Epoch {
                    community: &self.group,
                    minter: &self.b.pen.iss,
                    epoch: 1,
                },
                &self.in_the_room(&self.seated, &[]),
                "xwing_hpke_aes256_gcm_hkdf_sha256",
                b"wrapped",
                4_000,
            )
            .expect("grant draft");
            put(&self.store, &self.b, &g).await;
        }
    }

    /// `b` gives its epoch 2 to whom it is told to, naming what it is told to
    /// name. The keys it went to.
    async fn grant_epoch_2_as_told(&self, at: u64) -> BTreeSet<String> {
        let dir = self.store.federation_directory();
        let me = &self.b.pen.iss;
        let signer = GrantSigner { voice: me, key: me };
        let held = [(me.clone(), 1), (me.clone(), 2)];
        let told = grantable_all(dir.as_ref(), &self.group, &held, signer).await;
        let told = told.expect("read");
        let two = told.mints.iter().find(|m| m.epoch == 2).expect("epoch 2");
        for r in &two.to {
            let mut roster = r.to.roster_heads.clone();
            roster.extend(&told.signer_roster_heads);
            roster.extend(&r.cite);
            roster.sort_unstable();
            roster.dedup();
            let further: Vec<[u8; 32]> = r.further_heads.iter().map(|h| h.0).collect();
            let head = r.head.expect("a head that seats both");
            let g = key_grant(
                &self.b.pen,
                &GrantTo {
                    voice: &r.to.voice,
                    key: &r.to.key,
                    roster: &roster,
                },
                &GrantAxis::Epoch {
                    community: &self.group,
                    minter: me,
                    epoch: 2,
                },
                &self.in_the_room(&head, &further),
                "xwing_hpke_aes256_gcm_hkdf_sha256",
                b"wrapped",
                at,
            )
            .expect("grant draft");
            put(&self.store, &self.b, &g).await;
        }
        let then = grantable_all(dir.as_ref(), &self.group, &held, signer).await;
        let then = then.expect("read");
        assert!(then.mints.is_empty(), "everybody has it: {then:?}");
        two.to.iter().map(|r| r.to.key.clone()).collect()
    }

    /// Where a grant of `b` stands.
    fn in_the_room<'a>(&'a self, head: &'a RowId, further: &'a [[u8; 32]]) -> GrantAt<'a> {
        match self.list {
            List::Devices => GrantAt::Room {
                kind: KIND,
                id: &self.group,
                head: &head.0,
                further_heads: further,
            },
            List::RoomKeys => GrantAt::PrivateRoom {
                kind: KIND,
                id: &self.group,
                head: &head.0,
                further_heads: further,
                voice: &self.head_b.0,
            },
        }
    }

    /// Whether `b`'s epoch still reaches somebody new, and whether `b` is told
    /// to make the next one.
    async fn open_and_next(&self, epoch: u64) -> (bool, bool) {
        let dir = self.store.federation_directory();
        let me = &self.b.pen.iss;
        let open = mint_is_open(dir.as_ref(), &self.group, me, epoch).await;
        let signer = GrantSigner { voice: me, key: me };
        let held = [(me.clone(), epoch)];
        let now = grantable_all(dir.as_ref(), &self.group, &held, signer).await;
        (open.expect("read"), now.expect("read").mint_next)
    }

    /// `p` states a leaf of its own in the group.
    async fn vouch(&self, p: &Person, voice: RoomVoice<'_>, at: u64) -> RowId {
        let leaf = fresh();
        let v = leaf_vouch(
            &self.as_a(p),
            &LeafVouchFacts {
                suite: 77,
                rooms: &[(&leaf, &self.group)],
                valid_from_ms: 500,
                valid_until_ms: 500 + 30 * DAY_MS,
                placement: VouchPlacement::SelfCollective,
                voice,
                asserted_at_ms: at,
            },
        )
        .expect("leaf vouch");
        let st = p.engine.sign_draft(&v.draft).await.expect("sign");
        let open = &v.disclosures.disclosures;
        keep(&self.store, &with_disclosures(&st, open).expect("present")).await
    }

    /// The encrypted group with a leaf of `a` and one of the phone, as its
    /// device states it.
    async fn group_with_the_phone(&self) -> MlsState {
        let phone = match self.list {
            List::Devices => RoomVoice::Roster(&self.phone_add.0, &[]),
            List::RoomKeys => RoomVoice::Private(&self.phone_add.0),
        };
        let mut vouches = BTreeSet::new();
        for (p, voice) in [
            (&self.a, voice(self.list, &self.head_a)),
            (&self.phone, phone),
        ] {
            vouches.insert(self.vouch(p, voice, 3_000).await);
        }
        let c = commit(
            &self.a.pen,
            &CommitFacts {
                room: MlsRoom {
                    kind: KIND,
                    group: &self.group,
                },
                message: b"commit",
                head: &self.seated.0,
                prev: None,
                further_heads: &[],
                further_prev: &[],
                spends: &[self.phone_add.0],
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: None,
                tree: None,
                voice: voice(self.list, &self.head_a),
                asserted_at_ms: 5_000,
            },
        )
        .expect("commit draft");
        let at = put(&self.store, &self.a, &c).await;
        let tree = vec![self.a.pen.iss.clone(), self.phone.pen.iss.clone()];
        MlsState {
            trees: [(at, tree)].into_iter().collect(),
            vouches,
        }
    }

    /// The leaves the committer is told to take out.
    async fn leaves_to_take_out(&self, st: &MlsState) -> Vec<String> {
        let chat = MlsGroup::Chat { gen: 0 };
        self.store
            .mls_uncited_key_endings(&self.gid, &[], chat, Trees::Stated(st))
            .await
            .expect("read")
            .into_iter()
            .map(|e| e.device)
            .collect()
    }

    /// Whether the Commit made while the device was in the group stands.
    async fn commit_stands(&self, st: &MlsState) -> bool {
        let at = st.trees.keys().next().expect("the one Commit");
        self.store
            .mls_branch_standing(&self.gid, &[], at, Trees::Stated(st))
            .await
            .expect("read")
    }

    /// Every row of the list is handed to the other member of a private room, to
    /// the person's other keys and to the one it is about, however the list stands
    /// now, and to nobody outside: a node of nobody's, or a stranger.
    async fn the_room_hears(&self) {
        if self.list == List::Devices {
            return;
        }
        let (relay, stranger) = (person_at("sqlite::memory:", "node").await, key().await);
        for p in [&relay, &stranger] {
            keep(&self.store, &p.record).await;
        }
        let dir = self.store.federation_directory();
        let mut rows = BTreeSet::new();
        for k in [&self.phone.pen.iss, &self.a.pen.iss, &self.tablet.pen.iss] {
            for family in ["identity:occurrence", "identity:occurrence_revocation"] {
                let held = dir.edition2_statements_about(family, k).await;
                rows.extend(held.expect("read").iter().map(|st| (row(st), k.clone())));
            }
        }
        assert!(!rows.is_empty());
        rows.retain(|(r, _)| !self.untold.lock().expect("untold").contains(r));
        for (r, about) in rows {
            for (peer, hears) in [
                (&self.b.pen.iss, true),
                (&self.who().1.pen.iss, true),
                (&about, true),
                (&relay.pen.iss, false),
                (&stranger.pen.iss, false),
            ] {
                let got = may_receive(dir.as_ref(), &r, peer).await.expect("read");
                let want = if hears {
                    MayReceive::Yes
                } else {
                    MayReceive::No
                };
                assert_eq!(got, want, "{r:?}");
            }
        }
    }

    async fn still_in(&self, st: &MlsState) {
        self.the_room_hears().await;
        assert!(self.commit_stands(st).await);
        assert!(self.keys().await.contains(&self.who().0.pen.iss));
        assert_eq!(
            self.open_and_next(1).await,
            (true, false),
            "nobody has left"
        );
        assert!(self.leaves_to_take_out(st).await.is_empty());
    }

    async fn is_out(&self, st: &MlsState) {
        self.the_room_hears().await;
        let (gone, stays) = self.who();
        let (gone, stays) = (&gone.pen.iss, &stays.pen.iss);
        assert!(!self.keys().await.contains(gone), "off the list");
        assert_eq!(
            self.open_and_next(1).await,
            (false, true),
            "the key it holds is not used again"
        );
        assert_eq!(self.leaves_to_take_out(st).await, vec![gone.clone()]);
        assert!(self.commit_stands(st).await, "the group goes on");
        let dir = self.store.federation_directory();
        let room = concluded_room(dir.as_ref(), &self.gid).await.expect("room");
        let members = BTreeSet::from([self.a.pen.iss.clone(), self.b.pen.iss.clone()]);
        assert_eq!(room.roster(), &members, "the person stays a member");
        let to = self.grant_epoch_2_as_told(20_000 + DAY_MS).await;
        assert!(!to.contains(gone), "and it is not given the next one");
        assert!(to.contains(stays), "the person's other key is");
        assert_eq!(
            self.open_and_next(2).await,
            (true, false),
            "which covers the removal, so no third is asked for"
        );
    }

    /// `by` answers `request` in a row of its own, placed where the list is.
    /// Built here: `roster_vote` drafts one answer of a key to a request and no
    /// second, and in a private room a yes is drafted as a further signature.
    async fn answer(&self, by: &Person, dimension: &str, request: &RowId, at: u64) -> Vec<u8> {
        self.answer_as(by, &self.a.pen.iss, dimension, request, at)
            .await
    }

    /// [`Self::answer`], signed as `as_whom`.
    async fn answer_as(
        &self,
        by: &Person,
        as_whom: &str,
        dimension: &str,
        request: &RowId,
        at: u64,
    ) -> Vec<u8> {
        let first = &self.a.pen.iss;
        let text = |k: &str, v: &str| (Value::Text(k.into()), Value::Text(v.into()));
        let answers = ciris_verify_core::edition2::row_ref(&request.0);
        let mut m = vec![
            text("author", as_whom),
            text("dimension", dimension),
            (Value::Text("asserted_at".into()), Value::Uint(at)),
            text("cohort", "self"),
            text("cohort_key_id", first),
            (
                Value::Text("refs".into()),
                Value::Map(vec![(Value::Text("answers".into()), answers)]),
            ),
        ];
        match self.list {
            List::Devices => m.push(text("cohort_scope", "self")),
            List::RoomKeys => {
                m.push(text("cohort_scope", "community"));
                m.push(text("community_id", &self.group));
            }
        }
        m.sort_by_key(|(k, _)| cde::encode(k));
        let family = ciris_verify_core::namespace_match::family_id("objection:{state}");
        let m = Value::Map(m);
        let d = draft_row(&by.pen.kid, as_whom, first, "scores", &family, &m);
        let st = by.engine.sign_draft(&d.expect("draft")).await;
        let st = st.expect("sign");
        keep(&self.store, &st).await;
        st
    }

    async fn asked(&self, at: u64) -> Vec<u8> {
        let by = self.who().1;
        let RemovalStep::Ask(d) = self.next(by, at).await else {
            panic!("first the request")
        };
        let st = by.engine.sign_draft(&d).await.expect("sign");
        keep(&self.store, &st).await;
        st
    }
}

/// Two keys: one asks, a day passes in which the other signs nothing.
async fn alone_after_a_day(dsn: &str, list: List) {
    for goes in [Goes::ThePhone, Goes::TheFirst] {
        let w = world(dsn, list, goes, false).await;
        w.grant_epoch_1().await;
        let st = w.group_with_the_phone().await;
        w.still_in(&st).await;
        let (target, by) = w.who();

        let request = row(&w.asked(10_000).await);
        let RemovalStep::Wait { draft, .. } = w.next(by, 10_100).await else {
            panic!("{goes:?}: then the waiting row")
        };
        put(&w.store, by, &draft).await;
        let RemovalStep::Waiting { until_ms, .. } = w.next(by, 10_200).await else {
            panic!("{goes:?}: the day runs")
        };
        assert_eq!(until_ms, (10_100 + DAY_MS) as i64);
        w.still_in(&st).await;

        // The request is one a host shows on the device that is to go.
        let dir = w.store.federation_directory();
        let open = removal_requests_against(dir.as_ref(), &target.pen.iss)
            .await
            .expect("requests");
        let asked: Vec<_> = open.asked.iter().map(|a| (a.request, a.landed)).collect();
        assert_eq!(asked, vec![(request, false)]);

        let RemovalStep::Land { draft, .. } = w.next(by, 10_100 + DAY_MS).await else {
            panic!("{goes:?}: then the landing")
        };
        put(&w.store, by, &draft).await;
        let end = w.next(by, 10_200 + DAY_MS).await;
        assert!(
            matches!(end, RemovalStep::Removed { is_final: false }),
            "{goes:?}: one of two keys, so the other can still undo it: {end:?}"
        );
        w.is_out(&st).await;
    }
}

/// Three keys: the tablet's yes is the second voice of three, and nobody waits.
/// It signs the held request itself, or answers it in a row of its own.
async fn at_once_with_another(dsn: &str, list: List) {
    for goes in [Goes::ThePhone, Goes::TheFirst] {
        for own_row in [false, true] {
            let w = world(dsn, list, goes, true).await;
            w.grant_epoch_1().await;
            let st = w.group_with_the_phone().await;
            let request = w.asked(10_000).await;
            w.still_in(&st).await;
            if own_row {
                w.answer(&w.tablet, YES, &row(&request), 10_050).await;
            } else {
                let yes = further_voice(&request, &w.as_a(&w.tablet)).expect("voice");
                put(&w.store, &w.tablet, &yes).await;
            }
            for by in [w.who().1, &w.tablet] {
                let end = w.next(by, 10_100).await;
                assert!(
                    matches!(end, RemovalStep::Removed { is_final: true }),
                    "{goes:?}, its own row {own_row}: two of three: {end:?}"
                );
            }
            w.is_out(&st).await;
            // What others write about it later asks for no further key: a
            // stranger's yes, and another yes of one that counted.
            let stranger = key().await;
            keep(&w.store, &stranger.record).await;
            let (them, request) = (&stranger.pen.iss, row(&request));
            w.answer_as(&stranger, them, YES, &request, 30_000 + DAY_MS)
                .await;
            w.answer(&w.tablet, YES, &request, 31_000 + DAY_MS).await;
            assert_eq!(w.open_and_next(2).await, (true, false));
        }
    }
}

/// The device that is to go says no on it: the day never lands it, however
/// often the other asks on; nor does a landing stand that came before the no.
async fn the_device_says_no(dsn: &str, list: List) {
    for landed_first in [false, true] {
        let w = world(dsn, list, Goes::ThePhone, false).await;
        w.grant_epoch_1().await;
        let st = w.group_with_the_phone().await;
        let request = row(&w.asked(10_000).await);
        let RemovalStep::Wait { draft, .. } = w.next(&w.a, 10_100).await else {
            panic!("then the waiting row")
        };
        put(&w.store, &w.a, &draft).await;
        if landed_first {
            let RemovalStep::Land { draft, .. } = w.next(&w.a, 10_100 + DAY_MS).await else {
                panic!("then the landing")
            };
            put(&w.store, &w.a, &draft).await;
            assert!(!w.keys().await.contains(&w.phone.pen.iss));
        }
        let dir = w.store.federation_directory();
        let no = object_to_removal(dir.as_ref(), &w.phone.pen, &request, None, 20_000 + DAY_MS);
        put(&w.store, &w.phone, &no.await.expect("the no")).await;
        let next = w.next(&w.a, 30_000 + 3 * DAY_MS).await;
        assert!(
            matches!(&next, RemovalStep::Objected { by, .. } if by.contains(&w.phone.pen.iss)),
            "landed first {landed_first}: {next:?}"
        );
        w.still_in(&st).await;
    }
}

/// A key that went to a device which is out is closed whatever its past names.
/// The tablet says yes, no, and takes the no back: the removal stands, falls
/// and stands again with no new row a mint could lack, and in between the phone
/// was given the epoch made after it had left.
async fn what_the_phone_was_given_in_between(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, true).await;
    w.grant_epoch_1().await;
    let phone = &w.phone.pen.iss;
    let request = row(&w.asked(10_000).await);
    w.answer(&w.tablet, YES, &request, 10_050).await;
    assert!(!w.keys().await.contains(phone), "out");
    assert!(!w.grant_epoch_2_as_told(11_000).await.contains(phone));
    assert_eq!(w.open_and_next(2).await, (true, false));

    let no = w.answer(&w.tablet, NO, &request, 12_000).await;
    assert!(w.keys().await.contains(phone), "in again");
    assert!(w.grant_epoch_2_as_told(13_000).await.contains(phone));
    assert_eq!(w.open_and_next(2).await, (true, false));

    let back = claim_withdraw(&w.as_a(&w.tablet), &no, None, 14_000).expect("take it back");
    put(&w.store, &w.tablet, &back).await;
    assert!(!w.keys().await.contains(phone), "out again");
    assert_eq!(w.open_and_next(2).await, (false, true));
}

/// A device that ends its own key is taken off no list, and no removal of the
/// room names it. The key it was given is closed all the same: its own is no
/// key of the person's any more.
async fn it_ended_its_own_key(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    w.grant_epoch_1().await;
    let phone = &w.phone.pen;
    let room = (KIND, w.group.as_str());
    let end = revoke_key(
        phone,
        &KeyRevocation {
            revoked_key: &phone.iss,
            revoked_after_ms: None,
            placement: match list {
                List::Devices => GrantPlacement::Federation,
                List::RoomKeys => GrantPlacement::Group(room.0, room.1),
            },
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: 10_000,
        },
    )
    .expect("revocation draft");
    put(&w.store, &w.phone, &end).await;
    assert_eq!(w.open_and_next(1).await, (false, true));
    let to = w.grant_epoch_2_as_told(11_000).await;
    assert!(!to.contains(&phone.iss) && to.contains(&w.a.pen.iss));
    assert_eq!(w.open_and_next(2).await, (true, false));
}

/// A mint whose key the minter gave to somebody with no place in the room is
/// closed, though nobody has left: the stranger reads what is sealed under it.
/// The same row signed by anybody else says nothing about where the key went,
/// and closes nothing.
async fn given_to_a_stranger(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    w.grant_epoch_1().await;
    let stranger = &w.tablet.pen.iss;
    let head = match list {
        List::Devices => w.head_b,
        List::RoomKeys => w.head_a,
    };
    for (by, open) in [(&w.a, true), (&w.b, false)] {
        let g = key_grant(
            &by.pen,
            &GrantTo {
                voice: stranger,
                key: stranger,
                roster: &[head],
            },
            &GrantAxis::Epoch {
                community: &w.group,
                minter: &w.b.pen.iss,
                epoch: 1,
            },
            &w.in_the_room(&w.seated, &[]),
            "xwing_hpke_aes256_gcm_hkdf_sha256",
            b"wrapped",
            5_000,
        )
        .expect("grant draft");
        put(&w.store, by, &g).await;
        assert_eq!(w.open_and_next(1).await, (open, !open));
    }
}

/// The request names the device's leaf vouches by itself, but none that has
/// another act of the device in its past, such as its asking for a device of
/// whoever has it: what a person trusts of a stolen device is the person's to
/// say.
async fn a_vouch_brings_nothing_with_it(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    let plain = RoomVoice::Roster(&w.phone_add.0, &[]);
    let plain = w.vouch(&w.phone, plain, 3_000).await;
    let act = row(&w.ask_for(&w.phone, &w.tablet, 3_100).await);
    let with_the_act = RoomVoice::Roster(&act.0, &[]);
    let with_the_act = w.vouch(&w.phone, with_the_act, 3_300).await;
    let dir = w.store.federation_directory();
    for (trusted, named) in [
        (vec![], vec![plain]),
        (vec![act], vec![act, plain, with_the_act]),
    ] {
        let (first, phone) = (&w.a.pen.iss, &w.phone.pen.iss);
        let next = device_removal_next(dir.as_ref(), first, phone, &w.a.pen, &trusted, 10_000);
        let RemovalStep::Ask(d) = next.await.expect("the next step") else {
            panic!("the request")
        };
        let p = cde::decode(&d.payload).expect("payload");
        let names = names_of(&p).expect("the rows it names");
        let names = names.iter().filter(|n| n.role == "trusted_through");
        let names: BTreeSet<RowId> = names.map(|n| n.row).collect();
        assert_eq!(names, named.into_iter().collect::<BTreeSet<_>>());
    }
}

/// A device that is given away asks for its own removal, while it still has its
/// key. The other one's signature on that request is the second of two: it is out
/// at once, for good, and the list goes on.
async fn it_asks_to_go_itself(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    w.grant_epoch_1().await;
    let st = w.group_with_the_phone().await;
    let (first, phone) = (&w.a.pen.iss, &w.phone.pen.iss);
    let dir = w.store.federation_directory();
    let c = next_list_change(dir.as_ref(), first, phone, std::slice::from_ref(phone));
    let c = c.await.expect("what the change names");
    // What it signed stays good, its place in the group among it.
    let good = w.store.trusted_through_of(phone).await.expect("its rows");
    let good: Vec<[u8; 32]> = good.iter().map(|r| r.0).collect();
    let d = evict_device(
        &w.as_a(&w.phone),
        &Eviction {
            placement: match list {
                List::Devices => GrantPlacement::SelfScope,
                List::RoomKeys => GrantPlacement::Group(KIND, &w.group),
            },
            identity_key_id: first,
            occurrence_key_id: phone,
            author: None,
            for_key_id: None,
            revoked_at_ms: 10_000,
            effective_at_ms: 10_000,
            head: &c.head,
            further_heads: &c.further_heads,
            cites: &c.cites,
            trusted_through: &good,
            asserted_at_ms: 10_000,
        },
    )
    .expect("its own request");
    let request = w.phone.engine.sign_draft(&d).await.expect("sign");
    keep(&w.store, &request).await;
    w.still_in(&st).await;
    let yes = further_voice(&request, &w.a.pen).expect("voice");
    put(&w.store, &w.a, &yes).await;
    let end = w.next(&w.a, 10_100).await;
    assert!(
        matches!(end, RemovalStep::Removed { is_final: true }),
        "two of two: {end:?}"
    );
    w.is_out(&st).await;
    w.add(&w.tablet, &[], 40_000 + DAY_MS).await;
}

/// A request can be taken back by the device that made it, and the same key asked
/// about again. The no of the device it is about does not outweigh more than half
/// of the list.
async fn asked_taken_back_and_asked_again(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, true).await;
    w.grant_epoch_1().await;
    let st = w.group_with_the_phone().await;
    let mistake = w.asked(10_000).await;
    // In a private room a withdrawal names its voice, as every row there does.
    let head = (list == List::RoomKeys).then_some(&w.head_a.0);
    let back = claim_withdraw_voiced(&w.a.pen, &mistake, None, head, &[], 10_100);
    let back = put(&w.store, &w.a, &back.expect("take it back")).await;
    w.untold.lock().expect("untold").insert(back);
    w.still_in(&st).await;
    let again = w.asked(11_000).await;
    assert_ne!(row(&mistake), row(&again), "a request of its own");
    w.answer(&w.phone, NO, &row(&again), 11_100).await;
    let next = w.next(&w.a, 11_200).await;
    assert!(
        matches!(&next, RemovalStep::Objected { request, .. } if *request == row(&again)),
        "{next:?}"
    );
    let yes = further_voice(&again, &w.as_a(&w.tablet)).expect("voice");
    put(&w.store, &w.tablet, &yes).await;
    let end = w.next(&w.a, 11_300).await;
    assert!(
        matches!(end, RemovalStep::Removed { is_final: true }),
        "two of three, over its no: {end:?}"
    );
    w.is_out(&st).await;
}

/// The first device is off the list, and the person goes on with the others. They are
/// named by that first key still: what another device of theirs writes in the room
/// reaches every member, what the others write reaches the devices that are left and
/// their nodes, files with it, and so does what is the person's own. The device that is
/// out and its node get none of it.
async fn the_person_goes_on(dsn: &str, list: List) {
    use ciris_persist::ask::blobs::{may_offer_blob, may_serve, MayServe};
    use ciris_persist::ask::moderation::{
        content_class_flag, moderation_ballot, objection_raised, Flag, RoomAct,
    };
    use ciris_persist::ask::produce::{
        content_row, file_row, owner_binding, ContentFacts, FileAddress, FileBody,
    };
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    use sha2::Digest as _;
    let w = world(dsn, list, Goes::TheFirst, true).await;
    // Each device's node: the voice's in a private room, else the person's.
    let (of_first, of_phone) = (
        person_at("sqlite::memory:", "node").await,
        person_at("sqlite::memory:", "node").await,
    );
    for (node, by) in [(&of_first, &w.a), (&of_phone, &w.phone)] {
        keep(&w.store, &node.record).await;
        let at = match list {
            List::Devices => BindingScope::SelfScope,
            List::RoomKeys => BindingScope::Community(&w.group),
        };
        let what = ["infra:serve".to_owned()];
        let d = owner_binding(&w.as_a(by), &node.pen.iss, &what, &at, 3_000).expect("binding");
        let st = by.engine.sign_draft(&d).await.expect("sign");
        keep(&w.store, &st).await;
        put(
            &w.store,
            node,
            &further_voice(&st, &node.pen).expect("voice"),
        )
        .await;
    }
    let request = w.asked(10_000).await;
    let yes = further_voice(&request, &w.as_a(&w.tablet)).expect("voice");
    put(&w.store, &w.tablet, &yes).await;
    assert!(!w.keys().await.contains(&w.a.pen.iss), "the first is off");

    let dir = w.store.federation_directory();
    // The phone writes after the newest change of the list.
    let (head, pen) = (row(&request), w.as_a(&w.phone));
    let voiced = |by: &Pen| {
        voice(
            list,
            if by.iss == w.b.pen.iss {
                &w.head_b
            } else {
                &head
            },
        )
    };
    let act = |by: &Pen, at: u64| RoomAct {
        kind: KIND,
        group: &w.group,
        head: &w.seated.0,
        voice: voiced(by),
        asserted_at_ms: at,
    };
    let facts = |by: &Pen, at: u64| ContentFacts {
        kind: KIND,
        group: &w.group,
        head: &w.seated.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: voiced(by),
        asserted_at_ms: at,
    };
    let says = |by: &Pen, at: u64| {
        let body = Value::Map(vec![(Value::Text("text".into()), Value::Text("b".into()))]);
        let d = content_row(by, "chat:message:v1", &body, &facts(by, at));
        d.expect("a message").draft
    };
    let flag = |by: &Pen, item: &RowId, author: &str, at: u64| {
        let f = Flag {
            after: &[],
            item: &item.0,
            author,
            class: "reported",
        };
        content_class_flag(by, &act(by, at), &f).expect("a report")
    };
    let theirs = put(&w.store, &w.b, &says(&w.b.pen, 20_000)).await;
    let own = put(&w.store, &w.phone, &says(&pen, 20_010)).await;
    let by_b = put(
        &w.store,
        &w.b,
        &flag(&w.b.pen, &theirs, &w.b.pen.iss, 20_020),
    )
    .await;
    let about = put(&w.store, &w.b, &flag(&w.b.pen, &own, &w.a.pen.iss, 20_030)).await;
    let mut rows = vec![
        ("the other's message", theirs),
        ("the person's message", own),
        ("a report", by_b),
        ("a report about the person", about),
    ];
    for (what, d) in [
        ("their report", flag(&pen, &theirs, &w.b.pen.iss, 20_040)),
        (
            "their vote",
            moderation_ballot(&pen, &act(&pen, 20_050), &by_b.0, "against").expect("a vote"),
        ),
        (
            "their objection",
            objection_raised(&pen, &act(&pen, 20_060), &by_b.0, None).expect("a no"),
        ),
    ] {
        rows.push((what, put(&w.store, &w.phone, &d).await));
    }
    // The other's file, its bytes a blob.
    let bytes = vec![7u8; 20_000];
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let address = format!("sha256:{}", hex::encode(sha));
    let body = match list {
        List::Devices => FileBody::Public {
            format: "text/plain",
            name: "f",
            codec: None,
        },
        List::RoomKeys => FileBody::Private {
            epoch: 1,
            minter: &w.b.pen.iss,
            sealed: b"sealed",
        },
    };
    let d = file_row(
        &w.b.pen,
        FileAddress::Digest(&address),
        bytes.len() as u64,
        None,
        &body,
        &facts(&w.b.pen, 20_070),
    );
    let file = put(&w.store, &w.b, &d.expect("a file").draft).await;
    w.store.put_file_bytes(&file, &bytes).await.expect("kept");
    rows.push(("the other's file", file));

    let of_theirs = [
        ("the phone", &w.phone, true),
        ("its node", &of_phone, true),
        ("the person's third", &w.tablet, true),
        ("the device that is out", &w.a, false),
        ("the node of that one", &of_first, false),
    ];
    for (what, id) in &rows {
        for (who, p, gets) in of_theirs.iter().chain([&("the other member", &w.b, true)]) {
            let read = may_receive(dir.as_ref(), id, &p.pen.iss).await;
            let read = read.unwrap_or_else(|e| panic!("{list:?}, {what}: {e:?}"));
            assert_eq!(
                read == MayReceive::Yes,
                *gets,
                "{list:?}, {what}, {who}: {read:?}"
            );
        }
    }
    let link = |to: &str| LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size: 20_000,
    };
    for (who, p, gets) in &of_theirs {
        let to = &p.pen.iss;
        let serve = may_serve(dir.as_ref(), to, &file, &sha).await;
        assert_eq!(
            serve.expect("may_serve") == MayServe::Yes,
            *gets,
            "{list:?}, the bytes, {who}"
        );
        // The node that offers has no receipt of its own yet: all that is left to say
        // to somebody the file is for.
        let me = &w.b.pen.iss;
        let word = may_offer_blob(dir.as_ref(), me, to, &sha, &link(to), true).await;
        let word = word.expect("may_offer").word();
        assert_eq!(
            word == "own_receipt_pending",
            *gets,
            "{list:?}, the offer of the bytes, {who}: {word}"
        );
    }

    // What is the person's own, at `self`: a note, and a device that asks to join.
    if list == List::Devices {
        let note = draft_row(
            &pen.kid,
            &pen.iss,
            &pen.iss,
            "scores",
            "chat:.",
            &ciris_persist::federation::edition2::emit::sorted_map(
                [
                    ("author", Value::Text(pen.iss.clone())),
                    ("dimension", Value::Text("chat:message:v1".into())),
                    ("asserted_at", Value::Uint(21_000)),
                    ("cohort_scope", Value::Text("self".into())),
                    ("body", Value::Map(vec![])),
                ]
                .into_iter()
                .map(|(k, v)| (Value::Text(k.into()), v))
                .collect(),
            ),
        );
        let note = put(&w.store, &w.phone, &note.expect("a note")).await;
        let joins = row(&w.ask_for(&w.phone, &key().await, 21_100).await);
        for (what, id) in [("a note", &note), ("a request", &joins)] {
            for (who, p, gets) in [
                ("the phone's node", &of_phone, true),
                ("the device that is out", &w.a, false),
                ("the node of that one", &of_first, false),
                ("the other member", &w.b, false),
            ] {
                let read = may_receive(dir.as_ref(), id, &p.pen.iss).await;
                let read = read.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert_eq!(
                    read == MayReceive::Yes,
                    gets,
                    "at self, {what}, {who}: {read:?}"
                );
            }
        }
    }
}

/// `first`'s own list of devices, `others` on it.
async fn own_list(w: &World, first: &Person, others: &[&Person], at: u64) {
    let store = &w.store;
    keep(store, &first.record).await;
    let dir = store.federation_directory();
    for (n, new) in others.iter().enumerate() {
        let at = at + 1_000 * n as u64;
        let rec = key_of(List::Devices, new, &w.group, Some(&first.pen.iss), at);
        let rec = put(store, new, &rec).await;
        let c = next_list_change(dir.as_ref(), &first.pen.iss, &first.pen.iss, &[]);
        let c = c.await.expect("what the change names");
        let mut cites = c.cites;
        cites.push(rec.0);
        let d = occurrence(
            &first.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &first.pen.iss,
                occurrence_key_id: &new.pen.iss,
                device_class: "phone",
                asserted_at_ms: at + 100,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &c.head,
                further_heads: &c.further_heads,
                cites: &cites,
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        )
        .expect("occurrence draft");
        let st = first.engine.sign_draft(&d).await.expect("sign");
        keep(store, &st).await;
        for (p, iss) in std::iter::once((*new, &new.pen.iss))
            .chain(others[..n].iter().map(|o| (*o, &first.pen.iss)))
        {
            let pen = Pen {
                kid: p.pen.kid,
                iss: iss.clone(),
            };
            put(store, p, &further_voice(&st, &pen).expect("voice")).await;
        }
    }
}

/// Which list a row changes is the one its head walks back to. The person it
/// names is text its signer typed: a stranger takes a key off their own list with
/// rows that name `a`. No key of the room is closed by them, and `a`'s own steps
/// against the phone go on.
async fn a_strangers_rows_name_the_person(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    w.grant_epoch_1().await;
    let (s, second, third) = (key().await, key().await, key().await);
    own_list(&w, &s, &[&second, &third], 5_000).await;
    let dir = w.store.federation_directory();
    let c = next_list_change(
        dir.as_ref(),
        &s.pen.iss,
        &s.pen.iss,
        std::slice::from_ref(&third.pen.iss),
    );
    let c = c.await.expect("what the change names");
    // Several, so that some come first however the rows are sorted.
    for n in 0..12 {
        let d = evict_device(
            &s.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &third.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 9_000 + n,
                effective_at_ms: 9_000 + n,
                head: &c.head,
                further_heads: &c.further_heads,
                cites: &c.cites,
                trusted_through: &[],
                asserted_at_ms: 9_000 + n,
            },
        )
        .expect("the stranger's row");
        let st = s.engine.sign_draft(&d).await.expect("sign");
        keep(&w.store, &st).await;
        let as_s = Pen {
            kid: second.pen.kid,
            iss: s.pen.iss.clone(),
        };
        let yes = further_voice(&st, &as_s).expect("voice");
        put(&w.store, &second, &yes).await;
    }
    assert_eq!(
        w.open_and_next(1).await,
        (true, false),
        "a stranger's rows close no key of the room"
    );
    let request = row(&w.asked(10_000).await);
    let next = w.next(&w.a, 10_100).await;
    assert!(
        matches!(&next, RemovalStep::Wait { request: r, .. } if *r == request),
        "the request stands at the person's own list: {next:?}"
    );
}

/// The device that made a mint has its key, and what it signs once it is out
/// makes no later one: its person's other device is told to make the next.
async fn a_removed_device_names_the_next_number(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, true).await;
    let first = &w.a.pen.iss;
    let dir = w.store.federation_directory();
    let at_seat = |n: u64| {
        let (w, dir) = (&w, dir.clone());
        async move {
            let all = wrap_set_to(dir.as_ref(), &w.gid).await.expect("wrap set");
            let mine = all.iter().find(|t| t.key == w.phone.pen.iss);
            let from: Vec<RowId> = mine.expect("the phone").roster_heads.clone();
            let to = all.iter().filter(|t| t.key != w.phone.pen.iss);
            let mut out = Vec::new();
            for t in to {
                let mut roster = t.roster_heads.clone();
                roster.extend(&from);
                roster.sort_unstable();
                roster.dedup();
                let place = match list {
                    List::Devices => GrantAt::Room {
                        kind: KIND,
                        id: &w.group,
                        head: &w.seated.0,
                        further_heads: &[],
                    },
                    List::RoomKeys => GrantAt::PrivateRoom {
                        kind: KIND,
                        id: &w.group,
                        head: &w.seated.0,
                        further_heads: &[],
                        voice: &w.head_a.0,
                    },
                };
                let g = key_grant(
                    &w.as_a(&w.phone),
                    &GrantTo {
                        voice: &t.voice,
                        key: &t.key,
                        roster: &roster,
                    },
                    &GrantAxis::Epoch {
                        community: &w.group,
                        minter: &w.a.pen.iss,
                        epoch: n,
                    },
                    &place,
                    "xwing_hpke_aes256_gcm_hkdf_sha256",
                    b"wrapped",
                    4_000 + n,
                )
                .expect("grant draft");
                out.push(w.phone.engine.sign_draft(&g).await.expect("sign"));
            }
            out
        }
    };
    // The phone makes the voice's first mint, and gives it to everybody.
    for st in at_seat(1).await {
        keep(&w.store, &st).await;
    }
    let later = at_seat(2).await;
    let asks = |held: Vec<u64>| {
        let (w, dir) = (&w, dir.clone());
        async move {
            let held: Vec<_> = held.iter().map(|n| (first.clone(), *n)).collect();
            let signer = GrantSigner {
                voice: first,
                key: first,
            };
            grantable_all(dir.as_ref(), &w.group, &held, signer)
                .await
                .expect("read")
        }
    };
    assert!(!asks(vec![1]).await.mint_next, "the phone is on the list");
    let request = w.asked(10_000).await;
    let yes = further_voice(&request, &w.as_a(&w.tablet)).expect("voice");
    put(&w.store, &w.tablet, &yes).await;
    assert!(!w.keys().await.contains(&w.phone.pen.iss), "off the list");
    assert!(
        asks(vec![1]).await.mint_next,
        "the phone made that mint, so it has the key, though no row gives it to it"
    );
    // It names the voice's next number, with a past from before it was taken off.
    for st in later {
        keep(&w.store, &st).await;
    }
    let told = asks(vec![1]).await;
    assert!(
        told.mint_next,
        "a removed device's row is no later mint of the voice's"
    );
    assert_eq!(told.newest_by_rows, Some(2), "the number is still used up");
}

/// A grant that reaches a device before the row that adds the key it names says
/// nothing yet: the mint is not given up for it.
async fn a_grant_before_the_key_it_names(dsn: &str, list: List) {
    let w = world(dsn, list, Goes::ThePhone, false).await;
    w.grant_epoch_1().await;
    let before = held(&w.store).await;
    // On `b`'s first device: `a` has added the tablet, and it gets the key.
    w.add(&w.tablet, &[&w.phone], 5_000).await;
    let dir = w.store.federation_directory();
    let me = &w.b.pen.iss;
    let signer = GrantSigner { voice: me, key: me };
    let mints = [(me.clone(), 1)];
    let told = grantable_all(dir.as_ref(), &w.group, &mints, signer).await;
    let told = told.expect("read");
    let to = &told.mints[0].to[0];
    assert_eq!(to.to.key, w.tablet.pen.iss);
    let mut roster = to.to.roster_heads.clone();
    roster.extend(&told.signer_roster_heads);
    roster.extend(&to.cite);
    roster.sort_unstable();
    roster.dedup();
    let g = key_grant(
        &w.b.pen,
        &GrantTo {
            voice: &to.to.voice,
            key: &to.to.key,
            roster: &roster,
        },
        &GrantAxis::Epoch {
            community: &w.group,
            minter: me,
            epoch: 1,
        },
        &w.in_the_room(&to.head.expect("a head"), &[]),
        "xwing_hpke_aes256_gcm_hkdf_sha256",
        b"wrapped",
        6_000,
    )
    .expect("grant draft");
    let grant = w.b.engine.sign_draft(&g).await.expect("sign");
    let all = held(&w.store).await;

    // `b`'s second device holds what was there before, and then the grant.
    let there = person_at("sqlite::memory:", "node").await.engine;
    for st in &before {
        keep(&there, st).await;
    }
    let next = async || {
        let dir = there.federation_directory();
        let told = grantable_all(dir.as_ref(), &w.group, &mints, signer).await;
        told.expect("read").mint_next
    };
    assert!(!next().await);
    keep(&there, &grant).await;
    assert!(!next().await, "it waits for the row that adds the key");
    for st in all.iter().filter(|s| !before.contains(s)) {
        keep(&there, st).await;
    }
    assert!(!next().await, "and then the key is on the list");
}

/// The statements a store holds, in the order it took them in.
async fn held(store: &Engine) -> Vec<Vec<u8>> {
    let dir = store.federation_directory();
    let page = dir.edition2_statements_since(None, 1_000).await;
    let page = page.expect("the statements held");
    page.into_iter().map(|s| s.bytes).collect()
}

macro_rules! both {
    ($($case:ident($list:expr): $sqlite:ident, $postgres:ident;)*) => {$(
        #[test]
        fn $sqlite() {
            big(|| async { $case("sqlite::memory:", $list).await });
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $case(&dsn, $list).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    )*};
}

both! {
    alone_after_a_day(List::Devices):
        a_device_comes_off_after_a_day_sqlite, a_device_comes_off_after_a_day_postgres;
    alone_after_a_day(List::RoomKeys):
        a_room_key_comes_off_after_a_day_sqlite, a_room_key_comes_off_after_a_day_postgres;
    at_once_with_another(List::Devices):
        two_devices_take_a_third_off_sqlite, two_devices_take_a_third_off_postgres;
    at_once_with_another(List::RoomKeys):
        two_room_keys_take_a_third_off_sqlite, two_room_keys_take_a_third_off_postgres;
    the_device_says_no(List::Devices):
        a_device_that_says_no_stays_sqlite, a_device_that_says_no_stays_postgres;
    the_device_says_no(List::RoomKeys):
        a_room_key_that_says_no_stays_sqlite, a_room_key_that_says_no_stays_postgres;
    what_the_phone_was_given_in_between(List::Devices):
        a_key_given_in_between_is_closed_sqlite, a_key_given_in_between_is_closed_postgres;
    what_the_phone_was_given_in_between(List::RoomKeys):
        a_room_key_given_in_between_is_closed_sqlite,
        a_room_key_given_in_between_is_closed_postgres;
    it_ended_its_own_key(List::Devices):
        a_device_that_ended_its_key_is_out_sqlite, a_device_that_ended_its_key_is_out_postgres;
    it_ended_its_own_key(List::RoomKeys):
        a_room_key_that_ended_itself_is_out_sqlite,
        a_room_key_that_ended_itself_is_out_postgres;
    a_vouch_brings_nothing_with_it(List::Devices):
        a_vouch_brings_nothing_with_it_sqlite, a_vouch_brings_nothing_with_it_postgres;
    given_to_a_stranger(List::Devices):
        a_key_a_stranger_has_is_closed_sqlite, a_key_a_stranger_has_is_closed_postgres;
    given_to_a_stranger(List::RoomKeys):
        a_private_key_a_stranger_has_is_closed_sqlite,
        a_private_key_a_stranger_has_is_closed_postgres;
    it_asks_to_go_itself(List::Devices):
        a_device_asks_to_go_itself_sqlite, a_device_asks_to_go_itself_postgres;
    it_asks_to_go_itself(List::RoomKeys):
        a_room_key_asks_to_go_itself_sqlite, a_room_key_asks_to_go_itself_postgres;
    asked_taken_back_and_asked_again(List::Devices):
        a_removal_is_taken_back_and_asked_again_sqlite,
        a_removal_is_taken_back_and_asked_again_postgres;
    asked_taken_back_and_asked_again(List::RoomKeys):
        a_room_keys_removal_is_taken_back_and_asked_again_sqlite,
        a_room_keys_removal_is_taken_back_and_asked_again_postgres;
    the_person_goes_on(List::Devices):
        a_person_goes_on_without_their_first_device_sqlite,
        a_person_goes_on_without_their_first_device_postgres;
    the_person_goes_on(List::RoomKeys):
        a_voice_goes_on_without_its_first_key_sqlite,
        a_voice_goes_on_without_its_first_key_postgres;
    a_strangers_rows_name_the_person(List::Devices):
        a_strangers_rows_close_nothing_sqlite, a_strangers_rows_close_nothing_postgres;
    a_strangers_rows_name_the_person(List::RoomKeys):
        a_strangers_rows_close_no_private_key_sqlite,
        a_strangers_rows_close_no_private_key_postgres;
    a_removed_device_names_the_next_number(List::Devices):
        a_removed_device_makes_no_later_mint_sqlite,
        a_removed_device_makes_no_later_mint_postgres;
    a_removed_device_names_the_next_number(List::RoomKeys):
        a_removed_room_key_makes_no_later_mint_sqlite,
        a_removed_room_key_makes_no_later_mint_postgres;
    a_grant_before_the_key_it_names(List::Devices):
        a_grant_that_waits_closes_nothing_sqlite, a_grant_that_waits_closes_nothing_postgres;
    a_grant_before_the_key_it_names(List::RoomKeys):
        a_grant_that_waits_closes_no_private_key_sqlite,
        a_grant_that_waits_closes_no_private_key_postgres;
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
