//! A device whose line was decided against is started again (CC 5.1 "A
//! reader's start"; Kernel 0.12.3; CIRISEdge#1246). Two members add somebody at
//! the same moment, each on a branch of their own. A third Commit decides for
//! one branch, and the device added on the other cannot apply it. It asks with
//! a KeyPackage that names the deciding Commit, somebody else adds it, and that
//! Welcome is a start for it.
//!
//! Read through `Engine::mls_welcome_starts`, over real rows of four people, in
//! the room's group and in calls, with every tree stated and with only the
//! trees the device itself can state. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::mls::{MlsState, Trees};
use ciris_persist::ask::produce::mls::{
    commit, key_package, leaf_vouch, welcome, CommitFacts, CommitMls, KeyPackageFacts,
    LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{
    evict_device, found_room, further_voice, key_record, occurrence, resign, BindingScope,
    Eviction, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, Occurrence, OccurrenceKind,
    Pen, ResignRefs, RoomVoice,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::erasable::with_disclosures;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const DAY: u64 = 86_400_000;
/// The four people, by their place in [`Room::people`].
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;
/// A fifth, in the room and in no group ([`Room::of_five`]).
const E: usize = 4;

struct Person {
    engine: Engine,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
}

/// One room of four founders, all rows on the first one's store.
struct Room {
    people: Vec<Person>,
    group: String,
    gid: [u8; 32],
    head: [u8; 32],
    /// Each person's key record: the head of their own device list.
    records: Vec<RowId>,
    vouches: BTreeSet<RowId>,
    at: u64,
}

fn admitted(o: &StatementOutcome) -> RowId {
    match o {
        StatementOutcome::Row { row_id, .. } | StatementOutcome::KeyPlane { row_id, .. } => *row_id,
        other => panic!("the door did not admit the row: {other:?}"),
    }
}

async fn person(seed: u8, dsn: &str) -> (Person, Vec<u8>) {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "mls-decided").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("mls-decided-{seed}"),
        Some(Arc::new(mldsa)),
        Some("mls-decided".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    let pen = Pen { kid, iss };
    (Person { engine, pen, key }, record)
}

impl Room {
    fn store(&self) -> &Engine {
        &self.people[A].engine
    }

    fn mls_room(&self) -> MlsRoom<'_> {
        MlsRoom {
            kind: GroupKind::Community,
            group: &self.group,
        }
    }

    /// A later instant for each row, so no two rows are the same bytes.
    fn tick(&mut self) -> u64 {
        self.at += 10;
        self.at
    }

    async fn put(&self, who: usize, d: &Draft) -> RowId {
        let st = self.people[who].engine.sign_draft(d).await.expect("sign");
        admitted(
            &self
                .store()
                .put_edition2_statement(&st, None)
                .await
                .expect("the door"),
        )
    }

    async fn new(dsn: &str) -> Room {
        Room::of(dsn, &[0xD1, 0xD2, 0xD3, 0xD4]).await
    }

    async fn of_five(dsn: &str) -> Room {
        Room::of(dsn, &[0xD1, 0xD2, 0xD3, 0xD4, 0xD5]).await
    }

    async fn of(dsn: &str, seeds: &[u8]) -> Room {
        let mut people = Vec::new();
        let mut records = Vec::new();
        for seed in seeds {
            let (p, record) = person(*seed, dsn).await;
            people.push(p);
            records.push(record);
        }
        let store = &people[A].engine;
        for r in &records {
            admitted(&store.put_edition2_statement(r, None).await.expect("record"));
        }
        let founders: Vec<Founder> = people
            .iter()
            .map(|p| Founder {
                key: p.pen.iss.clone(),
                role: None,
            })
            .collect();
        let founded = found_room(
            &people[A].pen,
            &Founding {
                kind: GroupKind::Community,
                name: "decided against",
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: "majority",
                founded_at_ms: 1_000,
                nonce: &[0x6D; 32],
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("found_room");
        let first = store.sign_draft(&founded.draft).await.expect("sign");
        let mut voices = vec![first.clone()];
        for p in &people[B..] {
            let d = further_voice(&first, &p.pen).expect("voice");
            voices.push(p.engine.sign_draft(&d).await.expect("sign"));
        }
        for v in &voices {
            store.put_edition2_statement(v, None).await.expect("voice");
        }
        let group = founded.group.clone();
        let mut vouches = BTreeSet::new();
        for (i, p) in people.iter().enumerate() {
            let leaf = [0x10 + u8::try_from(i).unwrap(); 32];
            let bd = leaf_vouch(
                &p.pen,
                &LeafVouchFacts {
                    suite: 77,
                    rooms: &[(&leaf[..], &group)],
                    valid_from_ms: 500,
                    valid_until_ms: 500 + 10 * DAY,
                    placement: VouchPlacement::SelfCollective,
                    voice: RoomVoice::Public,
                    asserted_at_ms: 2_000,
                },
            )
            .expect("vouch");
            let signed = p.engine.sign_draft(&bd.draft).await.expect("sign");
            let st = with_disclosures(&signed, &bd.disclosures.disclosures).expect("present");
            vouches.insert(admitted(
                &store
                    .put_edition2_statement(&st, None)
                    .await
                    .expect("vouch"),
            ));
        }
        Room {
            gid: group_id32(&group).expect("group id"),
            head: RowId::of_statement(&first).expect("row id").0,
            records: records
                .iter()
                .map(|x| RowId::of_statement(x).expect("row id"))
                .collect(),
            people,
            group,
            vouches,
            at: 3_000,
        }
    }

    /// A KeyPackage of `who`; `names` is the one Commit it cites: a join row,
    /// or an ask.
    async fn package(&mut self, who: usize, names: Option<RowId>) -> RowId {
        let at = self.tick();
        let d = key_package(
            &self.people[who].pen,
            &KeyPackageFacts {
                room: self.mls_room(),
                message: &at.to_be_bytes(),
                voice: RoomVoice::Public,
                suite: 77,
                last_resort: false,
                kem_xwing_pubkey: None,
                joined_at: names.as_ref().map(|c| &c.0),
                asserted_at_ms: at,
            },
        )
        .expect("key package");
        self.put(who, &d).await
    }

    async fn commit(
        &mut self,
        who: usize,
        call: Option<[u8; 32]>,
        prev: Option<RowId>,
        further: &[RowId],
        spends: &[RowId],
    ) -> RowId {
        let at = self.tick();
        let further: Vec<[u8; 32]> = further.iter().map(|r| r.0).collect();
        let spends: Vec<[u8; 32]> = spends.iter().map(|r| r.0).collect();
        let d = commit(
            &self.people[who].pen,
            &CommitFacts {
                room: self.mls_room(),
                message: &at.to_be_bytes(),
                head: &self.head,
                further_heads: &[],
                prev: prev.as_ref().map(|c| &c.0),
                further_prev: &further,
                spends: &spends,
                follows: &[],
                mls: CommitMls { gen: 0, suite: 77 },
                call: call.as_ref(),
                tree: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("commit");
        self.put(who, &d).await
    }

    async fn welcome(&mut self, who: usize, member: usize, cites: RowId) -> RowId {
        let at = self.tick();
        let message = cde::encode(&Value::Array(vec![
            Value::Bytes(vec![7; 1120]),
            Value::Bytes(vec![9; 48]),
        ]));
        let d = welcome(
            &self.people[who].pen,
            &WelcomeFacts {
                member: &self.people[member].pen.iss,
                message: &message,
                commit: &cites.0,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("welcome");
        self.put(who, &d).await
    }

    /// `who` leaves the room; the Commits written after it name that head.
    async fn leaves(&mut self, who: usize) {
        let at = self.tick();
        let d = resign(
            &self.people[who].pen,
            GroupKind::Community,
            &self.group,
            &ResignRefs::PublicRoom {
                head: &self.head,
                voice: &self.records[who].0,
                voice_cites: &[],
                trusted_through: &[],
            },
            None,
            at,
        )
        .expect("resignation");
        self.head = self.put(who, &d).await.0;
    }

    async fn starts(&self, who: usize, trees: &[(RowId, &[usize])]) -> BTreeSet<RowId> {
        let st = MlsState {
            trees: trees
                .iter()
                .map(|(c, leaves)| {
                    let keys = leaves.iter().map(|&i| self.people[i].pen.iss.clone());
                    (*c, keys.collect())
                })
                .collect(),
            vouches: self.vouches.clone(),
        };
        let me = std::slice::from_ref(&self.people[who].pen.iss);
        self.store()
            .mls_welcome_starts(&self.gid, me, Trees::Stated(&st))
            .await
            .expect("starts")
    }
}

/// `c1` adds B; `c2a` (by A) adds C and `c2b` (by B) adds D, both after `c1`;
/// everybody joined and says so; `c3` (by A) goes on from `c2a` and, where
/// `decides`, names `c2b` as the branch it leaves.
struct Split {
    c1: RowId,
    c2a: RowId,
    c2b: RowId,
    c3: RowId,
}

impl Split {
    async fn new(r: &mut Room, call: Option<[u8; 32]>, decides: bool) -> Split {
        let kp = r.package(B, None).await;
        let c1 = r.commit(A, call, None, &[], &[kp]).await;
        r.welcome(A, B, c1).await;
        r.package(B, Some(c1)).await;
        let kp = r.package(C, None).await;
        let c2a = r.commit(A, call, Some(c1), &[], &[kp]).await;
        r.welcome(A, C, c2a).await;
        r.package(C, Some(c2a)).await;
        let kp = r.package(D, None).await;
        let c2b = r.commit(B, call, Some(c1), &[], &[kp]).await;
        r.welcome(B, D, c2b).await;
        r.package(D, Some(c2b)).await;
        let leaves: &[RowId] = if decides { &[c2b] } else { &[] };
        let c3 = r.commit(A, call, Some(c2a), leaves, &[]).await;
        Split { c1, c2a, c2b, c3 }
    }

    fn trees(&self) -> Vec<(RowId, &'static [usize])> {
        vec![
            (self.c1, &[A, B]),
            (self.c2a, &[A, B, C]),
            (self.c2b, &[A, B, D]),
            (self.c3, &[A, B, C]),
        ]
    }

    /// What D holds: its own past, never `c2a` or `c3`.
    fn trees_of_d(&self) -> Vec<(RowId, &'static [usize])> {
        vec![(self.c1, &[A, B]), (self.c2b, &[A, B, D])]
    }
}

/// D's starts after `y` added it, read with every tree and with D's own; the
/// two readings must agree.
async fn starts_of_d(r: &Room, s: &Split, y: Option<RowId>) -> BTreeSet<RowId> {
    starts_with(r, s, y.map(|y| (y, &[A, B, C, D][..]))).await
}

/// [`starts_of_d`], with the tree `y` made.
async fn starts_with(r: &Room, s: &Split, y: Option<(RowId, &'static [usize])>) -> BTreeSet<RowId> {
    let (mut all, mut own) = (s.trees(), s.trees_of_d());
    all.extend(y);
    own.extend(y);
    let (with_all, with_own) = (r.starts(D, &all).await, r.starts(D, &own).await);
    assert_eq!(with_all, with_own, "D needs no tree it cannot state");
    with_own
}

async fn started_again(dsn: &str) {
    let mut r = Room::new(dsn).await;
    // the room's own group, then a call's
    for call in [None, Some([0xCA; 32])] {
        let s = Split::new(&mut r, call, true).await;
        assert_eq!(
            starts_of_d(&r, &s, None).await,
            BTreeSet::from([s.c2b]),
            "decided against and not added again: D has its old start alone"
        );
        let ask = r.package(D, Some(s.c3)).await;
        let y = r.commit(B, call, Some(s.c3), &[], &[ask]).await;
        r.welcome(B, D, y).await;
        assert!(
            starts_of_d(&r, &s, Some(y)).await.contains(&y),
            "D asked, B added it after the deciding Commit: a start"
        );
        // D takes it and says so: it stays a start
        r.package(D, Some(y)).await;
        assert!(starts_of_d(&r, &s, Some(y)).await.contains(&y));
        // C, on the branch that stood, reads as before
        let mut all = s.trees();
        all.push((y, &[A, B, C, D]));
        assert_eq!(r.starts(C, &all).await, BTreeSet::from([s.c2a]));
    }
}

async fn no_start(dsn: &str) {
    let mut r = Room::new(dsn).await;

    // nobody left D's branch: the Commit that goes on from c2a names c2b nowhere
    let call = Some([0xC1; 32]);
    let s = Split::new(&mut r, call, false).await;
    let ask = r.package(D, Some(s.c3)).await;
    let y = r.commit(B, call, Some(s.c3), &[], &[ask]).await;
    r.welcome(B, D, y).await;
    assert_eq!(starts_of_d(&r, &s, Some(y)).await, BTreeSet::from([s.c2b]));

    // D did not ask: the KeyPackage spent names no Commit
    let call = Some([0xC2; 32]);
    let s = Split::new(&mut r, call, true).await;
    let plain = r.package(D, None).await;
    let y = r.commit(B, call, Some(s.c3), &[], &[plain]).await;
    r.welcome(B, D, y).await;
    assert_eq!(starts_of_d(&r, &s, Some(y)).await, BTreeSet::from([s.c2b]));

    // a Welcome for D to the branch that stood, whose Commit never added it
    let call = Some([0xC4; 32]);
    let s = Split::new(&mut r, call, true).await;
    r.welcome(A, D, s.c2a).await;
    assert_eq!(starts_of_d(&r, &s, None).await, BTreeSet::from([s.c2b]));
}

async fn second_voice(dsn: &str) {
    let mut r = Room::new(dsn).await;

    // the member who decided adds D alone: no second person has followed
    let call = Some([0xC3; 32]);
    let s = Split::new(&mut r, call, true).await;
    let ask = r.package(D, Some(s.c3)).await;
    let y = r.commit(A, call, Some(s.c3), &[], &[ask]).await;
    r.welcome(A, D, y).await;
    assert_eq!(starts_of_d(&r, &s, Some(y)).await, BTreeSet::from([s.c2b]));
    // C's KeyPackage naming the deciding Commit is the second voice: a row that
    // names no roster head is read at the newest heads the Commits name (CC 5.1)
    r.package(C, Some(s.c3)).await;
    assert!(starts_of_d(&r, &s, Some(y)).await.contains(&y));

    // a Commit of C's is one too
    let call = Some([0xC5; 32]);
    let s = Split::new(&mut r, call, true).await;
    let ask = r.package(D, Some(s.c3)).await;
    let y = r.commit(A, call, Some(s.c3), &[], &[ask]).await;
    r.welcome(A, D, y).await;
    assert_eq!(starts_of_d(&r, &s, Some(y)).await, BTreeSet::from([s.c2b]));
    r.commit(C, call, Some(s.c3), &[], &[]).await;
    assert!(starts_of_d(&r, &s, Some(y)).await.contains(&y));
}

impl Room {
    /// `who`'s list gets a second device, and the two take the first one off: the second device,
    /// and what it signs as `who` with.
    async fn first_device_off(&self, who: usize, dsn: &str) -> (Person, Pen) {
        let first = &self.people[who];
        let (dev, _) = person(0xE0 + u8::try_from(who).unwrap(), dsn).await;
        let as_who = Pen {
            kid: dev.pen.kid,
            iss: first.pen.iss.clone(),
        };
        let record = KeyRecord {
            key: &dev.key,
            identity_types: &["user"],
            asserted_at_ms: 2_100,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&first.pen.iss),
        };
        let record = self.by(&dev, &key_record(&record).expect("a record")).await;
        let add = occurrence(
            &first.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: &first.pen.iss,
                occurrence_key_id: &dev.pen.iss,
                device_class: "phone",
                asserted_at_ms: 2_200,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &self.records[who].0,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::SelfScope,
            },
        );
        let add = add.expect("an add");
        let st = first.engine.sign_draft(&add).await.expect("sign");
        let add = self.by(first, &add).await;
        self.by(&dev, &further_voice(&st, &dev.pen).expect("voice"))
            .await;
        let off = evict_device(
            &as_who,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &first.pen.iss,
                occurrence_key_id: &first.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 2_300,
                effective_at_ms: 2_300,
                head: &add.0,
                further_heads: &[],
                cites: &[record.0, add.0],
                trusted_through: &[],
                asserted_at_ms: 2_300,
            },
        );
        let off = off.expect("a removal");
        let st = dev.engine.sign_draft(&off).await.expect("sign");
        self.by(&dev, &off).await;
        self.by(first, &further_voice(&st, &first.pen).expect("voice"))
            .await;
        (dev, as_who)
    }

    async fn by(&self, who: &Person, d: &Draft) -> RowId {
        let st = who.engine.sign_draft(d).await.expect("sign");
        let put = self.store().put_edition2_statement(&st, None).await;
        put.expect("the door");
        RowId::of_statement(&st).expect("a row")
    }
}

/// The second voice is a person's whose first device was taken off their list. What that device
/// says of itself afterwards (an agent's) takes nothing from the person: they stay one of those
/// who have followed (Kernel 0.17.0).
async fn first_device_was_off(dsn: &str) {
    let mut r = Room::of_five(dsn).await;
    let (dev, as_e) = r.first_device_off(E, dsn).await;
    let call = Some([0xC7; 32]);
    let s = Split::new(&mut r, call, true).await;
    let ask = r.package(D, Some(s.c3)).await;
    let y = r.commit(A, call, Some(s.c3), &[], &[ask]).await;
    r.welcome(A, D, y).await;
    assert_eq!(starts_of_d(&r, &s, Some(y)).await, BTreeSet::from([s.c2b]));
    let at = r.tick();
    let follows = KeyPackageFacts {
        room: r.mls_room(),
        message: &at.to_be_bytes(),
        voice: RoomVoice::Public,
        suite: 77,
        last_resort: false,
        kem_xwing_pubkey: None,
        joined_at: Some(&s.c3.0),
        asserted_at_ms: at,
    };
    let follows = key_package(&as_e, &follows).expect("a key package");
    r.by(&dev, &follows).await;
    let starts = starts_of_d(&r, &s, Some(y)).await;
    assert!(starts.contains(&y), "E followed, by their second device");
    let (at, until) = (r.tick(), Some(2_400 + 300 * DAY));
    let word = key_record_draft(&r.people[E].key, &["agent"], at, until, None);
    r.by(&r.people[E], &word.expect("a record")).await;
    let starts = starts_of_d(&r, &s, Some(y)).await;
    assert!(starts.contains(&y), "and has followed still");
}

async fn left_the_room(dsn: &str) {
    let mut r = Room::new(dsn).await;

    // C's KeyPackage names the deciding Commit, and C leaves the room before the
    // Commit that adds D and takes C's leaf out: C is not seated at the newest head, so it is no second voice
    let call = Some([0xC6; 32]);
    let s = Split::new(&mut r, call, true).await;
    r.package(C, Some(s.c3)).await;
    let ask = r.package(D, Some(s.c3)).await;
    r.leaves(C).await;
    let y = r.commit(A, call, Some(s.c3), &[], &[ask]).await;
    r.welcome(A, D, y).await;
    assert_eq!(
        starts_with(&r, &s, Some((y, &[A, B, D]))).await,
        BTreeSet::from([s.c2b])
    );
    // B, who stayed, follows with a KeyPackage of its own: a start
    r.package(B, Some(s.c3)).await;
    assert!(starts_with(&r, &s, Some((y, &[A, B, D])))
        .await
        .contains(&y));
}

macro_rules! both {
    ($name:ident, $f:ident) => {
        mod $name {
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                super::$f("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Some((dsn, base, name)) = super::fresh_pg::fresh_pg().await else {
                    eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                super::$f(&dsn).await;
                super::fresh_pg::drop_pg(&base, &name).await;
            }
        }
    };
}

both!(a_device_decided_against_is_started_again, started_again);
both!(without_the_ask_or_a_deciding_commit_it_is_not, no_start);
both!(a_second_person_must_have_followed, second_voice);
both!(a_member_who_left_is_no_second_person, left_the_room);
both!(
    a_person_whose_first_device_was_taken_off_is_a_second_person,
    first_device_was_off
);
