//! **Rows from where one does not look for them** change a room's reading (#1389; the holes
//! that the review of step 3's table found, one scene each). After every row the room is asked
//! again over what is kept, then with nothing kept; the two are the same. Each scene also
//! says at which row the answer changes: a scene in which nothing changes shows nothing.
//!
//! SQLite.

#![cfg(feature = "sqlite")]

#[path = "common/big_stack.rs"]
mod big_stack;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::counters::counters;
use ciris_persist::ask::moderation::{content_class_flag, window_held, window_held_citing};
use ciris_persist::ask::moderation::{window_landing, Flag, Landing, WindowAt};
use ciris_persist::ask::produce::*;
use ciris_persist::ask::rows::forget_kept_for_tests;
use ciris_persist::ask::seats::{
    concluded_room, group_id32, group_text, person_keys, rows_left_out,
};
use ciris_persist::federation::edition2::emit::{Draft, DELEGATES_TO_FAMILY};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_verify_core::cde::Value;
use world::*;

const DSN: &str = "sqlite::memory:";

/// What is kept is the process's, and each scene forgets it: they run one after another.
fn scene<F, Fut>(body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    big_stack::big(body);
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

struct Scene {
    w: World,
    last: String,
}

impl Scene {
    async fn new() -> Self {
        let w = world::world(DSN).await;
        let last = String::new();
        let mut s = Scene { w, last };
        s.last = s.ask().await;
        s
    }

    async fn ask(&self) -> String {
        let dir = self.w.engine().federation_directory();
        let gid = group_id32(&self.w.group).expect("a group id");
        match concluded_room(dir.as_ref(), &gid).await {
            Ok(r) => {
                let rows: Vec<RowId> = r.presented().rows().iter().map(|r| r.id).collect();
                format!(
                    "{:?} {:?} {:?} {} {rows:?}",
                    r.roster(),
                    r.keys_of(),
                    r.removals(),
                    hex::encode(r.over())
                )
            }
            Err(e) => format!("{e:?}"),
        }
    }

    /// Whether the room's reading names the row `st` as one that waits.
    async fn names(&self, st: &[u8]) -> bool {
        let dir = self.w.engine().federation_directory();
        let gid = group_id32(&self.w.group).expect("a group id");
        let left = rows_left_out(dir.as_ref(), &gid).await.expect("the room");
        left.iter().any(|l| l.row == id(st))
    }

    /// Whether the answer is another than before `what`; it is the one the store gives now.
    async fn changed(&mut self, what: &str) -> bool {
        let kept = self.ask().await;
        forget_kept_for_tests();
        let anew = self.ask().await;
        assert_eq!(kept, anew, "{what}: the kept answer is out of date");
        std::mem::replace(&mut self.last, anew) != self.last
    }

    /// `st` comes, and whether the answer is another then.
    async fn put(&mut self, st: &[u8], what: &str) -> bool {
        self.w.put(st, what).await;
        self.changed(what).await
    }

    async fn message(&self, by: &Person, at: u64) -> Vec<u8> {
        self.after(by, at, &[]).await
    }

    /// A message that goes on from `rows` too.
    async fn after(&self, by: &Person, at: u64, rows: &[RowId]) -> Vec<u8> {
        let rows: Vec<[u8; 32]> = rows.iter().map(|r| r.0).collect();
        let body = Value::Map(vec![(t("text"), t(&hex::encode(fresh())))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.w.group,
            head: &self.w.head.0,
            prev: rows.first(),
            further_prev: rows.get(1..).unwrap_or_default(),
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let d = content_row(&by.pen, "chat:message:v1", &body, &facts).expect("a message");
        sign(by, &d.draft).await
    }

    async fn report(&self, by: &Person, item: &RowId, author: &Person, at: u64) -> Vec<u8> {
        let flag = Flag {
            item: &item.0,
            after: &[],
            author: &author.pen.iss,
            class: "reported",
        };
        let d = content_class_flag(&by.pen, &self.w.act(at), &flag).expect("a report");
        sign(by, &d).await
    }

    async fn window(&self, by: &Person, over: &RowId, at: u64) -> Vec<u8> {
        let here = WindowAt {
            cohort_scope: "community",
            group: Some(("community_id", &self.w.group)),
        };
        sign(by, &window_held(&by.pen, &here, &over.0, at).expect("held")).await
    }

    /// A duty seat of `by`, by themselves, in the room `room`.
    fn duty(&self, by: &Person, room: &str, head: &RowId) -> Draft {
        let d = DutyConferral {
            voice_entries: VoiceEntries::NoneCited,
            delegate: &by.pen.iss,
            duty: "moderate",
            valid_until_ms: None,
            room,
            head: &head.0,
            asserted_at_ms: T0,
        };
        duty_conferral(&by.pen, &d).expect("a duty")
    }
}

/// The first device is put off its person's list by the second, and it lands. The request.
async fn a_key_is_removed(s: &mut Scene) -> RowId {
    let a = s.w.ra.pen.iss.clone();
    let d = person(DSN).await;
    let record = key_record(&KeyRecord {
        key: &d.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&a),
    });
    let record = sign(&d, &record.expect("a record")).await;
    let first = id(&s.w.ra.record);
    let add = add_at(&s.w.ra, &first, &d, 2_000);
    let add = sign(&s.w.ra, &occurrence(&s.w.ra.pen, &add).expect("an add")).await;
    let voice = sign(&d, &further_voice(&add, &d.pen).expect("voice")).await;
    s.put(&record, "the second device's record").await;
    s.put(&add, "it is added").await;
    assert!(s.put(&voice, "its own voice").await, "a key more");
    let pen = Pen {
        kid: d.pen.kid,
        iss: a.clone(),
    };
    let ask = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &a,
        occurrence_key_id: &a,
        author: None,
        for_key_id: None,
        revoked_at_ms: 3_000,
        effective_at_ms: 3_000,
        head: &id(&add).0,
        further_heads: &[],
        cites: &[id(&record).0, id(&add).0],
        trusted_through: &[],
        asserted_at_ms: 3_000,
    };
    let ask = sign(&d, &evict_device(&pen, &ask).expect("a removal")).await;
    s.put(&ask, "the second device asks the first off the list")
        .await;
    let (ask, seen) = (id(&ask).0, [s.w.head.0]);
    let held = window_held_citing(&d.pen, &at_self(), &ask, &seen, 3_100).expect("held");
    let held = sign(&d, &held).await;
    s.put(&held, "it waits").await;
    let end = 3_100 + DAY_MS;
    let land = window_landing(
        &d.pen,
        &at_self(),
        Landing::Landed,
        &ask,
        &id(&held).0,
        &[],
        end,
    );
    let land = sign(&d, &land.expect("landed")).await;
    assert!(s.put(&land, "it landed").await, "a key less");
    RowId(ask)
}

/// A key that was put off its person's list signs a message: the removal is undone, and the key
/// is one of the room again. Somebody else's message changes nothing.
#[test]
fn a_message_brings_a_removed_key_back() {
    scene(|| async {
        let mut s = Scene::new().await;
        a_key_is_removed(&mut s).await;
        let m = s.message(&s.w.rb, 5_000).await;
        assert!(!s.put(&m, "a message of somebody else").await);
        let m = s.message(&s.w.ra, 5_001).await;
        assert!(s.put(&m, "a message by the removed key").await, "it lives");
    });
}

/// The removed key signed a message that states an old time and goes on from a row nobody has yet.
/// Then that row comes, by somebody else, and it goes on from the removal: so the message stands
/// after the removal, and the key is one of the room again. The row that came is by nobody the
/// reading asked for and names nothing that it read but the removal.
#[test]
fn a_row_between_brings_a_removed_key_back() {
    scene(|| async {
        let mut s = Scene::new().await;
        let ask = a_key_is_removed(&mut s).await;
        let between = s.after(&s.w.rb, 5_000, &[ask]).await;
        let old = s.after(&s.w.ra, 900, &[id(&between)]).await;
        assert!(!s.put(&old, "an old message by the removed key").await);
        assert!(s.put(&between, "the row between").await, "it lives");
    });
}

/// A second room whose founding names the first room's head. A row of the second that waits
/// for something is of the first as well: the founding row is in its past. The first is read
/// on, and names it.
#[test]
fn a_row_of_another_room_stands_on_this_one() {
    scene(|| async {
        let mut s = Scene::new().await;
        let founders = [&s.w.ra, &s.w.x].map(|q| Founder {
            key: q.pen.iss.clone(),
            role: None,
        });
        let holder = [s.w.ra.pen.iss.as_str()];
        let founding = Founding {
            kind: GroupKind::Community,
            name: "second",
            founders: &founders,
            duty_holders: &[("moderate", &holder)],
            consensus_protocol: "majority",
            founded_at_ms: 1_500,
            nonce: &fresh(),
            membership: None,
            cites: &[s.w.head.0],
            voice: None,
        };
        let second = found_room(&s.w.ra.pen, &founding).expect("a founding");
        let one = sign(&s.w.ra, &second.draft).await;
        let two = sign(&s.w.x, &further_voice(&one, &s.w.x.pen).expect("voice")).await;
        assert!(s.put(&one, "the second room").await, "it names the first");
        s.put(&two, "its second voice").await;
        let d = s.duty(&s.w.ra, &second.group, &id(&one));
        let a = &s.w.ra.pen;
        let d = redraft(a, &d, &a.iss, "delegates_to", DELEGATES_TO_FAMILY, |m| {
            with_also_cites(m, &[[0xb2; 32]]);
        });
        let st = sign(&s.w.ra, &d).await;
        assert!(s.put(&st, "a duty in the second room").await);
        assert!(s.names(&st).await, "{}", s.last);
    });
}

/// A duty seat names the room by the digest of its founding row, the room is asked by its
/// group id.
#[test]
fn a_row_names_the_room_by_its_other_name() {
    scene(|| async {
        let mut s = Scene::new().await;
        let other = group_text(&s.w.head.0);
        assert_ne!(other, s.w.group);
        let (b, d) = (&s.w.rb.pen, s.duty(&s.w.rb, &s.w.group, &s.w.head));
        let d = redraft(b, &d, &b.iss, "delegates_to", DELEGATES_TO_FAMILY, |m| {
            set_member(m, "community_id", t(&other));
            without_ref(m, "head");
            with_also_cites(m, &[[0xb3; 32]]);
        });
        let st = sign(&s.w.rb, &d).await;
        assert!(s.put(&st, "a duty under the other name").await);
        assert!(s.names(&st).await, "{}", s.last);
    });
}

/// A report that a window row stands on comes after it. Then the message it reports is erased,
/// and then the report.
#[test]
fn a_row_under_a_window_comes_and_goes() {
    scene(|| async {
        let mut s = Scene::new().await;
        let m = s.message(&s.w.rb, 2_000).await;
        s.put(&m, "a message").await;
        let f = s.report(&s.w.rc, &id(&m), &s.w.rb, 2_004).await;
        let held = s.window(&s.w.rb, &id(&f), 2_006).await;
        let nothing = !s.put(&held, "a window over a report not here").await;
        assert!(nothing, "nothing joins it to the room");
        assert!(s.put(&f, "the report").await, "the window is of the room");
        for (n, gone) in [id(&m), id(&f)].into_iter().enumerate() {
            erase(&s.w, &gone, n).await;
            assert!(s.changed("a row under a window is erased").await);
        }
    });
}

/// A removal is held in its second voice alone, with a window over it; then its author's comes.
#[test]
fn a_row_held_already_gets_its_authors_voice() {
    scene(|| async {
        let mut s = Scene::new().await;
        let change = Change {
            kind: GroupKind::Community,
            group: &s.w.group,
            member: &s.w.rc.pen.iss,
            head: &s.w.head.0,
            further_heads: &[],
            effective_at_ms: 3_000,
            asserted_at_ms: 3_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        let gone = counted_removal(&s.w.ra.pen, &change, 3_000, &[], None).expect("a removal");
        let first = sign(&s.w.ra, &gone).await;
        let second = further_voice(&first, &s.w.rb.pen).expect("voice");
        let second = sign(&s.w.rb, &second).await;
        let held = s.window(&s.w.rb, &id(&first), 3_001).await;
        s.put(&second, "a removal in its second voice").await;
        s.put(&held, "a window over it").await;
        assert!(s.put(&first, "its author's voice").await);
    });
}

/// Drop the row `gone` under a tombstone.
async fn erase(w: &World, gone: &RowId, n: usize) {
    assert!(erase_with(w, gone, n, None).await > 0);
}

/// The same with a stub, and how many statements went.
async fn erase_with(w: &World, gone: &RowId, n: usize, stub: Option<&str>) -> u64 {
    let dir = w.engine().federation_directory();
    let now = chrono::Utc::now();
    let notice = hex::encode([n as u8 + 1; 32]);
    let done = PurgeExecution {
        notice_id: notice.clone(),
        selection_digest: "cd".repeat(32),
        claimant_key_id: w.ra.pen.iss.clone(),
        legal_basis: "steward_purge".into(),
        record_count: 1,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: w.ra.pen.iss.clone(),
        origin: "local".into(),
        executed_at: now,
        admitted_at: now,
        finalized_at: None,
    };
    let stone = PurgeTombstone {
        notice_id: notice.clone(),
        ordinal: 0,
        plane: PurgePlane::Attestation,
        record_ref: gone.hex(),
        derived_from: None,
    };
    let put = dir.purge_put_execution(&done, &[stone]).await;
    put.expect("a tombstone");
    let of = gone.hex();
    let dropped = dir.purge_drop_tombstoned_row(&gone.0, "attestation", &of, &notice, stub);
    dropped.await.expect("dropped")
}

/// A stranger's key record that names a member's record as its target joins that member's keys'
/// rows.
#[test]
fn a_strangers_record_targets_a_members() {
    scene(|| async {
        let mut s = Scene::new().await;
        let y = person(DSN).await;
        let record = key_record(&KeyRecord {
            key: &y.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: None,
        });
        let of_b = ciris_verify_core::edition2::row_ref(&id(&s.w.rb.record).0);
        let record = record.expect("a record");
        let d = redraft(&y.pen, &record, &y.pen.iss, "scores", "key:record", |m| {
            with_ref(m, "target", of_b);
        });
        let st = sign(&y, &d).await;
        assert!(s.put(&st, "a stranger's record").await);
    });
}

/// A member ends their own key and names a row the end holds good that is not here: the room
/// is read with it when it comes.
#[test]
fn a_revocation_trusts_a_row_that_comes_later() {
    scene(|| async {
        let mut s = Scene::new().await;
        let m = s.message(&s.w.rb, 2_000).await;
        let b = &s.w.rb.pen;
        let end = revoke_key(
            b,
            &KeyRevocation {
                revoked_key: &b.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                cites: &[s.w.head.0],
                trusted_through: &[id(&m).0],
                asserted_at_ms: 3_000,
            },
        );
        let end = sign(&s.w.rb, &end.expect("a revocation")).await;
        assert!(s.put(&end, "the end of a member's key").await);
        assert!(s.put(&m, "the row it trusts").await, "a row more");
    });
}

/// Rows of a room that stand on a removal which names the removed member's last message: a
/// long talk lies behind each, and they end no reading of somebody elsewhere.
#[test]
fn a_long_talk_behind_a_removal_spares_the_others() {
    scene(|| async {
        let mut s = Scene::new().await;
        let mut last: Option<RowId> = None;
        for i in 0..60 {
            let body = Value::Map(vec![(t("text"), t(&hex::encode(fresh())))]);
            let facts = ContentFacts {
                kind: GroupKind::Community,
                group: &s.w.group,
                head: &s.w.head.0,
                prev: last.as_ref().map(|p| &p.0),
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: 2_000 + i,
            };
            let d = content_row(&s.w.rb.pen, "chat:message:v1", &body, &facts).expect("a word");
            last = Some(s.w.put(&sign(&s.w.rb, &d.draft).await, "a word").await);
        }
        let change = Change {
            kind: GroupKind::Community,
            group: &s.w.group,
            member: &s.w.rb.pen.iss,
            head: &s.w.head.0,
            further_heads: &[],
            effective_at_ms: 9_000,
            asserted_at_ms: 9_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        let tip = [last.expect("a word").0];
        let gone = counted_removal(&s.w.ra.pen, &change, 9_000, &tip, None).expect("a removal");
        let one = sign(&s.w.ra, &gone).await;
        let two = sign(&s.w.rc, &further_voice(&one, &s.w.rc.pen).expect("voice")).await;
        s.put(&one, "a removal").await;
        s.put(&two, "its second voice").await;
        let elsewhere = s.w.p.a.pen.iss.clone();
        let dir = s.w.engine().federation_directory();
        person_keys(dir.as_ref(), &elsewhere).await.expect("keys");
        let duty = sign(&s.w.ra, &s.duty(&s.w.ra, &s.w.group, &id(&one))).await;
        let before = counters();
        s.w.put(&duty, "a later duty").await;
        person_keys(dir.as_ref(), &elsewhere).await.expect("keys");
        let after = counters();
        assert_eq!(after.seat_ends_far, before.seat_ends_far);
        assert!(
            after.seat_sets_shared > before.seat_sets_shared,
            "the reading elsewhere is given out as it was"
        );
        s.changed("a later duty").await;
    });
}

/// A stub is kept only of a row that goes. One that came alone would change a room that left
/// out a row over it, and no change of a statement would say so.
#[test]
fn no_stub_is_kept_of_a_row_that_is_not_here() {
    scene(|| async {
        let mut s = Scene::new().await;
        let m = s.message(&s.w.x, 1_900).await;
        let gone = id(&m);
        let (x, d) = (&s.w.x.pen, s.duty(&s.w.x, &s.w.group, &s.w.head));
        let d = redraft(x, &d, &x.iss, "delegates_to", DELEGATES_TO_FAMILY, |v| {
            with_also_cites(v, &[gone.0]);
        });
        let duty = sign(&s.w.x, &d).await;
        s.put(&duty, "a stranger's duty over a row not here").await;
        let dir = s.w.engine().federation_directory();
        let dropped = erase_with(&s.w, &gone, 7, Some("{}")).await;
        assert_eq!(dropped, 0, "it is not here");
        let stub = dir.purge_row_stub(&gone.hex()).await.expect("a look");
        assert!(stub.is_none(), "nothing is kept of it");
        assert!(!s.changed("a stub that is not kept").await);
    });
}

/// SQLite has one door for its reads. A read that does not say what it asks makes the reading
/// around it good for one state: a question that somebody forgets to note costs a reading and
/// not a wrong answer.
#[cfg(feature = "test-anchor")]
#[test]
fn a_read_that_nobody_describes_is_noted_as_such() {
    scene(|| async {
        let s = Scene::new().await;
        let dir = s.w.engine().federation_directory();
        let noted = ciris_persist::ask::rows::the_store_notes_what_it_is_asked(dir.as_ref()).await;
        assert_eq!(noted.expect("read"), [true, true, true]);
    });
}
