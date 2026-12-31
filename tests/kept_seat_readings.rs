//! v63.9.0 — **a seat reading is kept until a row comes that can change it**
//! (`ask::seats::kept_sets`). A room of three, one of its members with two devices: after each
//! row that arrives, every question is answered as it was kept, then once more with nothing
//! kept, and the two are the same. What a message costs is counted too: no gather.
//!
//! The counters are the process's, so the scenes run one after another. SQLite; Postgres where
//! `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[path = "common/big_stack.rs"]
mod big_stack;
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::counters;
use ciris_persist::ask::moderation::{content_class_flag, window_held, Flag, VoteState, WindowAt};
use ciris_persist::ask::produce::{
    content_row, counted_removal, found_room, further_voice, Change, ContentFacts, Founder,
    Founding, GroupKind, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::rows::forget_kept_for_tests;
use ciris_persist::ask::seats::{
    concluded_room, concluded_room_with, group_id32, person_at, person_keys, person_of_key, Reader,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use world::{fresh, sign, world, Person, World};

/// The scenes run one at a time.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Whether a gather more or less says something: not where every kept reading that is given
/// out is made again to be compared (`CIRIS_PERSIST_CHECK_KEPT_SETS`).
fn counted() -> bool {
    std::env::var_os("CIRIS_PERSIST_CHECK_KEPT_SETS").is_none()
}

struct Scene {
    w: World,
    /// Rows asked about by id, held or not.
    asked: Vec<RowId>,
}

impl Scene {
    /// Every question, answered: whose key each is, each person's keys, the room, and the
    /// room with each asked row.
    async fn answers(&self) -> Vec<String> {
        let w = &self.w;
        let dir = w.engine().federation_directory();
        let dir = dir.as_ref();
        let gid = group_id32(&w.group).expect("a group id");
        let mut out = Vec::new();
        for p in [&w.p.a, &w.p.b, &w.p.d2, &w.ra, &w.rb, &w.rc, &w.x] {
            let k = &p.pen.iss;
            let of = person_of_key(dir, k, Reader::Everyone).await;
            out.push(format!("whose {k}: {of:?}"));
            out.push(format!("keys of {k}: {:?}", person_keys(dir, k).await));
        }
        let mut rooms = vec![("the room".to_owned(), concluded_room(dir, &gid).await)];
        for id in &self.asked {
            let with = concluded_room_with(dir, &gid, vec![*id]).await;
            rooms.push((format!("the room with {id:?}"), with));
            let at = person_at(dir, &w.rb.pen.iss, id).await;
            out.push(format!("whose key is b's at {id:?}: {at:?}"));
        }
        for (what, room) in rooms {
            out.push(match room {
                Ok(r) => {
                    let rows: Vec<RowId> = r.presented().rows().iter().map(|r| r.id).collect();
                    let (roster, keys, gone) = (r.roster(), r.keys_of(), r.removals());
                    let over = hex::encode(r.over());
                    format!("{what}: {over} {rows:?} {roster:?} {keys:?} {gone:?}")
                }
                Err(e) => format!("{what}: {e:?}"),
            });
        }
        out
    }

    /// The questions asked over what is kept, and how many gathers that took (`None` where
    /// that is not counted); then over nothing kept. The answers are the same.
    async fn step(&self, what: &str) -> (Vec<String>, Option<u64>) {
        let before = counters().seat_gathers;
        let kept = self.answers().await;
        let gathers = counters().seat_gathers - before;
        forget_kept_for_tests();
        let anew = self.answers().await;
        assert_eq!(kept, anew, "{what}: a kept reading is out of date");
        (anew, counted().then_some(gathers))
    }

    async fn holds(&self, st: &[u8], what: &str) -> RowId {
        self.w.put(st, what).await
    }

    /// A message of `by`, written after the room's founding.
    async fn message(&self, by: &Person, answers: Option<&RowId>, at: u64) -> Vec<u8> {
        let text = Value::Text(hex::encode(fresh()));
        let body = Value::Map(vec![(Value::Text("text".into()), text)]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.w.group,
            head: &self.w.head.0,
            prev: None,
            further_prev: &[],
            answers: answers.map(|a| &a.0),
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        };
        let d = content_row(&by.pen, "chat:message:v1", &body, &facts).expect("a message");
        sign(by, &d.draft).await
    }

    /// `by`'s report of `item`, a row of `author`.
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
}

async fn every_row_that_matters_ends_a_reading(dsn: &str) {
    let _one = ONE.lock().await;
    let mut s = Scene {
        asked: Vec::new(),
        w: world(dsn).await,
    };
    let (first, made) = s.step("the start").await;
    assert_ne!(made, Some(0), "nothing was kept yet");
    let (_, made) = s.step("asked again").await;
    assert_eq!(made.unwrap_or(0), 0, "nothing changed");

    // Messages, a reply to one nobody holds, and a report: rows of a room's content. No
    // reading of the room or of a person can change by them, and none is made again.
    let m1 = s.message(&s.w.rb, None, 2_000).await;
    let unheld = s.message(&s.w.ra, None, 2_001).await;
    let unheld_id = RowId::of_statement(&unheld).expect("row id");
    let reply = s.message(&s.w.rc, Some(&unheld_id), 2_002).await;
    let m1_id = s.holds(&m1, "a message").await;
    s.holds(&reply, "a reply to a message not held").await;
    let f1 = s.report(&s.w.rc, &m1_id, &s.w.rb, 2_003).await;
    s.holds(&f1, "a report").await;
    let (now, made) = s.step("two messages and a report").await;
    assert_eq!(made.unwrap_or(0), 0, "a row of content ends no reading");
    assert_eq!(now, first);

    // Rows asked for by id: one held, one not. The one that comes is read the next time,
    // and the readings that never asked for it stay.
    s.asked = vec![m1_id, unheld_id];
    let (waits, _) = s.step("asked about two messages").await;
    s.holds(&unheld, "the message that was not held").await;
    let (read, made) = s.step("the message came").await;
    assert_ne!(read, waits, "it is read now");
    assert_eq!(made.unwrap_or(2), 2, "the two that had asked for it alone");

    // A member holds the window of a report that is not here yet: that row names the
    // report alone, so nothing joins it to the room. The report comes late and does.
    let f2 = s.report(&s.w.ra, &m1_id, &s.w.rb, 2_004).await;
    let f2_id = RowId::of_statement(&f2).expect("row id");
    let at = WindowAt {
        cohort_scope: "community",
        group: Some(("community_id", &s.w.group)),
    };
    let held = window_held(&s.w.rb.pen, &at, &f2_id.0, 2_005).expect("a held row");
    s.holds(&sign(&s.w.rb, &held).await, "a window held").await;
    let (before, made) = s.step("a window held").await;
    assert_eq!(made.unwrap_or(0), 0, "nobody asked for it, by any way");
    s.holds(&f2, "the report it is held on").await;
    let (after, made) = s.step("the report came").await;
    assert_ne!(made, Some(0), "it joins a row of the seat law to the room");
    assert_ne!(before, after, "the room's rows are others now");

    // Two of the three found another room, in one voice, then in both. Nothing asked here
    // can change by it: not who they are, not the room they sit in.
    let founders = [&s.w.rb, &s.w.rc].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let holder = [s.w.rb.pen.iss.as_str()];
    let founding = Founding {
        kind: GroupKind::Community,
        name: "another room",
        founders: &founders,
        duty_holders: &[("moderate", &holder)],
        consensus_protocol: "majority",
        founded_at_ms: 2_500,
        nonce: &fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let founded = found_room(&s.w.rb.pen, &founding).expect("a founding");
    let one = sign(&s.w.rb, &founded.draft).await;
    let two = sign(&s.w.rc, &further_voice(&one, &s.w.rc.pen).expect("voice")).await;
    for st in [&one, &two] {
        s.holds(st, "another room").await;
        let (now, made) = s.step("another room is founded").await;
        assert_eq!(made.unwrap_or(0), 0, "it is no room of these questions");
        assert_eq!(now, after);
    }

    // The second device's yes to a third: the person's list, and nobody's room.
    let yes = s.w.p.vote(&s.w.p.b, VoteState::Assent, &s.w.p.prop).await;
    s.holds(&yes, "a yes").await;
    let (listed, _) = s.step("a device was let in").await;
    assert_ne!(listed, after);

    // A member is put out by the other two: one voice first, then the count.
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
    let one = sign(&s.w.ra, &gone).await;
    let two = further_voice(&one, &s.w.rb.pen).expect("voice");
    s.holds(&one, "a removal in one voice").await;
    s.step("a removal in one voice").await;
    s.holds(&sign(&s.w.rb, &two).await, "its second voice")
        .await;
    s.step("a removal in two voices").await;
    let room = s.w.room().await.expect("the room");
    assert!(!room.contains(&s.w.rc.pen.iss), "c is out: {room:?}");
}

#[test]
fn every_row_that_matters_ends_a_reading_sqlite() {
    big_stack::big(|| every_row_that_matters_ends_a_reading("sqlite::memory:"));
}

#[cfg(feature = "postgres")]
#[test]
fn every_row_that_matters_ends_a_reading_postgres() {
    big_stack::big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        every_row_that_matters_ends_a_reading(&dsn).await;
        fresh_pg::drop_pg(&base, &name).await;
    });
}
