//! v63.9.0 (CC 4.5.13, CC 4.5.4; Kernel 0.13) — **a community that lost its moderator, and
//! how its members choose one.**
//!
//! A public room `a` founded with `b` and `c`; `a` holds `moderate`. `a` lays the duty
//! down. From there on the room is locked: nobody is admitted, and everything held stays
//! readable. The three rank up to three members each, and the winner's acceptance seats
//! them. SQLite; Postgres where `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[path = "common/big_stack.rs"]
mod big_stack;
#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;
#[allow(unused_macros)]
#[path = "common/unread_world.rs"]
mod world;

use ciris_persist::ask::elections::{
    acceptance, ballot, decline, duty_seat_end, election_id, election_now, lay_down, room_election,
    window_held, window_landed, Counted, DutySeat, Election, ElectionAct, ElectionNow, LayDown,
    RoomElection,
};
use ciris_persist::ask::in_force::duty_holders;
use ciris_persist::ask::produce::{
    duty_conferral, found_room, further_voice, resign, DutyConferral, Founder, Founding, GroupKind,
    ResignRefs, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, roster_heads};
use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::seat::{election_wiring, Obj};
use ciris_verify_core::cde::{self, Value};
use std::collections::BTreeSet;
use world::{person, put, sign, Person};

const DAY: u64 = 86_400_000;

/// CIRISVerify 27.4.0 asks a `refs.target` of every window row. An election's has none (its
/// held row names the election, its landing the held row: CIRISConstitution rc25), so the
/// door refuses both, and until the pin moves an election ends when everybody has voted. The
/// two scenes with a window end there; with the pin that reads the rows this is `true`.
const WINDOWS_PASS_THE_DOOR: bool = false;

struct Room {
    a: Person,
    b: Person,
    c: Person,
    group: String,
    founding: Vec<u8>,
    head: RowId,
}

impl Room {
    /// `a`'s room, with `b` and `c`; `a` moderates. All of it on `a`'s node.
    async fn new(dsn: &str) -> Self {
        let (a, b, c) = (person(dsn).await, person(dsn).await, person(dsn).await);
        for p in [&a, &b, &c] {
            put(&a.engine, &p.record, "a key record").await;
        }
        let founders: Vec<Founder> = [&a, &b, &c]
            .iter()
            .map(|p| Founder {
                key: p.pen.iss.clone(),
                role: None,
            })
            .collect();
        let holder = [a.pen.iss.as_str()];
        let f = found_room(
            &a.pen,
            &Founding {
                kind: GroupKind::Community,
                name: "a room",
                founders: &founders,
                duty_holders: &[("moderate", &holder)],
                consensus_protocol: "majority",
                founded_at_ms: 1000,
                nonce: &world::fresh(),
                membership: None,
                cites: &[],
                voice: None,
            },
        )
        .expect("found_room");
        let founding = sign(&a, &f.draft).await;
        let head = put(&a.engine, &founding, "the founding").await;
        for p in [&b, &c] {
            let voice = further_voice(&founding, &p.pen).expect("voice");
            put(&a.engine, &sign(p, &voice).await, "a founder's voice").await;
        }
        Room {
            group: f.group.clone(),
            founding,
            head,
            a,
            b,
            c,
        }
    }

    async fn holds(&self, p: &Person, d: &Draft, step: &str) -> RowId {
        put(&self.a.engine, &sign(p, d).await, step).await
    }

    /// [`Self::holds`] for a window row of the election; `None` while the door refuses it.
    async fn holds_window(&self, p: &Person, d: &Draft, step: &str) -> Option<RowId> {
        if WINDOWS_PASS_THE_DOOR {
            return Some(self.holds(p, d, step).await);
        }
        let st = sign(p, d).await;
        let e = self.a.engine.put_edition2_statement(&st, None).await;
        let e = e.expect_err("the door reads an election's window: the constant goes");
        assert!(e.to_string().contains("malformed:refs"), "{step}: {e}");
        None
    }

    /// Who holds `moderate` now, as every reader of the room is told.
    async fn moderators(&self) -> BTreeSet<String> {
        let dir = self.a.engine.federation_directory();
        let held = duty_holders(dir.as_ref(), &self.group).await;
        held.expect("the duty holders")
            .remove("moderate")
            .unwrap_or_default()
    }

    async fn election(&self) -> RoomElection {
        let dir = self.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("a group id");
        room_election(dir.as_ref(), &gid).await.expect("read")
    }

    /// The election as it stands; `None` where the room has a moderator.
    async fn stands(&self) -> Option<ElectionNow> {
        let dir = self.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("a group id");
        election_now(dir.as_ref(), &gid).await.expect("read")
    }

    /// `p` accepts what the election comes to now.
    async fn takes_the_duty(&self, p: &Person, at: u64) -> RowId {
        let now = self.stands().await.expect("an election");
        assert!(now.may_accept, "{now:?}");
        assert_eq!(now.winner.as_ref(), Some(&p.pen.iss));
        let act = self.act(&now.election, at);
        let d = acceptance(&p.pen, &act, &now.counted()).expect("acceptance");
        self.holds(p, &d, "an acceptance").await
    }

    /// The newest counted changes of the room.
    async fn heads(&self) -> Vec<RowId> {
        let dir = self.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("a group id");
        let heads = roster_heads(dir.as_ref(), &gid).await;
        heads.expect("the heads").heads
    }

    /// `a` lays `moderate` down.
    async fn laid_down(&self, at: u64) -> RowId {
        self.lays_down(&self.a, &self.founding, at).await
    }

    /// `p` lays down the `moderate` that the row `seated_by` gave them.
    async fn lays_down(&self, p: &Person, seated_by: &[u8], at: u64) -> RowId {
        let d = lay_down(
            &p.pen,
            &LayDown {
                group: &self.group,
                seated_by,
                duty: "moderate",
                heads: &self.heads().await,
                stands: &[],
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("lay_down");
        self.holds(p, &d, "the duty is laid down").await
    }

    /// What of the Kernel's election and lock this store does not answer like the Kernel,
    /// read over the room as it is now. A spec that leaves one out says nothing: its rooms
    /// stay locked for ever.
    async fn unwired(&self, acceptance: RowId) -> Vec<&'static str> {
        let dir = self.a.engine.federation_directory();
        let gid = group_id32(&self.group).expect("a group id");
        let room = concluded_room(dir.as_ref(), &gid).await.expect("the room");
        let obj = Obj::Row(room.room());
        room.ask(|c, spec, law| {
            let i = c.g.idx(&acceptance).expect("the acceptance is read");
            election_wiring(c, law, spec, i, &obj, &obj)
        })
    }

    fn act<'a>(&'a self, election: &'a Election, at: u64) -> ElectionAct<'a> {
        ElectionAct {
            group: &self.group,
            election,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        }
    }

    async fn votes(&self, p: &Person, e: &Election, ranks: &[&Person], at: u64) -> RowId {
        let ranks: Vec<String> = ranks.iter().map(|r| r.pen.iss.clone()).collect();
        let d = ballot(&p.pen, &self.act(e, at), &ranks).expect("ballot");
        self.holds(p, &d, "a ballot").await
    }

    async fn accepts(
        &self,
        p: &Person,
        e: &Election,
        set: &[RowId],
        cites: &[RowId],
        at: u64,
    ) -> RowId {
        let counted = Counted {
            heads: &self.heads().await,
            set,
            cites,
        };
        let d = acceptance(&p.pen, &self.act(e, at), &counted).expect("acceptance");
        self.holds(p, &d, "an acceptance").await
    }

    /// All three vote for `p`, who accepts.
    async fn elects(&self, p: &Person, at: u64) -> RowId {
        let e = self.election().await.election.expect("an election");
        for (by, at) in [(&self.a, at), (&self.b, at + 1), (&self.c, at + 2)] {
            self.votes(by, &e, &[p], at).await;
        }
        self.takes_the_duty(p, at + 3).await
    }
}

fn only(p: &Person) -> BTreeSet<String> {
    BTreeSet::from([p.pen.iss.clone()])
}

/// The moderator leaves the duty and stays; the room is locked, and its election is named
/// by its founding record, which seated the last moderator.
async fn a_room_whose_moderator_left_the_duty(dsn: &str) {
    let r = Room::new(dsn).await;
    let before = r.election().await;
    assert!(!before.locked, "{before:?}");
    assert_eq!(r.moderators().await, only(&r.a));

    let down = r.laid_down(2_000).await;
    let now = r.election().await;
    assert!(now.locked, "{now:?}");
    assert_eq!(now.since, vec![down], "the row to look at");
    assert!(r.moderators().await.is_empty());
    let e = now.election.expect("a community has an election");
    assert_eq!(e.names, vec![r.head], "the latest seating row");
    assert_eq!(e.id, election_id(&r.group, &[r.head.0]));
    // What has no moderator is the duty: `a` is a member as before.
    let dir = r.a.engine.federation_directory();
    let gid = group_id32(&r.group).unwrap();
    let room = concluded_room(dir.as_ref(), &gid).await.expect("the room");
    assert!(room.roster().contains(&r.a.pen.iss));
}

/// Everybody has voted, so nobody waits a day: the winner's acceptance seats them at once.
async fn everybody_votes(dsn: &str) {
    let r = Room::new(dsn).await;
    assert_eq!(r.stands().await, None, "the room has a moderator");
    let down = r.laid_down(2_000).await;
    let e = r.election().await.election.expect("an election");
    let all = BTreeSet::from([&r.a, &r.b, &r.c].map(|p| p.pen.iss.clone()));
    let now = r.stands().await.expect("an election");
    assert_eq!((&now.election, &now.electorate), (&e, &all));
    assert!(now.voted.is_empty() && now.declined.is_empty() && now.windows.is_empty());
    assert_eq!((&now.winner, now.may_accept), (&None, false));
    let one = r.votes(&r.a, &e, &[&r.b], 3_000).await;
    let two = r.votes(&r.b, &e, &[&r.b, &r.c], 3_001).await;
    let now = r.stands().await.expect("an election");
    assert_eq!(now.voted.len(), 2);
    assert!(!now.may_accept, "`c` has not voted: {now:?}");
    let ballots = [one, two, r.votes(&r.c, &e, &[&r.c, &r.b], 3_002).await];
    let now = r.stands().await.expect("an election");
    assert_eq!(now.voted, all);
    assert_eq!(
        (now.winner.as_ref(), now.may_accept),
        (Some(&r.b.pen.iss), true)
    );
    let named = now.counted();
    assert_eq!(BTreeSet::from(ballots), named.set.iter().copied().collect());
    assert_eq!((named.cites, named.heads), (&[down][..], &[r.head][..]));
    assert!(r.moderators().await.is_empty(), "a count seats nobody");
    // Anybody else's acceptance concludes nothing.
    r.accepts(&r.c, &e, &ballots, &[down], 4_000).await;
    assert!(r.moderators().await.is_empty(), "the count elects `b`");
    let seat = r.takes_the_duty(&r.b, 4_001).await;
    assert_eq!(r.moderators().await, only(&r.b));
    assert_eq!(r.stands().await, None);
    let after = r.election().await;
    assert!(!after.locked, "{after:?}");
    // The next election is another one: it is named by the row that seated `b`.
    let next = after.election.expect("a community has an election");
    assert_eq!(next.names, vec![seat]);
    assert_ne!(next.id, e.id);
    assert!(r.unwired(seat).await.is_empty(), "a room with a moderator");
}

/// The members choose again as often as the duty is laid down. Each election is named by the
/// row that seated the last moderator, so a ballot of one says nothing in another.
async fn one_election_after_another(dsn: &str) {
    let r = Room::new(dsn).await;
    let down = r.laid_down(2_000).await;
    let first = r.election().await.election.expect("an election");
    let old = r.votes(&r.a, &first, &[&r.c], 2_500).await;
    let seat = {
        let ballots = [
            old,
            r.votes(&r.b, &first, &[&r.b, &r.c], 2_501).await,
            r.votes(&r.c, &first, &[&r.b, &r.c], 2_502).await,
        ];
        r.accepts(&r.b, &first, &ballots, &[down], 2_600).await
    };
    assert_eq!(r.moderators().await, only(&r.b));
    let voices = r.a.engine.federation_directory();
    let voices = voices.edition2_voices(&seat).await.expect("held");
    let down = r.lays_down(&r.b, &voices[0], 3_000).await;
    let second = r.election().await;
    assert!(second.locked, "{second:?}");
    assert!(r.unwired(seat).await.is_empty(), "a locked room");
    let second = second.election.expect("an election");
    assert_eq!(second.names, vec![seat]);
    r.accepts(&r.c, &second, &[old], &[down], 3_100).await;
    assert!(r.moderators().await.is_empty(), "a ballot of the last one");
    r.elects(&r.c, 3_200).await;
    assert_eq!(r.moderators().await, only(&r.c));
}

/// The winner does not answer: a member holds a day's grace for them, lands it, and the next
/// one accepts. The winner's own acceptance after that counts for nothing.
async fn the_winner_does_not_answer(dsn: &str) {
    let r = Room::new(dsn).await;
    let down = r.laid_down(2_000).await;
    let e = r.election().await.election.expect("an election");
    let ballots = [
        r.votes(&r.a, &e, &[&r.b, &r.c], 3_000).await,
        r.votes(&r.b, &e, &[&r.b, &r.a], 3_001).await,
        r.votes(&r.c, &e, &[&r.c], 3_002).await,
    ];
    r.accepts(&r.c, &e, &ballots, &[down], 3_500).await;
    assert!(r.moderators().await.is_empty(), "`b` is first");
    let who = &r.b.pen.iss;
    let held = window_held(&r.a.pen, &r.act(&e, 4_000), Some(who)).expect("held");
    let Some(held) = r.holds_window(&r.a, &held, "`b`'s grace").await else {
        return;
    };
    let landed = window_landed(&r.a.pen, &r.act(&e, 4_000 + DAY), &held).expect("landed");
    let landed = r.holds(&r.a, &landed, "it has run").await;
    r.accepts(&r.b, &e, &ballots, &[down, landed], 4_500 + DAY)
        .await;
    assert!(r.moderators().await.is_empty(), "`b` came too late");
    r.accepts(&r.c, &e, &ballots, &[down, landed], 5_000 + DAY)
        .await;
    assert_eq!(r.moderators().await, only(&r.c));
}

/// `a` gave the duty to `b` as well. The room is locked once both have laid it down, and the
/// election is named by the row that gave it to `b`, the latest that seated anybody.
async fn a_moderator_who_was_given_the_duty(dsn: &str) {
    let r = Room::new(dsn).await;
    let given = duty_conferral(
        &r.a.pen,
        &DutyConferral {
            delegate: &r.b.pen.iss,
            duty: "moderate",
            valid_until_ms: None,
            room: &r.group,
            head: &r.head.0,
            asserted_at_ms: 1_500,
            voice_entries: VoiceEntries::NoneCited,
        },
    )
    .expect("duty_conferral");
    let given = sign(&r.a, &given).await;
    let row = put(&r.a.engine, &given, "`a` gives it").await;
    let yes = further_voice(&given, &r.b.pen).expect("voice");
    put(&r.a.engine, &sign(&r.b, &yes).await, "`b` takes it").await;
    let both = BTreeSet::from([r.a.pen.iss.clone(), r.b.pen.iss.clone()]);
    assert_eq!(r.moderators().await, both);

    r.laid_down(2_000).await;
    assert!(!r.election().await.locked, "`b` holds it");
    r.lays_down(&r.b, &given, 2_100).await;
    let now = r.election().await;
    assert!(now.locked, "{now:?}");
    assert_eq!(now.election.expect("an election").names, vec![row]);
    r.elects(&r.c, 3_000).await;
    assert_eq!(r.moderators().await, only(&r.c));
}

/// Whoever holds the duty leaves the room: `b`, to whom `a` had given it and who is the last
/// holder once `a` has left, or whom the members elected. Everybody goes on reading the room.
async fn a_moderator_leaves_the_room(dsn: &str) {
    for elected in [false, true] {
        let r = Room::new(dsn).await;
        if elected {
            r.laid_down(2_000).await;
            r.elects(&r.b, 3_000).await;
        } else {
            let given = DutyConferral {
                delegate: &r.b.pen.iss,
                duty: "moderate",
                valid_until_ms: None,
                room: &r.group,
                head: &r.head.0,
                asserted_at_ms: 2_000,
                voice_entries: VoiceEntries::NoneCited,
            };
            let given = duty_conferral(&r.a.pen, &given).expect("duty_conferral");
            let given = sign(&r.a, &given).await;
            put(&r.a.engine, &given, "`a` gives it").await;
            let yes = further_voice(&given, &r.b.pen).expect("voice");
            put(&r.a.engine, &sign(&r.b, &yes).await, "`b` takes it").await;
        }
        assert!(r.moderators().await.contains(&r.b.pen.iss));
        let mut stay = BTreeSet::from([&r.a, &r.b, &r.c].map(|p| p.pen.iss.clone()));
        let leaves: &[&Person] = if elected { &[&r.b] } else { &[&r.a, &r.b] };
        for (p, at) in leaves.iter().copied().zip(5_000..) {
            let own = RowId::of_statement(&p.record).expect("a row id");
            let refs = ResignRefs::PublicRoom {
                head: &r.head.0,
                voice: &own.0,
                voice_cites: &[],
                trusted_through: &[],
            };
            let bye = resign(&p.pen, GroupKind::Community, &r.group, &refs, None, at);
            r.holds(p, &bye.expect("resign"), "a resignation").await;
            stay.remove(&p.pen.iss);
            let dir = r.a.engine.federation_directory();
            let gid = group_id32(&r.group).expect("a group id");
            let room = concluded_room(dir.as_ref(), &gid).await;
            let room = room.unwrap_or_else(|e| panic!("elected: {elected}: {e}"));
            assert_eq!(*room.roster(), stay, "elected: {elected}");
        }
        assert!(r.moderators().await.is_empty());
        assert!(r.election().await.locked, "elected: {elected}");
    }
}

/// Somebody who was given the duty, or elected, decides on a reported item as the founder of the
/// room did: what they withhold is withheld and what they keep is kept, by a row that names the
/// room's newest heads.
async fn the_new_moderator_decides(dsn: &str) {
    use ciris_persist::ask::moderation::{
        content_class_flag, moderator_keep, report_state, Flag, RoomAct,
    };
    use ciris_persist::ask::produce::{content_row, ContentFacts};
    use ciris_persist::present::k5::moderation::ReportState;
    for elected in [false, true] {
        let r = Room::new(dsn).await;
        let now = chrono::Utc::now().timestamp_millis();
        let at = u64::try_from(now).unwrap() - 60_000;
        if elected {
            r.laid_down(at).await;
            r.elects(&r.b, at + 1).await;
        } else {
            let given = DutyConferral {
                delegate: &r.b.pen.iss,
                duty: "moderate",
                valid_until_ms: None,
                room: &r.group,
                head: &r.head.0,
                asserted_at_ms: at,
                voice_entries: VoiceEntries::NoneCited,
            };
            let given = duty_conferral(&r.a.pen, &given).expect("duty_conferral");
            let given = sign(&r.a, &given).await;
            put(&r.a.engine, &given, "`a` gives it").await;
            let yes = further_voice(&given, &r.b.pen).expect("voice");
            put(&r.a.engine, &sign(&r.b, &yes).await, "`b` takes it").await;
        }
        let heads = r.heads().await;
        let head = heads[0];
        let dir = r.a.engine.federation_directory();
        let gid = group_id32(&r.group).expect("a group id");
        let act = |n: u64| RoomAct {
            kind: GroupKind::Community,
            group: &r.group,
            head: &head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: at + n,
        };
        for (n, keeps) in [(10u64, true), (20, false)] {
            let facts = ContentFacts {
                kind: GroupKind::Community,
                group: &r.group,
                head: &head.0,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at + n,
            };
            let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(n))]);
            let m = content_row(&r.a.pen, "chat:message:v1", &body, &facts).expect("message");
            let item = r.holds(&r.a, &m.draft, "a message").await;
            let flag = |by: &Person, class: &'static str, n: u64| {
                let f = Flag {
                    after: &[],
                    item: &item.0,
                    author: &r.a.pen.iss,
                    class,
                };
                content_class_flag(&by.pen, &act(n), &f).expect("flag")
            };
            let report = r
                .holds(&r.c, &flag(&r.c, "reported", n + 1), "a report")
                .await;
            let later = now + 3 * i64::try_from(DAY).unwrap();
            let state = async || {
                let read = report_state(dir.as_ref(), &gid, &report, None, later).await;
                read.expect("read")
            };
            assert_eq!(state().await, ReportState::Removed, "elected: {elected}");
            if keeps {
                let k = moderator_keep(&r.b.pen, &act(n + 2), &report.0).expect("keep");
                r.holds(&r.b, &k, "`b` keeps it").await;
            } else {
                r.holds(&r.b, &flag(&r.b, "infohazard", n + 2), "`b` withholds it")
                    .await;
            }
            let want = if keeps {
                ReportState::Keep
            } else {
                ReportState::Gated
            };
            assert_eq!(state().await, want, "elected: {elected}, keeps: {keeps}");
        }
    }
}

/// One has not voted: the ballot stays open for a day, between two rows of one member.
async fn one_has_not_voted(dsn: &str) {
    let r = Room::new(dsn).await;
    let down = r.laid_down(2_000).await;
    let e = r.election().await.election.expect("an election");
    let ballots = [
        r.votes(&r.a, &e, &[&r.b], 3_000).await,
        r.votes(&r.b, &e, &[&r.b], 3_001).await,
    ];
    r.accepts(&r.b, &e, &ballots, &[down], 3_500).await;
    assert!(
        r.moderators().await.is_empty(),
        "`c` can still vote: no landing closes the ballot"
    );
    let held = window_held(&r.a.pen, &r.act(&e, 4_000), None).expect("held");
    let Some(held) = r.holds_window(&r.a, &held, "the ballot's window").await else {
        return;
    };
    let early = window_landed(&r.a.pen, &r.act(&e, 4_000 + DAY / 2), &held).expect("landed");
    let early = r.holds(&r.a, &early, "a landing after half a day").await;
    r.accepts(&r.b, &e, &ballots, &[down, early], 4_100 + DAY / 2)
        .await;
    assert!(r.moderators().await.is_empty(), "half a day is no day");
    let landed = window_landed(&r.a.pen, &r.act(&e, 4_000 + DAY), &held).expect("landed");
    let landed = r.holds(&r.a, &landed, "the landing").await;
    r.accepts(&r.b, &e, &ballots, &[down, landed], 5_000 + DAY)
        .await;
    assert_eq!(r.moderators().await, only(&r.b));
}

/// The first choice declines: the count goes on without them, their ballot stays.
async fn the_first_choice_declines(dsn: &str) {
    let r = Room::new(dsn).await;
    let down = r.laid_down(2_000).await;
    let e = r.election().await.election.expect("an election");
    let mut set = vec![
        r.votes(&r.a, &e, &[&r.b, &r.c], 3_000).await,
        r.votes(&r.b, &e, &[&r.c], 3_001).await,
        r.votes(&r.c, &e, &[&r.b, &r.c], 3_002).await,
    ];
    let no = decline(&r.b.pen, &r.act(&e, 3_500)).expect("decline");
    set.push(r.holds(&r.b, &no, "`b` declines").await);
    r.accepts(&r.b, &e, &set, &[down], 4_000).await;
    assert!(r.moderators().await.is_empty(), "`b` declined");
    let now = r.stands().await.expect("an election");
    assert_eq!((now.voted.len(), now.declined), (3, only(&r.b)));
    r.takes_the_duty(&r.c, 4_001).await;
    assert_eq!(r.moderators().await, only(&r.c));
}

/// The members take the duty from a holder who will not leave it: two of three, the holder
/// apart. The holder stays in the room, and the room elects.
async fn the_members_recall_the_moderator(dsn: &str) {
    let r = Room::new(dsn).await;
    let heads = [r.head];
    let recall = DutySeat {
        group: &r.group,
        holder: &r.a.pen.iss,
        duty: "moderate",
        heads: &heads,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
        stands: &[],
        asserted_at_ms: 2_000,
    };
    let d = duty_seat_end(&r.b.pen, &recall).expect("duty_seat_end");
    // A place in the room is no duty. None is drafted, and a row that states one ends
    // nothing, whoever signs it: a removal is a row that says so.
    let place = DutySeat {
        holder: &r.c.pen.iss,
        duty: "member",
        ..recall
    };
    assert!(duty_seat_end(&r.a.pen, &place).is_err());
    let Ok(Value::Map(mut stated)) = cde::decode(&d.payload) else {
        panic!("a payload is a map");
    };
    for (k, v) in &mut stated {
        match k.as_text() {
            Some("holder") => *v = Value::Text(r.c.pen.iss.clone()),
            Some("duty") => *v = Value::Text("member".into()),
            _ => {}
        }
    }
    let family = family_of_dimension("duty_seat:end:v1").expect("a family");
    let (me, stated) = (&r.a.pen, Value::Map(stated));
    let row = draft_row(&me.kid, &me.iss, &r.c.pen.iss, "scores", &family, &stated);
    let row = sign(&r.a, &row.expect("a row")).await;
    put(&r.a.engine, &row, "it states a place").await;
    let too = sign(&r.b, &further_voice(&row, &r.b.pen).expect("voice")).await;
    put(&r.a.engine, &too, "the second voice").await;
    let dir = r.a.engine.federation_directory();
    let gid = group_id32(&r.group).expect("a group id");
    let room = concluded_room(dir.as_ref(), &gid).await.expect("the room");
    assert!(room.roster().contains(&r.c.pen.iss), "`c` is in the room");

    let one = sign(&r.b, &d).await;
    put(&r.a.engine, &one, "one voice").await;
    assert_eq!(r.moderators().await, only(&r.a), "one voice is no count");
    let two = further_voice(&one, &r.c.pen).expect("voice");
    put(&r.a.engine, &sign(&r.c, &two).await, "the second").await;
    assert!(r.moderators().await.is_empty());
    assert!(r.election().await.locked);
    r.elects(&r.b, 3_000).await;
    assert_eq!(r.moderators().await, only(&r.b));
}

macro_rules! both {
    ($($name:ident: $sqlite:ident, $postgres:ident;)*) => {$(
        #[test]
        fn $sqlite() {
            big_stack::big(|| $name("sqlite::memory:"));
        }

        #[cfg(feature = "postgres")]
        #[test]
        fn $postgres() {
            big_stack::big(|| async {
                let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $name(&dsn).await;
                fresh_pg::drop_pg(&base, &name).await;
            });
        }
    )*};
}

both! {
    a_room_whose_moderator_left_the_duty:
        a_room_whose_moderator_left_the_duty_sqlite, a_room_whose_moderator_left_the_duty_postgres;
    everybody_votes: everybody_votes_sqlite, everybody_votes_postgres;
    one_election_after_another:
        one_election_after_another_sqlite, one_election_after_another_postgres;
    the_winner_does_not_answer:
        the_winner_does_not_answer_sqlite, the_winner_does_not_answer_postgres;
    a_moderator_who_was_given_the_duty:
        a_moderator_who_was_given_the_duty_sqlite, a_moderator_who_was_given_the_duty_postgres;
    a_moderator_leaves_the_room:
        a_moderator_leaves_the_room_sqlite, a_moderator_leaves_the_room_postgres;
    the_new_moderator_decides:
        the_new_moderator_decides_sqlite, the_new_moderator_decides_postgres;
    one_has_not_voted: one_has_not_voted_sqlite, one_has_not_voted_postgres;
    the_first_choice_declines:
        the_first_choice_declines_sqlite, the_first_choice_declines_postgres;
    the_members_recall_the_moderator:
        the_members_recall_the_moderator_sqlite, the_members_recall_the_moderator_postgres;
}
