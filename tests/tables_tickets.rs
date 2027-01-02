//! `TicketService` on SQLite and on the new store: the same calls, the same answers (CIRISPersist#1389, step 5).
//!
//! 1. The scenes of `src/tickets/sqlite.rs`, each run on both.
//! 2. The same calls by chance on both, for several seeds.
//! 3. A call that touches a handful of facts, whatever the number of tickets.
#![cfg(all(feature = "sqlite", feature = "cirislens_tickets"))]

use chrono::{DateTime, TimeZone, Utc};
use ciris_persist::host::clock::{install, FixedClock};
#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend; // AT-THE-CUT
use ciris_persist::store::Backend;
use ciris_persist::tickets::sqlite::SqliteTicketBackend; // AT-THE-CUT
use ciris_persist::tickets::{
    Error, Ticket, TicketCursor, TicketFilter, TicketService, TicketStatus,
};
use serde_json::json;
use std::sync::Arc;

#[path = "common/answers.rs"]
mod answers;

const STATUSES: [TicketStatus; 9] = [
    TicketStatus::Proposed,
    TicketStatus::Pending,
    TicketStatus::Assigned,
    TicketStatus::InProgress,
    TicketStatus::Blocked,
    TicketStatus::Deferred,
    TicketStatus::Completed,
    TicketStatus::Cancelled,
    TicketStatus::Failed,
];

async fn on_sqlite() -> (SqliteBackend, SqliteTicketBackend) {
    // AT-THE-CUT
    let backend = SqliteBackend::open_in_memory().await.unwrap(); // AT-THE-CUT
    backend.run_migrations().await.unwrap();
    let svc = SqliteTicketBackend::new(backend.conn_handle()); // AT-THE-CUT
    (backend, svc)
}

#[cfg(feature = "ceg")]
async fn on_ceg() -> CegBackend {
    CegBackend::open_in_memory().await.unwrap()
}

fn at(s: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + s, 123_456_000).unwrap()
}

fn ticket(id: &str, status: TicketStatus) -> Ticket {
    Ticket {
        ticket_id: id.into(),
        sop: "sop-a".into(),
        ticket_type: "kind".into(),
        status,
        priority: 5,
        email: "a@example.org".into(),
        user_identifier: None,
        submitted_at: at(0),
        deadline: None,
        last_updated: at(0),
        completed_at: None,
        metadata: json!({}),
        notes: None,
        automated: false,
        correlation_id: None,
        agent_occurrence_id: "occ".into(),
        created_at: at(0),
    }
}

fn kind<T>(r: &Result<T, Error>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.kind().into(),
    }
}

fn all() -> TicketFilter {
    TicketFilter::default()
}

async fn ids(svc: &impl TicketService, f: TicketFilter) -> Vec<String> {
    let page = svc.list_tickets(f, None, 10_000).await.unwrap();
    page.items.into_iter().map(|t| t.ticket_id).collect()
}

/// Every column goes in and comes back; what is not valid is refused.
async fn round_trip_and_refusals(svc: &impl TicketService) {
    assert!(svc.get_ticket("nope").await.unwrap().is_none());
    assert_eq!(kind(&svc.get_ticket("").await), "tickets_invalid_argument");
    let full = Ticket {
        ticket_id: "full".into(),
        sop: "sop-x".into(),
        ticket_type: "a_type".into(),
        status: TicketStatus::InProgress,
        priority: 9,
        email: "who@example.org".into(),
        user_identifier: Some("user-1".into()),
        submitted_at: at(1),
        deadline: Some(at(100)),
        last_updated: at(2),
        completed_at: Some(at(3)),
        metadata: json!({"a": [1, 2.5, null], "b": {"c": "d"}}),
        notes: Some("a note".into()),
        automated: true,
        correlation_id: Some("corr".into()),
        agent_occurrence_id: "occ-9".into(),
        created_at: at(4),
    };
    svc.upsert_ticket(full.clone()).await.unwrap();
    assert_eq!(svc.get_ticket("full").await.unwrap(), Some(full.clone()));
    for status in STATUSES {
        let mut t = ticket("s", status);
        t.ticket_id = format!("s-{}", status.as_sql_str());
        svc.upsert_ticket(t.clone()).await.unwrap();
        assert_eq!(svc.get_ticket(&t.ticket_id).await.unwrap(), Some(t));
    }
    for bad in [
        Ticket {
            ticket_id: String::new(),
            ..full.clone()
        },
        Ticket {
            sop: String::new(),
            ..full.clone()
        },
        Ticket {
            ticket_type: String::new(),
            ..full.clone()
        },
        Ticket {
            email: String::new(),
            ..full.clone()
        },
        Ticket {
            agent_occurrence_id: String::new(),
            ..full.clone()
        },
        Ticket {
            priority: 0,
            ..full.clone()
        },
        Ticket {
            priority: 11,
            ..full.clone()
        },
    ] {
        assert_eq!(
            kind(&svc.upsert_ticket(bad).await),
            "tickets_invalid_argument"
        );
    }
    for ok in [1, 10] {
        let mut t = ticket(&format!("p{ok}"), TicketStatus::Pending);
        t.priority = ok;
        svc.upsert_ticket(t).await.unwrap();
    }
}

/// An update keeps the two times of the first write and takes all the rest, also what is empty now.
async fn upsert_keeps_first_times(svc: &impl TicketService) {
    let mut first = ticket("t", TicketStatus::Pending);
    first.submitted_at = at(10);
    first.created_at = at(11);
    first.user_identifier = Some("u".into());
    first.deadline = Some(at(50));
    first.notes = Some("n".into());
    first.completed_at = Some(at(60));
    first.correlation_id = Some("c".into());
    svc.upsert_ticket(first.clone()).await.unwrap();
    svc.upsert_ticket(first.clone()).await.unwrap();
    assert_eq!(svc.get_ticket("t").await.unwrap(), Some(first.clone()));
    let mut second = ticket("t", TicketStatus::Completed);
    second.submitted_at = at(-500);
    second.created_at = at(-600);
    second.last_updated = at(7);
    second.email = "other@example.org".into();
    second.automated = true;
    svc.upsert_ticket(second.clone()).await.unwrap();
    let got = svc.get_ticket("t").await.unwrap().unwrap();
    second.submitted_at = at(10);
    second.created_at = at(11);
    assert_eq!(got, second);
    assert!(got.user_identifier.is_none() && got.deadline.is_none() && got.notes.is_none());
}

async fn filters_and_cursor(svc: &impl TicketService) {
    let put = |id: &str, st, occ: &str, sop: &str, email: &str, up: i64, due: Option<i64>| {
        let mut t = ticket(id, st);
        t.agent_occurrence_id = occ.into();
        t.sop = sop.into();
        t.email = email.into();
        t.last_updated = at(up);
        t.deadline = due.map(at);
        t.ticket_type = if id.len() > 1 {
            "long".into()
        } else {
            "kind".into()
        };
        t.automated = id == "d";
        t
    };
    let set = [
        put("a", TicketStatus::Pending, "o1", "s1", "x@e.org", 10, None),
        put(
            "b",
            TicketStatus::Assigned,
            "o1",
            "s1",
            "y@e.org",
            20,
            Some(200),
        ),
        put(
            "c",
            TicketStatus::Completed,
            "o1",
            "s2",
            "x@e.org",
            20,
            Some(100),
        ),
        put(
            "d",
            TicketStatus::Assigned,
            "o2",
            "s1",
            "x@e.org",
            30,
            Some(100),
        ),
        put(
            "ab",
            TicketStatus::Assigned,
            "o2",
            "s2",
            "y@e.org",
            20,
            None,
        ),
    ];
    for t in &set {
        svc.upsert_ticket(t.clone()).await.unwrap();
    }
    assert_eq!(ids(svc, all()).await, ["d", "c", "b", "ab", "a"]);
    let f = |g: fn(&mut TicketFilter)| {
        let mut f = all();
        g(&mut f);
        f
    };
    assert_eq!(
        ids(svc, f(|f| f.sop = Some("s1".into()))).await,
        ["d", "b", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.ticket_type = Some("long".into()))).await,
        ["ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.status = Some(TicketStatus::Assigned))).await,
        ["d", "b", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.email = Some("x@e.org".into()))).await,
        ["d", "c", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.agent_occurrence_id = Some("o2".into()))).await,
        ["d", "ab"]
    );
    assert_eq!(ids(svc, f(|f| f.automated = Some(true))).await, ["d"]);
    assert_eq!(
        ids(svc, f(|f| f.automated = Some(false))).await,
        ["c", "b", "ab", "a"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.agent_occurrence_id = Some("o1".into());
                f.sop = Some("s1".into());
                f.status = Some(TicketStatus::Assigned);
            })
        )
        .await,
        ["b"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.agent_occurrence_id = Some("o2".into());
                f.sop = Some("s2".into());
            })
        )
        .await,
        ["ab"]
    );
    // the deadline: a ticket without one is never due, and a deadline on the bound is due
    assert_eq!(
        ids(svc, f(|f| f.deadline_before = Some(at(100)))).await,
        ["d", "c"]
    );
    assert_eq!(
        ids(svc, f(|f| f.deadline_before = Some(at(199)))).await,
        ["d", "c"]
    );
    assert_eq!(
        ids(svc, f(|f| f.deadline_before = Some(at(200)))).await,
        ["d", "c", "b"]
    );
    assert_eq!(
        ids(svc, f(|f| f.deadline_before = Some(at(99)))).await,
        Vec::<String>::new()
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.deadline_before = Some(at(200));
                f.status = Some(TicketStatus::Assigned);
            })
        )
        .await,
        ["d", "b"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.deadline_before = Some(at(200));
                f.last_updated_before = Some(at(20));
            })
        )
        .await,
        ["c", "b"]
    );
    assert_eq!(
        ids(svc, f(|f| f.last_updated_after = Some(at(20)))).await,
        ["d", "c", "b", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.last_updated_before = Some(at(20)))).await,
        ["c", "b", "ab", "a"]
    );
    let mut due = all();
    due.deadline_before = Some(at(200));
    let page = svc.list_tickets(due.clone(), None, 2).await.unwrap();
    assert_eq!(page.items.len(), 2);
    let rest = svc.list_tickets(due, page.next_cursor, 2).await.unwrap();
    assert_eq!(
        rest.items
            .iter()
            .map(|t| t.ticket_id.as_str())
            .collect::<Vec<_>>(),
        ["b"]
    );

    let mut seen = vec![];
    let mut cursor = None;
    loop {
        let page = svc.list_tickets(all(), cursor, 2).await.unwrap();
        seen.extend(page.items.iter().map(|t| t.ticket_id.clone()));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, ["d", "c", "b", "ab", "a"]);
    assert!(svc
        .list_tickets(all(), None, 5)
        .await
        .unwrap()
        .next_cursor
        .is_some());
    assert!(svc
        .list_tickets(all(), None, 6)
        .await
        .unwrap()
        .next_cursor
        .is_none());
    for bad in [0, -1, 10_001] {
        assert_eq!(
            kind(&svc.list_tickets(all(), None, bad).await),
            "tickets_invalid_argument"
        );
    }
    let mut c = TicketCursor::from_trailing(at(20), "b".into());
    c.version = "v2".into();
    assert_eq!(
        kind(&svc.list_tickets(all(), Some(c), 5).await),
        "tickets_invalid_argument"
    );
}

async fn assign(svc: &impl TicketService) {
    let clock = Arc::new(FixedClock::new(at(500)));
    install(clock.clone());
    assert!(!svc.assign_ticket("ghost", "u", None).await.unwrap());
    assert_eq!(
        kind(&svc.assign_ticket("", "u", None).await),
        "tickets_invalid_argument"
    );
    assert_eq!(
        kind(&svc.assign_ticket("t", "", None).await),
        "tickets_invalid_argument"
    );
    svc.upsert_ticket(ticket("t", TicketStatus::Pending))
        .await
        .unwrap();
    // the status is Assigned if none is given
    assert!(svc.assign_ticket("t", "alice", None).await.unwrap());
    let got = svc.get_ticket("t").await.unwrap().unwrap();
    assert_eq!(
        (got.user_identifier.as_deref(), got.status, got.last_updated),
        (Some("alice"), TicketStatus::Assigned, at(500))
    );
    // the same user again changes nothing, not the status that was asked for
    clock.set(at(600));
    assert!(svc
        .assign_ticket("t", "alice", Some(TicketStatus::Blocked))
        .await
        .unwrap());
    assert_eq!(svc.get_ticket("t").await.unwrap().unwrap(), got);
    // another user takes it, with the status asked for
    assert!(svc
        .assign_ticket("t", "bob", Some(TicketStatus::InProgress))
        .await
        .unwrap());
    let got = svc.get_ticket("t").await.unwrap().unwrap();
    assert_eq!(
        (got.user_identifier.as_deref(), got.status, got.last_updated),
        (Some("bob"), TicketStatus::InProgress, at(600))
    );
    // a ticket that was assigned to nobody and is not pending
    svc.upsert_ticket(ticket("done", TicketStatus::Completed))
        .await
        .unwrap();
    assert!(svc.assign_ticket("done", "carol", None).await.unwrap());
    assert_eq!(
        svc.get_ticket("done").await.unwrap().unwrap().status,
        TicketStatus::Assigned
    );
    // it moves in the list
    assert_eq!(ids(svc, all()).await[0], "t");
}

async fn update_status(svc: &impl TicketService) {
    let clock = Arc::new(FixedClock::new(at(500)));
    install(clock.clone());
    assert!(!svc
        .update_ticket_status("ghost", TicketStatus::Failed, None, None)
        .await
        .unwrap());
    assert_eq!(
        kind(
            &svc.update_ticket_status("", TicketStatus::Failed, None, None)
                .await
        ),
        "tickets_invalid_argument"
    );
    let mut t = ticket("t", TicketStatus::Pending);
    t.notes = Some("first".into());
    t.completed_at = Some(at(1));
    svc.upsert_ticket(t).await.unwrap();
    // nothing given keeps the note and the time
    assert!(svc
        .update_ticket_status("t", TicketStatus::Blocked, None, None)
        .await
        .unwrap());
    let got = svc.get_ticket("t").await.unwrap().unwrap();
    assert_eq!(
        (
            got.status,
            got.notes.as_deref(),
            got.completed_at,
            got.last_updated
        ),
        (TicketStatus::Blocked, Some("first"), Some(at(1)), at(500))
    );
    clock.set(at(501));
    svc.update_ticket_status(
        "t",
        TicketStatus::Completed,
        Some(at(77)),
        Some("last".into()),
    )
    .await
    .unwrap();
    let got = svc.get_ticket("t").await.unwrap().unwrap();
    assert_eq!(
        (
            got.status,
            got.notes.as_deref(),
            got.completed_at,
            got.last_updated
        ),
        (TicketStatus::Completed, Some("last"), Some(at(77)), at(501))
    );
    // an empty note is a note
    svc.update_ticket_status("t", TicketStatus::Completed, None, Some(String::new()))
        .await
        .unwrap();
    assert_eq!(
        svc.get_ticket("t").await.unwrap().unwrap().notes.as_deref(),
        Some("")
    );
    for status in STATUSES {
        assert!(svc
            .update_ticket_status("t", status, None, None)
            .await
            .unwrap());
        assert_eq!(svc.get_ticket("t").await.unwrap().unwrap().status, status);
        let mut f = all();
        f.status = Some(status);
        assert_eq!(ids(svc, f).await, ["t"]);
    }
}

/// Tickets with one time come in the order of their ids, the last first.
async fn a_tie_is_by_id(svc: &impl TicketService) {
    for id in ["k", "c", "h", "a", "f", "m", "d", "b", "z", "q"] {
        let mut t = ticket(id, TicketStatus::Pending);
        t.deadline = Some(at(5));
        svc.upsert_ticket(t).await.unwrap();
    }
    let want = ["z", "q", "m", "k", "h", "f", "d", "c", "b", "a"];
    assert_eq!(ids(svc, all()).await, want);
    let mut due = all();
    due.deadline_before = Some(at(5));
    assert_eq!(ids(svc, due).await, want);
    let mut f = all();
    f.email = Some("a@example.org".into());
    assert_eq!(ids(svc, f).await, want);
}

/// Each scene on both.
macro_rules! scenes {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            use super::*;
            #[tokio::test]
            async fn on_sqlite_and_on_the_store() { // AT-THE-CUT
                let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
                super::$name(&sqlite).await; // AT-THE-CUT
                #[cfg(feature = "ceg")]
                super::$name(&on_ceg().await).await;
            }
        }
    )*};
}
scenes!(
    round_trip_and_refusals,
    upsert_keeps_first_times,
    filters_and_cursor,
    assign,
    update_status,
    a_tie_is_by_id,
);

/// What needs both: the new store is there.
#[cfg(feature = "ceg")]
mod on_both {
    use super::*;
    use chrono::Duration;

    /// The store is closed and opened again.
    #[tokio::test]
    async fn the_tickets_are_there_after_a_close_and_an_open() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        let mut t = ticket("t", TicketStatus::Pending);
        t.deadline = Some(at(50));
        t.submitted_at = at(9);
        {
            let svc = CegBackend::open(&path).await.unwrap();
            svc.upsert_ticket(t.clone()).await.unwrap();
        }
        let svc = CegBackend::open(&path).await.unwrap();
        assert_eq!(svc.get_ticket("t").await.unwrap(), Some(t.clone()));
        let mut later = t.clone();
        later.submitted_at = at(99);
        svc.upsert_ticket(later).await.unwrap();
        assert_eq!(
            svc.get_ticket("t").await.unwrap().unwrap().submitted_at,
            at(9)
        );
        let mut due = all();
        due.deadline_before = Some(at(50));
        assert_eq!(ids(&svc, due).await, ["t"]);
        assert!(svc.assign_ticket("t", "u", None).await.unwrap());
    }

    // ---- the same calls by chance

    struct Chance(u64);

    impl Chance {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
            &from[self.below(from.len())]
        }
        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }
    }

    const IDS: [&str; 6] = ["a", "b", "ab", "x1", "x2", "é"];
    const SOPS: [&str; 2] = ["s1", "s2"];
    const OCCS: [&str; 2] = ["o1", "o2"];
    const EMAILS: [&str; 2] = ["x@e.org", "y@e.org"];

    fn a_time(c: &mut Chance) -> DateTime<Utc> {
        let base = at(*c.pick(&[0, 1, 1, 2, 3, 3600, 86_400]));
        if c.one_in(5) {
            base + Duration::nanoseconds(600)
        } else {
            base
        }
    }

    fn a_ticket(c: &mut Chance) -> Ticket {
        let mut t = ticket(c.pick(&IDS), *c.pick(&STATUSES));
        t.sop = (*c.pick(&SOPS)).into();
        t.ticket_type = (*c.pick(&["kind", "long"])).into();
        t.email = (*c.pick(&EMAILS)).into();
        t.agent_occurrence_id = (*c.pick(&OCCS)).into();
        if c.one_in(40) {
            t.sop.clear();
        }
        t.priority = if c.one_in(30) {
            *c.pick(&[0, 11, -3])
        } else {
            1 + c.below(10) as i32
        };
        t.user_identifier = c.one_in(2).then(|| (*c.pick(&["u1", "u2"])).into());
        t.submitted_at = a_time(c);
        t.created_at = a_time(c);
        t.last_updated = a_time(c);
        t.deadline = c.one_in(2).then(|| a_time(c));
        t.completed_at = c.one_in(3).then(|| a_time(c));
        t.metadata = json!({"n": c.below(4), "f": 1.5});
        t.notes = c.one_in(3).then(|| "note".into());
        t.automated = c.one_in(2);
        t.correlation_id = c.one_in(3).then(|| "corr".into());
        t
    }

    fn a_filter(c: &mut Chance) -> TicketFilter {
        let mut f = all();
        if c.one_in(3) {
            f.sop = Some((*c.pick(&SOPS)).into());
        }
        if c.one_in(4) {
            f.ticket_type = Some((*c.pick(&["kind", "long"])).into());
        }
        if c.one_in(3) {
            f.status = Some(*c.pick(&STATUSES));
        }
        if c.one_in(4) {
            f.email = Some((*c.pick(&EMAILS)).into());
        }
        if c.one_in(3) {
            f.agent_occurrence_id = Some((*c.pick(&OCCS)).into());
        }
        if c.one_in(4) {
            f.automated = Some(c.one_in(2));
        }
        if c.one_in(3) {
            f.deadline_before = Some(a_time(c));
        }
        if c.one_in(4) {
            f.last_updated_after = Some(a_time(c));
        }
        if c.one_in(4) {
            f.last_updated_before = Some(a_time(c));
        }
        f
    }

    #[derive(Debug, PartialEq, serde::Serialize)]
    enum Said {
        Ticket(Option<Box<Ticket>>),
        Page(Vec<Ticket>, Option<(DateTime<Utc>, String, String)>),
        Flag(bool),
        Done,
        Refused(String),
    }

    fn said<T>(r: Result<T, Error>, f: impl FnOnce(T) -> Said) -> Said {
        r.map_or_else(|e| Said::Refused(e.kind().into()), f)
    }

    #[derive(serde::Serialize)]
    enum Step {
        Upsert(Ticket),
        Get(String),
        Assign(String, String, Option<TicketStatus>),
        Update(String, TicketStatus, Option<DateTime<Utc>>, Option<String>),
        List(TicketFilter, Option<TicketCursor>, i64),
    }

    async fn step(svc: &impl TicketService, what: &Step) -> Said {
        match what {
            Step::Upsert(t) => said(svc.upsert_ticket(t.clone()).await, |()| Said::Done),
            Step::Get(id) => said(svc.get_ticket(id).await, |t| Said::Ticket(t.map(Box::new))),
            Step::Assign(id, user, st) => said(svc.assign_ticket(id, user, *st).await, Said::Flag),
            Step::Update(id, st, at, notes) => said(
                svc.update_ticket_status(id, *st, *at, notes.clone()).await,
                Said::Flag,
            ),
            Step::List(f, cursor, limit) => said(
                svc.list_tickets(f.clone(), cursor.clone(), *limit).await,
                |p| {
                    Said::Page(
                        p.items,
                        p.next_cursor.map(|c| (c.last_ts, c.last_id, c.version)),
                    )
                },
            ),
        }
    }

    fn an_id(c: &mut Chance) -> String {
        if c.one_in(30) {
            String::new()
        } else {
            (*c.pick(&IDS)).into()
        }
    }

    fn a_step(c: &mut Chance, cursor: &Option<TicketCursor>) -> Step {
        match c.below(20) {
            0..=6 => Step::Upsert(a_ticket(c)),
            7 | 8 => Step::Get(an_id(c)),
            9..=11 => Step::Assign(
                an_id(c),
                if c.one_in(30) {
                    String::new()
                } else {
                    (*c.pick(&["u1", "u2", "u3"])).into()
                },
                c.one_in(2).then(|| *c.pick(&STATUSES)),
            ),
            12..=14 => Step::Update(
                an_id(c),
                *c.pick(&STATUSES),
                c.one_in(2).then(|| a_time(c)),
                match c.below(3) {
                    0 => Some("n".into()),
                    1 => Some(String::new()),
                    _ => None,
                },
            ),
            _ => {
                let limit = if c.one_in(25) {
                    *c.pick(&[0, -1, 10_001])
                } else {
                    *c.pick(&[1, 1, 2, 3, 5, 100])
                };
                let cursor = match c.below(4) {
                    0 => cursor.clone(),
                    1 => {
                        let mut k = TicketCursor::from_trailing(a_time(c), (*c.pick(&IDS)).into());
                        if c.one_in(10) {
                            k.version = "v9".into();
                        }
                        Some(k)
                    }
                    _ => None,
                };
                Step::List(a_filter(c), cursor, limit)
            }
        }
    }

    async fn the_same_by_chance(seed: u64, steps: usize) {
        let clock = Arc::new(FixedClock::new(at(0)));
        install(clock.clone());
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        // the steps, and the whole list after every seventh
        let mut answers = answers::Answers::open("tickets", seed, steps + steps.div_ceil(7));
        let mut asked = 0;
        let mut c = Chance(seed | 1);
        let mut cursor = None;
        let mut made = std::collections::BTreeMap::<String, usize>::new();
        for n in 0..steps {
            clock.set(a_time(&mut c));
            let what = a_step(&mut c, &cursor);
            let (one, other) = (step(&sqlite, &what).await, step(&ceg, &what).await); // AT-THE-CUT: `one` is the file's
            let name = match &what {
                Step::Upsert(_) => "upsert",
                Step::Get(_) => "get",
                Step::Assign(..) => "assign",
                Step::Update(..) => "update",
                Step::List(..) => "list",
            };
            let how = match &other {
                Said::Refused(k) => k.clone(),
                Said::Flag(b) => b.to_string(),
                Said::Page(items, _) => (!items.is_empty()).to_string(),
                _ => "ok".into(),
            };
            *made.entry(format!("{name} {how}")).or_default() += 1;
            if let Said::Page(_, Some((ts, id, _))) = &other {
                cursor = Some(TicketCursor::from_trailing(*ts, id.clone()));
            }
            answers.check(asked, &what, &one, &other);
            asked += 1;
            assert_eq!(one, other, "seed {seed}, step {n}"); // AT-THE-CUT
            if n % 7 == 0 {
                let whole = Step::List(all(), None, 10_000);
                let (one, other) = (step(&sqlite, &whole).await, step(&ceg, &whole).await); // AT-THE-CUT: `one` is the file's
                answers.check(asked, &whole, &one, &other);
                asked += 1;
                assert_eq!(one, other, "seed {seed}, step {n}, all"); // AT-THE-CUT
            }
        }
        answers.finish();
        eprintln!("seed {seed}: {made:?}");
        assert!(
            made.contains_key("assign true") && made.contains_key("update true"),
            "{made:?}"
        );
    }

    macro_rules! chance {
        ($($name:ident = $seed:expr),* $(,)?) => {$(
            #[tokio::test]
            async fn $name() {
                the_same_by_chance($seed, 2_500).await;
            }
        )*};
    }
    chance!(
        by_chance_1 = 0x9E37_79B9_7F4A_7C15,
        by_chance_2 = 0xD1B5_4A32_D192_ED03,
        by_chance_3 = 0x2545_F491_4F6C_DD1D,
        by_chance_4 = 0x1234_5678_9ABC_DEF1,
    );

    // ---- how much a call costs

    /// `n` tickets; then 1,000 status changes, 1,000 assigns and 1,000 gets, each on a ticket that is there.
    async fn time_of_calls(
        svc: &CegBackend,
        n: usize,
    ) -> (std::time::Duration, std::time::Duration) {
        for i in 0..n {
            let mut t = ticket(&format!("ticket-{i}"), TicketStatus::Pending);
            t.email = format!("user{}@example.org", i % 50);
            t.last_updated = at(i as i64 % 1000);
            t.deadline = Some(at(1000 + i as i64));
            svc.upsert_ticket(t).await.unwrap();
        }
        // each update has its own time, so that its places move, as they do for an agent that works
        let clock = Arc::new(FixedClock::new(at(2000)));
        install(clock.clone());
        let started = std::time::Instant::now();
        for i in 0..1000 {
            clock.advance(std::time::Duration::from_secs(1));
            let id = format!("ticket-{}", (i * 7) % n);
            assert!(svc
                .update_ticket_status(&id, TicketStatus::InProgress, None, None)
                .await
                .unwrap());
            assert!(svc
                .assign_ticket(&id, &format!("user-{i}"), None)
                .await
                .unwrap());
        }
        let updates = started.elapsed();
        let started = std::time::Instant::now();
        for i in 0..1000 {
            let id = format!("ticket-{}", (i * 7) % n);
            svc.get_ticket(&id).await.unwrap().unwrap();
        }
        (updates, started.elapsed())
    }

    #[tokio::test]
    async fn a_call_costs_the_same_among_20_and_among_20000_tickets() {
        install(Arc::new(FixedClock::new(at(2000))));
        let mut said = vec![];
        for n in [20, 2_000, 20_000] {
            let svc = on_ceg().await;
            let (updates, gets) = time_of_calls(&svc, n).await;
            eprintln!("among {n} tickets: 1,000 status changes and 1,000 assigns {updates:?}, 1,000 gets {gets:?}");
            said.push((updates, gets));
        }
        let (few, many) = (said[0], said[2]);
        let slack = std::time::Duration::from_millis(200);
        assert!(many.0 < few.0 * 4 + slack, "updates");
        assert!(many.1 < few.1 * 4 + slack, "gets");
    }
}

/// What needs the way below the doors: records that cannot be read, and writers that race.
#[cfg(feature = "ceg-under-test")]
mod below {
    use super::*;
    use tokio::task::JoinSet;

    /// An upsert and a delete-free path over a ticket that cannot be read: it is written anew, and no old line is left.
    #[tokio::test]
    async fn an_unreadable_ticket_can_be_written_anew() {
        let svc = on_ceg().await;
        let mut t = ticket("t", TicketStatus::Pending);
        t.deadline = Some(at(10));
        svc.upsert_ticket(t.clone()).await.unwrap();
        let key = svc
            .for_tests()
            .fact_keys("TICKETS")
            .await
            .unwrap()
            .remove(0);
        svc.for_tests()
            .put_fact("TICKETS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(kind(&svc.get_ticket("t").await), "tickets_backend");
        assert_eq!(
            kind(&svc.assign_ticket("t", "u", None).await),
            "tickets_backend"
        );
        let mut anew = ticket("t", TicketStatus::Completed);
        anew.email = "other@example.org".into();
        svc.upsert_ticket(anew.clone()).await.unwrap();
        assert_eq!(svc.get_ticket("t").await.unwrap(), Some(anew));
        // no line of the old one: no deadline, the old status and the old email
        assert_eq!(
            svc.for_tests()
                .fact_keys("TICKETS_LISTED")
                .await
                .unwrap()
                .len(),
            8
        );
        let mut f = all();
        f.email = Some("a@example.org".into());
        assert!(ids(&svc, f).await.is_empty());
    }

    /// A ticket that SQLite writes and cannot read back is refused whole.
    #[tokio::test]
    async fn a_ticket_that_does_not_read_back_is_refused_and_kept_nowhere() {
        let late = Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap();
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        let mut t = ticket("x", TicketStatus::Pending);
        t.deadline = Some(late);
        // SQLite writes it and then cannot read it: the record is shut. This store refuses it and keeps nothing.
        assert_eq!(kind(&sqlite.upsert_ticket(t.clone()).await), "ok"); // AT-THE-CUT
        assert!(sqlite.get_ticket("x").await.is_err()); // AT-THE-CUT
        assert_eq!(kind(&ceg.upsert_ticket(t).await), "tickets_backend");
        assert!(ceg.get_ticket("x").await.unwrap().is_none());
    }

    /// Two writes of one ticket at once leave the lines of the one that came last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_writes_of_one_ticket_leave_the_lines_of_one() {
        let svc = Arc::new(on_ceg().await);
        let rounds = 100;
        for round in 0..rounds {
            let mut t = ticket(&format!("t-{round}"), TicketStatus::Pending);
            t.deadline = Some(at(5));
            svc.upsert_ticket(t).await.unwrap();
        }
        let mut set = JoinSet::new();
        for round in 0..rounds {
            for (status, email) in [
                (TicketStatus::Blocked, "b@e.org"),
                (TicketStatus::Failed, "f@e.org"),
            ] {
                let s = svc.clone();
                let mut t = ticket(&format!("t-{round}"), status);
                t.email = email.into();
                t.deadline = Some(at(6));
                set.spawn(async move { s.upsert_ticket(t).await.unwrap() });
            }
        }
        while set.join_next().await.is_some() {}
        // eight lists by time, and the deadline
        assert_eq!(
            svc.for_tests()
                .fact_keys("TICKETS_LISTED")
                .await
                .unwrap()
                .len(),
            9 * rounds
        );
    }

    /// An assign and a change of status at once: both are in the record afterwards, and one set of lines is left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writers_that_race_are_decided_one_at_a_time() {
        let svc = Arc::new(on_ceg().await);
        let rounds = 150;
        for round in 0..rounds {
            svc.upsert_ticket(ticket(&format!("t-{round}"), TicketStatus::Pending))
                .await
                .unwrap();
        }
        let mut set = JoinSet::new();
        for round in 0..rounds {
            let (a, b, ia, ib) = (
                svc.clone(),
                svc.clone(),
                format!("t-{round}"),
                format!("t-{round}"),
            );
            set.spawn(async move {
                a.assign_ticket(&ia, "alice", Some(TicketStatus::Assigned))
                    .await
                    .unwrap()
            });
            set.spawn(async move {
                b.update_ticket_status(&ib, TicketStatus::Assigned, None, Some("note".into()))
                    .await
                    .unwrap()
            });
        }
        while let Some(r) = set.join_next().await {
            assert!(r.unwrap());
        }
        for round in 0..rounds {
            let got = svc
                .get_ticket(&format!("t-{round}"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (got.user_identifier.as_deref(), got.notes.as_deref()),
                (Some("alice"), Some("note")),
                "lost change, round {round}"
            );
        }
        assert_eq!(
            svc.for_tests()
                .fact_keys("TICKETS_LISTED")
                .await
                .unwrap()
                .len(),
            8 * rounds
        );
        // and two status changes at once
        let mut set = JoinSet::new();
        for round in 0..rounds {
            for st in [TicketStatus::Blocked, TicketStatus::Failed] {
                let (s, id) = (svc.clone(), format!("t-{round}"));
                set.spawn(
                    async move { s.update_ticket_status(&id, st, None, None).await.unwrap() },
                );
            }
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert_eq!(
            svc.for_tests()
                .fact_keys("TICKETS_LISTED")
                .await
                .unwrap()
                .len(),
            8 * rounds
        );
    }

    /// The record of `id`, with a status that nobody knows: it decodes and does not read back.
    async fn spoil(svc: &CegBackend, id: &str) {
        for key in svc.for_tests().fact_keys("TICKETS").await.unwrap() {
            let raw = svc
                .for_tests()
                .fact("TICKETS", &key)
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            if text.contains(&format!("\"ticket_id\":\"{id}\"")) {
                let a = text.find("\"status\":\"").unwrap() + 10;
                let b = a + text[a..].find('"').unwrap();
                let spoilt = format!("{}bogus{}", &text[..a], &text[b..]);
                svc.for_tests()
                    .put_fact("TICKETS", &key, spoilt.as_bytes())
                    .await
                    .unwrap();
                return;
            }
        }
        panic!("no ticket {id}");
    }

    /// A ticket that does not read does not end the paging, not of the list by time and not of the due ones.
    #[tokio::test]
    async fn a_ticket_that_does_not_read_does_not_end_the_paging() {
        let svc = on_ceg().await;
        for i in 0..10 {
            let mut t = ticket(&format!("t-{i:02}"), TicketStatus::Pending);
            t.last_updated = at(i);
            t.deadline = Some(at(100 + i));
            svc.upsert_ticket(t).await.unwrap();
        }
        spoil(&svc, "t-05").await;
        let want: Vec<String> = (0..10)
            .rev()
            .filter(|i| *i != 5)
            .map(|i| format!("t-{i:02}"))
            .collect();
        for due in [None, Some(at(1_000))] {
            let (mut seen, mut cursor) = (vec![], None);
            for _ in 0..10 {
                let mut f = all();
                f.deadline_before = due;
                let page = svc.list_tickets(f, cursor, 3).await.unwrap();
                seen.extend(page.items.into_iter().map(|t| t.ticket_id));
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(seen, want, "{due:?}");
        }
    }

    /// A change that SQLite writes and then cannot read is refused here, and the ticket stays as it was.
    #[tokio::test]
    async fn a_change_that_does_not_read_back_is_refused_and_keeps_the_ticket() {
        async fn shut(svc: &impl TicketService, clock: &FixedClock) -> Vec<(String, String)> {
            let late = Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap();
            let mut said = vec![];
            for step in 0..3 {
                clock.set(at(10));
                let id = format!("t-{step}");
                svc.upsert_ticket(ticket(&id, TicketStatus::Pending))
                    .await
                    .unwrap();
                clock.set(late);
                let changed = match step {
                    0 => kind(
                        &svc.update_ticket_status(&id, TicketStatus::Completed, None, None)
                            .await,
                    ),
                    1 => kind(&svc.assign_ticket(&id, "alice", None).await),
                    _ => {
                        clock.set(at(10));
                        kind(
                            &svc.update_ticket_status(
                                &id,
                                TicketStatus::Completed,
                                Some(late),
                                None,
                            )
                            .await,
                        )
                    }
                };
                clock.set(at(20));
                said.push((changed, kind(&svc.get_ticket(&id).await)));
            }
            said
        }
        let clock = Arc::new(FixedClock::new(at(0)));
        install(clock.clone());
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let shut_in = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(
            shut(&sqlite, &clock).await, // AT-THE-CUT
            vec![
                shut_in("ok", "tickets_backend"),
                shut_in("ok", "tickets_backend"),
                shut_in("ok", "tickets_backend")
            ]
        );
        let ceg = on_ceg().await;
        assert_eq!(
            shut(&ceg, &clock).await,
            vec![
                shut_in("tickets_backend", "ok"),
                shut_in("tickets_backend", "ok"),
                shut_in("tickets_backend", "ok")
            ]
        );
        for id in ["t-0", "t-1", "t-2"] {
            assert_eq!(
                ceg.get_ticket(id).await.unwrap().unwrap().status,
                TicketStatus::Pending
            );
        }
        assert_eq!(
            ceg.for_tests()
                .fact_keys("TICKETS_LISTED")
                .await
                .unwrap()
                .len(),
            8 * 3
        );
    }

    /// More than a page of the store's own: every list is whole, also the due ones.
    #[tokio::test]
    async fn a_long_list_is_whole() {
        let svc = on_ceg().await;
        for i in 0..700 {
            let mut t = ticket(&format!("t-{i:03}"), TicketStatus::Pending);
            t.last_updated = at(i / 3);
            t.deadline = Some(at(1_000 + i));
            svc.upsert_ticket(t).await.unwrap();
        }
        assert_eq!(ids(&svc, all()).await.len(), 700);
        let mut f = all();
        f.deadline_before = Some(at(5_000));
        assert_eq!(ids(&svc, f).await.len(), 700);
    }

    /// No text of a record is in a key.
    #[tokio::test]
    async fn no_text_of_a_ticket_is_in_a_key() {
        let svc = on_ceg().await;
        let mut t = ticket("secret-id", TicketStatus::Pending);
        t.email = "secret-mail@example.org".into();
        t.sop = "secret-sop".into();
        svc.upsert_ticket(t).await.unwrap();
        for space in ["TICKETS", "TICKETS_LISTED"] {
            for key in svc.for_tests().fact_keys(space).await.unwrap() {
                let text = String::from_utf8_lossy(&key).into_owned();
                assert!(!text.contains("secret"), "{space}");
            }
        }
    }

    /// A list beside a writer names every ticket once, also the due ones whose deadline is put off: none left out, none twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_beside_a_writer_is_of_one_moment() {
        let svc = Arc::new(on_ceg().await);
        let clock = Arc::new(FixedClock::new(at(1_000)));
        install(clock.clone());
        for i in 0..300 {
            let mut t = ticket(&format!("t-{i:03}"), TicketStatus::Pending);
            t.last_updated = at(i);
            t.deadline = Some(at(2_000 + i));
            svc.upsert_ticket(t).await.unwrap();
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (svc, stop, clock) = (svc.clone(), stop.clone(), clock.clone());
            tokio::spawn(async move {
                let mut n = 0_usize;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    clock.advance(std::time::Duration::from_secs(1));
                    let mut t = ticket(&format!("t-{:03}", (n * 7) % 300), TicketStatus::Pending);
                    t.deadline = Some(at(2_000 + 300 + n as i64));
                    svc.upsert_ticket(t).await.unwrap();
                    svc.update_ticket_status(
                        &format!("t-{:03}", (n * 11) % 300),
                        TicketStatus::InProgress,
                        None,
                        None,
                    )
                    .await
                    .unwrap();
                    n += 1;
                }
            })
        };
        for round in 0..60 {
            for due in [None, Some(at(10_000_000))] {
                let mut f = all();
                f.deadline_before = due;
                let mut seen = ids(&*svc, f).await;
                assert_eq!(seen.len(), 300, "round {round} {due:?}");
                seen.sort();
                seen.dedup();
                assert_eq!(seen.len(), 300, "round {round} {due:?}: one came twice");
            }
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        writer.await.unwrap();
    }

    /// A ticket that cannot be read is served without, and the rest come.
    #[tokio::test]
    async fn a_list_serves_the_rest_of_a_ticket_that_cannot_be_read() {
        let svc = on_ceg().await;
        for i in 0..5 {
            let mut t = ticket(&format!("t-{i}"), TicketStatus::Pending);
            t.last_updated = at(i);
            t.deadline = Some(at(100 + i));
            svc.upsert_ticket(t).await.unwrap();
        }
        let mut found = None;
        for key in svc.for_tests().fact_keys("TICKETS").await.unwrap() {
            let raw = svc
                .for_tests()
                .fact("TICKETS", &key)
                .await
                .unwrap()
                .unwrap();
            if String::from_utf8_lossy(&raw).contains("\"ticket_id\":\"t-2\"") {
                found = Some(key);
            }
        }
        svc.for_tests()
            .put_fact("TICKETS", &found.unwrap(), b"not a record")
            .await
            .unwrap();
        assert_eq!(ids(&svc, all()).await, ["t-4", "t-3", "t-1", "t-0"]);
        let mut f = all();
        f.deadline_before = Some(at(1_000));
        assert_eq!(ids(&svc, f).await, ["t-4", "t-3", "t-1", "t-0"]);
    }

    /// A list says how many records it left out, and whether the store lost facts it cannot count. SQLite errs instead, so it says 0.
    #[tokio::test]
    async fn a_list_says_how_many_it_left_out() {
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let svc = on_ceg().await;
        for i in 0..5 {
            let mut t = ticket(&format!("t-{i}"), TicketStatus::Pending);
            t.last_updated = at(i);
            t.deadline = Some(at(100 + i));
            sqlite.upsert_ticket(t.clone()).await.unwrap(); // AT-THE-CUT
            svc.upsert_ticket(t).await.unwrap();
        }
        let mut due = all();
        due.deadline_before = Some(at(1_000));
        let page = sqlite.list_tickets(all(), None, 10).await.unwrap(); // AT-THE-CUT
        assert_eq!((page.left_out, page.may_lack), (0, false));
        let page = svc.list_tickets(all(), None, 10).await.unwrap();
        assert_eq!(
            (page.items.len(), page.left_out, page.may_lack),
            (5, 0, false)
        );
        let mut found = None;
        for key in svc.for_tests().fact_keys("TICKETS").await.unwrap() {
            let raw = svc
                .for_tests()
                .fact("TICKETS", &key)
                .await
                .unwrap()
                .unwrap();
            if String::from_utf8_lossy(&raw).contains("\"ticket_id\":\"t-2\"") {
                found = Some(key);
            }
        }
        svc.for_tests()
            .put_fact("TICKETS", &found.unwrap(), b"not a record")
            .await
            .unwrap();
        for f in [all(), due.clone()] {
            let page = svc.list_tickets(f, None, 10).await.unwrap();
            assert_eq!((page.items.len(), page.left_out), (4, 1));
        }
        spoil(&svc, "t-3").await;
        for f in [all(), due.clone()] {
            let page = svc.list_tickets(f, None, 10).await.unwrap();
            assert_eq!((page.items.len(), page.left_out), (3, 2));
        }
        svc.for_tests().count_one_more_loss();
        let page = svc.list_tickets(due, None, 10).await.unwrap();
        assert!(page.may_lack);
    }
}
