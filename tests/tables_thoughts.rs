//! `ThoughtService` on SQLite and on the new store: the same calls, the same answers (CIRISPersist#1389, step 5).
//!
//! 1. The scenes of `src/thoughts/sqlite.rs`, each run on both.
//! 2. The same calls by chance on both, for several seeds, with the tasks that the thoughts belong to.
//! 3. A call that touches a handful of facts, whatever the number of thoughts.
#![cfg(all(
    feature = "sqlite", // AT-THE-CUT
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts"
))]

use chrono::{DateTime, TimeZone, Utc};
use ciris_persist::host::clock::{install, FixedClock};
#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend; // AT-THE-CUT
use ciris_persist::store::Backend;
use ciris_persist::tasks::sqlite::SqliteTaskBackend; // AT-THE-CUT
use ciris_persist::tasks::{Task, TaskService, TaskStatus};
use ciris_persist::thoughts::sqlite::SqliteThoughtBackend; // AT-THE-CUT
use ciris_persist::thoughts::types::ThoughtType;
use ciris_persist::thoughts::{
    Error, Thought, ThoughtCursor, ThoughtFilter, ThoughtService, ThoughtStatus,
};
use serde_json::json;
use std::sync::Arc;

#[path = "common/answers.rs"]
mod answers;

const STATUSES: [ThoughtStatus; 5] = [
    ThoughtStatus::Pending,
    ThoughtStatus::Processing,
    ThoughtStatus::Completed,
    ThoughtStatus::Failed,
    ThoughtStatus::Deferred,
];

async fn on_sqlite() -> (SqliteBackend, SqliteTaskBackend, SqliteThoughtBackend) {
    // AT-THE-CUT
    let backend = SqliteBackend::open_in_memory().await.unwrap(); // AT-THE-CUT
    backend.run_migrations().await.unwrap();
    let (tasks, thoughts) = (
        SqliteTaskBackend::new(backend.conn_handle()), // AT-THE-CUT
        SqliteThoughtBackend::new(backend.conn_handle()), // AT-THE-CUT
    );
    (backend, tasks, thoughts)
}

#[cfg(feature = "ceg")]
async fn on_ceg() -> CegBackend {
    CegBackend::open_in_memory().await.unwrap()
}

fn at(s: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + s, 123_456_000).unwrap()
}

fn a_task(id: &str, occurrence: &str) -> Task {
    Task {
        task_id: id.into(),
        channel_id: "chan".into(),
        description: format!("desc-{id}"),
        status: TaskStatus::Pending,
        priority: 0,
        created_at: at(0),
        updated_at: at(0),
        parent_task_id: None,
        context: None,
        outcome: None,
        retry_count: 0,
        signed_by: None,
        signature: None,
        signed_at: None,
        updated_info_available: false,
        updated_info_content: None,
        agent_occurrence_id: occurrence.into(),
        images: None,
    }
}

fn thought(id: &str, task: &str, status: ThoughtStatus, occurrence: &str) -> Thought {
    Thought {
        thought_id: id.into(),
        source_task_id: task.into(),
        channel_id: None,
        thought_type: ThoughtType::standard(),
        status,
        created_at: at(0),
        updated_at: at(0),
        round_number: 0,
        content: format!("content-{id}"),
        context: None,
        thought_depth: 0,
        ponder_notes: None,
        parent_thought_id: None,
        final_action: None,
        agent_occurrence_id: occurrence.into(),
    }
}

fn kind<T>(r: &Result<T, Error>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.kind().into(),
    }
}

fn all() -> ThoughtFilter {
    ThoughtFilter::default()
}

async fn ids(svc: &impl ThoughtService, f: ThoughtFilter) -> Vec<String> {
    let page = svc.list_thoughts(f, None, 10_000).await.unwrap();
    page.items.into_iter().map(|t| t.thought_id).collect()
}

async fn with_tasks(tasks: &impl TaskService, names: &[&str]) {
    for n in names {
        tasks.upsert_task(a_task(n, "occ")).await.unwrap();
    }
}

/// Every column goes in and comes back; the task and the parent have to be there.
async fn round_trip_and_references(tasks: &impl TaskService, svc: &impl ThoughtService) {
    assert!(svc.get_thought("nope").await.unwrap().is_none());
    assert_eq!(
        kind(&svc.get_thought("").await),
        "thoughts_invalid_argument"
    );
    with_tasks(tasks, &["t"]).await;
    svc.upsert_thought(thought("parent", "t", ThoughtStatus::Pending, "occ"))
        .await
        .unwrap();
    let child = Thought {
        thought_id: "child".into(),
        source_task_id: "t".into(),
        channel_id: Some("chan-x".into()),
        thought_type: ThoughtType("a_kind_nobody_named".into()),
        status: ThoughtStatus::Processing,
        created_at: at(1),
        updated_at: at(2),
        round_number: 3,
        content: "think".into(),
        context: Some(json!({"k": "v", "n": 1.5})),
        thought_depth: 4,
        ponder_notes: Some(json!(["one", "two"])),
        parent_thought_id: Some("parent".into()),
        final_action: Some(json!({"a": null})),
        agent_occurrence_id: "occ-2".into(),
    };
    svc.upsert_thought(child.clone()).await.unwrap();
    assert_eq!(svc.get_thought("child").await.unwrap(), Some(child.clone()));

    // the task or the parent is not there; a thought is its own parent
    let mut orphan = thought("orphan", "ghost", ThoughtStatus::Pending, "occ");
    assert_eq!(
        kind(&svc.upsert_thought(orphan.clone()).await),
        "thoughts_conflict"
    );
    orphan.source_task_id = "t".into();
    orphan.parent_thought_id = Some("ghost".into());
    assert_eq!(
        kind(&svc.upsert_thought(orphan.clone()).await),
        "thoughts_conflict"
    );
    assert!(svc.get_thought("orphan").await.unwrap().is_none());
    orphan.parent_thought_id = Some("orphan".into());
    svc.upsert_thought(orphan).await.unwrap();
    assert!(svc.delete_thought("orphan").await.unwrap());

    for bad in [
        Thought {
            thought_id: String::new(),
            ..child.clone()
        },
        Thought {
            source_task_id: String::new(),
            ..child.clone()
        },
        Thought {
            content: String::new(),
            ..child.clone()
        },
        Thought {
            agent_occurrence_id: String::new(),
            ..child.clone()
        },
        Thought {
            thought_type: ThoughtType(String::new()),
            ..child.clone()
        },
        Thought {
            round_number: -1,
            ..child.clone()
        },
        Thought {
            thought_depth: -1,
            ..child.clone()
        },
    ] {
        assert_eq!(
            kind(&svc.upsert_thought(bad).await),
            "thoughts_invalid_argument"
        );
    }
}

/// The same data is no change, other data overwrites, the caller's `created_at` is taken also on an update, and a thought
/// can move to another task.
async fn upsert_overwrites(tasks: &impl TaskService, svc: &impl ThoughtService) {
    with_tasks(tasks, &["t1", "t2"]).await;
    let mut t = thought("t", "t1", ThoughtStatus::Pending, "occ");
    svc.upsert_thought(t.clone()).await.unwrap();
    svc.upsert_thought(t.clone()).await.unwrap();
    assert_eq!(svc.get_thought("t").await.unwrap(), Some(t.clone()));
    t.content = "second".into();
    t.status = ThoughtStatus::Failed;
    t.updated_at = at(5);
    t.created_at = at(-86_400);
    t.source_task_id = "t2".into();
    t.channel_id = Some("c".into());
    t.final_action = Some(json!({"x": 1}));
    svc.upsert_thought(t.clone()).await.unwrap();
    assert_eq!(svc.get_thought("t").await.unwrap(), Some(t.clone()));
    let mut f = all();
    f.source_task_id = Some("t1".into());
    assert!(ids(svc, f).await.is_empty());
    // what is not given is NULL again
    t.channel_id = None;
    t.final_action = None;
    svc.upsert_thought(t.clone()).await.unwrap();
    assert_eq!(svc.get_thought("t").await.unwrap(), Some(t));
    t_moved_parent(svc).await;
}

/// A thought takes another parent.
async fn t_moved_parent(svc: &impl ThoughtService) {
    let mut a = thought("a", "t1", ThoughtStatus::Pending, "occ");
    svc.upsert_thought(a.clone()).await.unwrap();
    let mut b = thought("b", "t1", ThoughtStatus::Pending, "occ");
    b.parent_thought_id = Some("a".into());
    svc.upsert_thought(b.clone()).await.unwrap();
    assert_eq!(svc.get_descendants("a").await.unwrap().len(), 2);
    b.parent_thought_id = None;
    svc.upsert_thought(b).await.unwrap();
    assert_eq!(svc.get_descendants("a").await.unwrap().len(), 1);
    a.parent_thought_id = Some("b".into());
    svc.upsert_thought(a).await.unwrap();
    assert_eq!(svc.get_descendants("b").await.unwrap().len(), 2);
}

async fn filters_and_cursor(tasks: &impl TaskService, svc: &impl ThoughtService) {
    with_tasks(tasks, &["t1", "t2"]).await;
    let put = |id: &str, st, task: &str, occ: &str, parent: Option<&str>, up: i64, cr: i64| {
        let mut t = thought(id, task, st, occ);
        t.parent_thought_id = parent.map(str::to_owned);
        t.updated_at = at(up);
        t.created_at = at(cr);
        t
    };
    let set = [
        put("a", ThoughtStatus::Pending, "t1", "o1", None, 10, 1),
        put("b", ThoughtStatus::Processing, "t1", "o1", None, 20, 2),
        put("c", ThoughtStatus::Completed, "t2", "o1", Some("a"), 20, 3),
        put("d", ThoughtStatus::Processing, "t2", "o2", Some("a"), 30, 4),
        put(
            "ab",
            ThoughtStatus::Processing,
            "t1",
            "o2",
            Some("b"),
            20,
            5,
        ),
    ];
    for t in &set {
        svc.upsert_thought(t.clone()).await.unwrap();
    }
    assert_eq!(ids(svc, all()).await, ["d", "c", "b", "ab", "a"]);
    let f = |g: fn(&mut ThoughtFilter)| {
        let mut f = all();
        g(&mut f);
        f
    };
    assert_eq!(
        ids(svc, f(|f| f.source_task_id = Some("t1".into()))).await,
        ["b", "ab", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.agent_occurrence_id = Some("o1".into()))).await,
        ["c", "b", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.status = Some(ThoughtStatus::Processing))).await,
        ["d", "b", "ab"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.status = Some(ThoughtStatus::Processing);
                f.agent_occurrence_id = Some("o2".into());
            })
        )
        .await,
        ["d", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.parent_thought_id = Some("a".into()))).await,
        ["d", "c"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.source_task_id = Some("t2".into());
                f.parent_thought_id = Some("a".into());
                f.status = Some(ThoughtStatus::Completed);
            })
        )
        .await,
        ["c"]
    );
    assert_eq!(
        ids(svc, f(|f| f.updated_after = Some(at(20)))).await,
        ["d", "c", "b", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.updated_before = Some(at(20)))).await,
        ["c", "b", "ab", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.created_before = Some(at(3)))).await,
        ["b", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.created_after = Some(at(3)))).await,
        ["d", "c", "ab"]
    );
    assert!(ids(svc, f(|f| f.source_task_id = Some("none".into())))
        .await
        .is_empty());

    let mut seen = vec![];
    let mut cursor = None;
    loop {
        let page = svc.list_thoughts(all(), cursor, 2).await.unwrap();
        seen.extend(page.items.iter().map(|t| t.thought_id.clone()));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, ["d", "c", "b", "ab", "a"]);
    assert!(svc
        .list_thoughts(all(), None, 5)
        .await
        .unwrap()
        .next_cursor
        .is_some());
    assert!(svc
        .list_thoughts(all(), None, 6)
        .await
        .unwrap()
        .next_cursor
        .is_none());
    for bad in [0, -1, 10_001] {
        assert_eq!(
            kind(&svc.list_thoughts(all(), None, bad).await),
            "thoughts_invalid_argument"
        );
    }
    let mut c = ThoughtCursor::from_trailing(at(20), "b".into());
    c.version = "v2".into();
    assert_eq!(
        kind(&svc.list_thoughts(all(), Some(c), 5).await),
        "thoughts_invalid_argument"
    );
}

async fn update_status(tasks: &impl TaskService, svc: &impl ThoughtService) {
    let clock = Arc::new(FixedClock::new(at(500)));
    install(clock.clone());
    with_tasks(tasks, &["t"]).await;
    assert!(!svc
        .update_thought_status("ghost", ThoughtStatus::Failed, None)
        .await
        .unwrap());
    assert_eq!(
        kind(
            &svc.update_thought_status("", ThoughtStatus::Failed, None)
                .await
        ),
        "thoughts_invalid_argument"
    );
    svc.upsert_thought(thought("t1", "t", ThoughtStatus::Pending, "occ"))
        .await
        .unwrap();
    for (n, status) in STATUSES.into_iter().enumerate() {
        let id = format!("s{n}");
        svc.upsert_thought(thought(&id, "t", ThoughtStatus::Pending, "occ"))
            .await
            .unwrap();
        assert!(svc.update_thought_status(&id, status, None).await.unwrap());
        assert_eq!(svc.get_thought(&id).await.unwrap().unwrap().status, status);
        let mut f = all();
        f.status = Some(status);
        assert!(ids(svc, f).await.contains(&id));
    }
    assert!(svc
        .update_thought_status("t1", ThoughtStatus::Processing, None)
        .await
        .unwrap());
    let got = svc.get_thought("t1").await.unwrap().unwrap();
    assert_eq!((got.final_action.clone(), got.updated_at), (None, at(500)));
    clock.set(at(501));
    svc.update_thought_status("t1", ThoughtStatus::Completed, Some(json!({"do": 1})))
        .await
        .unwrap();
    svc.update_thought_status("t1", ThoughtStatus::Failed, None)
        .await
        .unwrap();
    let got = svc.get_thought("t1").await.unwrap().unwrap();
    assert_eq!(
        (got.final_action.clone(), got.updated_at),
        (Some(json!({"do": 1})), at(501))
    );
    svc.update_thought_status("t1", ThoughtStatus::Failed, Some(json!(null)))
        .await
        .unwrap();
    assert_eq!(
        svc.get_thought("t1").await.unwrap().unwrap().final_action,
        Some(json!(null))
    );
    clock.set(at(-5));
    svc.update_thought_status("t1", ThoughtStatus::Failed, None)
        .await
        .unwrap();
    assert_eq!(ids(svc, all()).await.last().unwrap(), "t1");
}

async fn descendants(tasks: &impl TaskService, svc: &impl ThoughtService) {
    assert!(svc.get_descendants("ghost").await.unwrap().is_empty());
    assert_eq!(
        kind(&svc.get_descendants("").await),
        "thoughts_invalid_argument"
    );
    with_tasks(tasks, &["t"]).await;
    let put = |id: &str, parent: Option<&str>, depth: i32| {
        let mut t = thought(id, "t", ThoughtStatus::Pending, "occ");
        t.parent_thought_id = parent.map(str::to_owned);
        t.thought_depth = depth;
        t
    };
    // a leaf is itself
    svc.upsert_thought(put("leaf", None, 0)).await.unwrap();
    let only = svc.get_descendants("leaf").await.unwrap();
    assert_eq!(
        only.iter()
            .map(|t| t.thought_id.as_str())
            .collect::<Vec<_>>(),
        ["leaf"]
    );
    // a tree of three levels: 7, by the depth that is written in each, then by id
    for t in [
        put("root", None, 0),
        put("c2", Some("root"), 1),
        put("c1", Some("root"), 1),
        put("g4", Some("c2"), 2),
        put("g1", Some("c1"), 2),
        put("g3", Some("c2"), 2),
        put("g2", Some("c1"), 2),
        // not in the tree, and a thought whose written depth is not its place
        put("other", None, 0),
        put("odd", Some("g1"), 0),
    ] {
        svc.upsert_thought(t).await.unwrap();
    }
    let got = svc.get_descendants("root").await.unwrap();
    let names: Vec<_> = got.iter().map(|t| t.thought_id.as_str()).collect();
    assert_eq!(names, ["odd", "root", "c1", "c2", "g1", "g2", "g3", "g4"]);
    let names: Vec<_> = svc
        .get_descendants("c2")
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.thought_id)
        .collect();
    assert_eq!(names, ["c2", "g3", "g4"]);
}

async fn delete(tasks: &impl TaskService, svc: &impl ThoughtService) {
    assert!(!svc.delete_thought("t").await.unwrap());
    assert_eq!(
        kind(&svc.delete_thought("").await),
        "thoughts_invalid_argument"
    );
    with_tasks(tasks, &["t"]).await;
    svc.upsert_thought(thought("p", "t", ThoughtStatus::Pending, "occ"))
        .await
        .unwrap();
    let mut child = thought("k", "t", ThoughtStatus::Pending, "occ");
    child.parent_thought_id = Some("p".into());
    svc.upsert_thought(child).await.unwrap();
    assert_eq!(kind(&svc.delete_thought("p").await), "thoughts_conflict");
    assert!(svc.get_thought("p").await.unwrap().is_some());
    assert!(svc.delete_thought("k").await.unwrap());
    assert!(svc.delete_thought("p").await.unwrap());
    assert!(!svc.delete_thought("p").await.unwrap());
    assert!(ids(svc, all()).await.is_empty());
    // its own parent: it goes
    let mut own = thought("own", "t", ThoughtStatus::Pending, "occ");
    own.parent_thought_id = Some("own".into());
    svc.upsert_thought(own).await.unwrap();
    assert!(svc.delete_thought("own").await.unwrap());
    // two that are each other's parent hold each other
    svc.upsert_thought(thought("x", "t", ThoughtStatus::Pending, "occ"))
        .await
        .unwrap();
    let mut y = thought("y", "t", ThoughtStatus::Pending, "occ");
    y.parent_thought_id = Some("x".into());
    svc.upsert_thought(y).await.unwrap();
    let mut x = thought("x", "t", ThoughtStatus::Pending, "occ");
    x.parent_thought_id = Some("y".into());
    svc.upsert_thought(x).await.unwrap();
    assert_eq!(kind(&svc.delete_thought("x").await), "thoughts_conflict");
    assert_eq!(kind(&svc.delete_thought("y").await), "thoughts_conflict");
}

/// A task that is deleted takes its thoughts; not where a thought of another task hangs under one of them.
async fn a_task_takes_its_thoughts(tasks: &impl TaskService, svc: &impl ThoughtService) {
    with_tasks(tasks, &["t1", "t2"]).await;
    for (id, task, parent) in [
        ("a", "t1", None),
        ("b", "t1", Some("a")),
        ("c", "t1", Some("b")),
        ("z", "t2", None),
    ] {
        let mut t = thought(id, task, ThoughtStatus::Pending, "occ");
        t.parent_thought_id = parent.map(str::to_owned);
        svc.upsert_thought(t).await.unwrap();
    }
    let mut hanging = thought("h", "t2", ThoughtStatus::Pending, "occ");
    hanging.parent_thought_id = Some("b".into());
    svc.upsert_thought(hanging.clone()).await.unwrap();
    assert_eq!(
        tasks.delete_task("t1").await.unwrap_err().kind(),
        "tasks_conflict"
    );
    assert_eq!(ids(svc, all()).await.len(), 5);
    assert!(tasks.get_task("t1").await.unwrap().is_some());
    hanging.parent_thought_id = None;
    svc.upsert_thought(hanging).await.unwrap();
    assert!(tasks.delete_task("t1").await.unwrap());
    assert_eq!(ids(svc, all()).await, ["z", "h"]);
    assert!(svc.get_thought("a").await.unwrap().is_none());
    assert!(tasks.delete_task("t2").await.unwrap());
    assert!(ids(svc, all()).await.is_empty());
    assert_eq!(
        kind(
            &svc.upsert_thought(thought("a", "t1", ThoughtStatus::Pending, "occ"))
                .await
        ),
        "thoughts_conflict"
    );
}

/// Each scene on both.
macro_rules! scenes {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            use super::*;
            #[tokio::test]
            async fn on_sqlite_and_on_the_store() { // AT-THE-CUT
                let (_keep, tasks, thoughts) = on_sqlite().await; // AT-THE-CUT
                super::$name(&tasks, &thoughts).await;
                #[cfg(feature = "ceg")]
                {
                    let ceg = on_ceg().await;
                    super::$name(&ceg, &ceg).await;
                }
            }
        }
    )*};
}
scenes!(
    round_trip_and_references,
    upsert_overwrites,
    filters_and_cursor,
    update_status,
    descendants,
    delete,
    a_task_takes_its_thoughts,
);

/// What needs both: the new store is there.
#[cfg(feature = "ceg")]
mod on_both {
    use super::*;
    use chrono::Duration;

    /// The store is closed and opened again.
    #[tokio::test]
    async fn the_thoughts_are_there_after_a_close_and_an_open() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        let mut child = thought("child", "t", ThoughtStatus::Processing, "occ");
        child.parent_thought_id = Some("parent".into());
        {
            let svc = CegBackend::open(&path).await.unwrap();
            with_tasks(&svc, &["t"]).await;
            svc.upsert_thought(thought("parent", "t", ThoughtStatus::Pending, "occ"))
                .await
                .unwrap();
            svc.upsert_thought(child.clone()).await.unwrap();
        }
        let svc = CegBackend::open(&path).await.unwrap();
        assert_eq!(svc.get_thought("child").await.unwrap(), Some(child.clone()));
        assert_eq!(ids(&svc, all()).await.len(), 2);
        assert_eq!(svc.get_descendants("parent").await.unwrap().len(), 2);
        assert_eq!(
            kind(&svc.delete_thought("parent").await),
            "thoughts_conflict"
        );
        assert!(svc.delete_task("t").await.unwrap());
        assert!(ids(&svc, all()).await.is_empty());
    }

    /// Parents that make a ring: SQLite's recursion never ends there. Here each thought of the ring is answered once.
    #[tokio::test]
    async fn a_ring_of_parents_is_answered_once_each() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        let mut a = thought("a", "t", ThoughtStatus::Pending, "occ");
        svc.upsert_thought(a.clone()).await.unwrap();
        let mut b = thought("b", "t", ThoughtStatus::Pending, "occ");
        b.parent_thought_id = Some("a".into());
        svc.upsert_thought(b).await.unwrap();
        a.parent_thought_id = Some("b".into());
        svc.upsert_thought(a).await.unwrap();
        let mut me = thought("me", "t", ThoughtStatus::Pending, "occ");
        me.parent_thought_id = Some("me".into());
        svc.upsert_thought(me).await.unwrap();
        let names = |v: Vec<Thought>| v.into_iter().map(|t| t.thought_id).collect::<Vec<_>>();
        assert_eq!(names(svc.get_descendants("a").await.unwrap()), ["a", "b"]);
        assert_eq!(names(svc.get_descendants("b").await.unwrap()), ["a", "b"]);
        assert_eq!(names(svc.get_descendants("me").await.unwrap()), ["me"]);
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
    const TASKS: [&str; 3] = ["t1", "t2", "t3"];
    const OCCS: [&str; 2] = ["o1", "o2"];

    fn a_time(c: &mut Chance) -> DateTime<Utc> {
        let base = at(*c.pick(&[0, 1, 1, 2, 3, 3600, 86_400]));
        if c.one_in(5) {
            base + Duration::nanoseconds(600)
        } else {
            base
        }
    }

    fn a_thought(c: &mut Chance) -> Thought {
        let mut t = thought(
            c.pick(&IDS),
            c.pick(&TASKS),
            *c.pick(&STATUSES),
            c.pick(&OCCS),
        );
        if c.one_in(30) {
            t.source_task_id = "ghost".into();
        }
        if c.one_in(40) {
            t.content.clear();
        }
        if c.one_in(40) {
            t.thought_type = ThoughtType(String::new());
        }
        t.thought_type = if t.thought_type.as_str().is_empty() {
            t.thought_type
        } else {
            ThoughtType((*c.pick(&["standard", "ponder", "memory"])).into())
        };
        t.channel_id = c.one_in(2).then(|| (*c.pick(&["c1", "c2"])).into());
        t.created_at = a_time(c);
        t.updated_at = a_time(c);
        t.round_number = if c.one_in(40) { -1 } else { c.below(3) as i32 };
        t.thought_depth = if c.one_in(40) { -1 } else { c.below(3) as i32 };
        t.parent_thought_id = match c.below(5) {
            0..=2 => Some((*c.pick(&IDS)).into()),
            3 if c.one_in(4) => Some("ghost".into()),
            _ => None,
        };
        t.context = c.one_in(3).then(|| json!({"n": c.below(4), "f": 2.5}));
        t.ponder_notes = c.one_in(4).then(|| json!(["p"]));
        t.final_action = c.one_in(3).then(|| json!({"a": c.below(3)}));
        t
    }

    fn a_filter(c: &mut Chance) -> ThoughtFilter {
        let mut f = all();
        if c.one_in(3) {
            f.source_task_id = Some((*c.pick(&TASKS)).into());
        }
        if c.one_in(3) {
            f.status = Some(*c.pick(&STATUSES));
        }
        if c.one_in(3) {
            f.agent_occurrence_id = Some((*c.pick(&OCCS)).into());
        }
        if c.one_in(4) {
            f.parent_thought_id = Some((*c.pick(&IDS)).into());
        }
        if c.one_in(4) {
            f.updated_after = Some(a_time(c));
        }
        if c.one_in(4) {
            f.updated_before = Some(a_time(c));
        }
        if c.one_in(5) {
            f.created_before = Some(a_time(c));
        }
        if c.one_in(5) {
            f.created_after = Some(a_time(c));
        }
        f
    }

    #[derive(Debug, PartialEq, serde::Serialize)]
    enum Said {
        Thought(Option<Box<Thought>>),
        Page(Vec<Thought>, Option<(DateTime<Utc>, String, String)>),
        Many(Vec<Thought>),
        Flag(bool),
        Done,
        Refused(String),
    }

    fn said<T>(r: Result<T, Error>, f: impl FnOnce(T) -> Said) -> Said {
        r.map_or_else(|e| Said::Refused(e.kind().into()), f)
    }

    #[derive(serde::Serialize)]
    enum Step {
        Task(Task),
        DeleteTask(String),
        Upsert(Thought),
        Get(String),
        Update(String, ThoughtStatus, Option<serde_json::Value>),
        Delete(String),
        Descendants(String),
        List(ThoughtFilter, Option<ThoughtCursor>, i64),
    }

    /// A task step answers as tasks do: its kind of error, or whether it was there.
    fn task_said<T>(r: Result<T, ciris_persist::tasks::Error>, f: impl FnOnce(T) -> Said) -> Said {
        r.map_or_else(|e| Said::Refused(e.kind().into()), f)
    }

    async fn step(tasks: &impl TaskService, svc: &impl ThoughtService, what: &Step) -> Said {
        match what {
            Step::Task(t) => task_said(tasks.upsert_task(t.clone()).await, |_| Said::Done),
            Step::DeleteTask(id) => task_said(tasks.delete_task(id).await, Said::Flag),
            Step::Upsert(t) => said(svc.upsert_thought(t.clone()).await, |()| Said::Done),
            Step::Get(id) => said(svc.get_thought(id).await, |t| {
                Said::Thought(t.map(Box::new))
            }),
            Step::Update(id, st, out) => said(
                svc.update_thought_status(id, *st, out.clone()).await,
                Said::Flag,
            ),
            Step::Delete(id) => said(svc.delete_thought(id).await, Said::Flag),
            Step::Descendants(id) => said(svc.get_descendants(id).await, Said::Many),
            Step::List(f, cursor, limit) => said(
                svc.list_thoughts(f.clone(), cursor.clone(), *limit).await,
                |p| {
                    Said::Page(
                        p.items,
                        p.next_cursor.map(|c| (c.last_ts, c.last_id, c.version)),
                    )
                },
            ),
        }
    }

    /// Would this parent make a ring? SQLite's recursion has no end on one, so none is made.
    fn makes_a_ring(
        parents: &std::collections::BTreeMap<String, String>,
        id: &str,
        parent: &str,
    ) -> bool {
        let mut at = Some(parent);
        let mut n = 0;
        while let Some(p) = at {
            if p == id || n > 20 {
                return true;
            }
            at = parents.get(p).map(String::as_str);
            n += 1;
        }
        false
    }

    fn an_id(c: &mut Chance) -> String {
        if c.one_in(30) {
            String::new()
        } else {
            (*c.pick(&IDS)).into()
        }
    }

    fn a_step(c: &mut Chance, cursor: &Option<ThoughtCursor>) -> Step {
        match c.below(24) {
            0 | 1 => {
                let mut t = a_task(c.pick(&TASKS), c.pick(&OCCS));
                t.updated_at = a_time(c);
                Step::Task(t)
            }
            2 if c.one_in(2) => Step::DeleteTask((*c.pick(&TASKS)).into()),
            2..=9 => Step::Upsert(a_thought(c)),
            10 | 11 => Step::Get(an_id(c)),
            12..=14 => Step::Update(
                an_id(c),
                *c.pick(&STATUSES),
                match c.below(4) {
                    0 => Some(json!({"o": c.below(3)})),
                    1 => Some(json!(null)),
                    _ => None,
                },
            ),
            15 | 16 => Step::Delete(an_id(c)),
            17 | 18 => Step::Descendants(an_id(c)),
            _ => {
                let limit = if c.one_in(25) {
                    *c.pick(&[0, -1, 10_001])
                } else {
                    *c.pick(&[1, 1, 2, 3, 5, 100])
                };
                let cursor = match c.below(4) {
                    0 => cursor.clone(),
                    1 => {
                        let mut k = ThoughtCursor::from_trailing(a_time(c), (*c.pick(&IDS)).into());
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
        let (_keep, sql_tasks, sql_thoughts) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        // the steps, and the whole list after every seventh
        let mut answers = answers::Answers::open("thoughts", seed, steps + steps.div_ceil(7));
        let mut asked = 0;
        let mut c = Chance(seed | 1);
        let mut cursor = None;
        let mut made = std::collections::BTreeMap::<String, usize>::new();
        for n in 0..steps {
            clock.set(a_time(&mut c));
            let mut what = a_step(&mut c, &cursor);
            if let Step::Upsert(t) = &mut what {
                let parents = ids_and_parents(&ceg).await;
                if let Some(p) = &t.parent_thought_id {
                    // a thought that is its own parent is allowed, and is deleted alone
                    if *p != t.thought_id && makes_a_ring(&parents, &t.thought_id, p) {
                        t.parent_thought_id = None;
                    }
                }
            }
            if let Step::Descendants(_) = &what {
                // SQLite's walk never ends under a thought that is its own parent
                let parents = ids_and_parents(&ceg).await;
                if parents.iter().any(|(k, v)| k == v) {
                    what = Step::Get(an_id(&mut c));
                }
            }
            let (one, other) = (
                step(&sql_tasks, &sql_thoughts, &what).await, // AT-THE-CUT: `one` is the file's
                step(&ceg, &ceg, &what).await,
            );
            let name = match &what {
                Step::Task(_) => "task",
                Step::DeleteTask(_) => "delete task",
                Step::Upsert(_) => "upsert",
                Step::Get(_) => "get",
                Step::Update(..) => "update",
                Step::Delete(_) => "delete",
                Step::Descendants(_) => "descendants",
                Step::List(..) => "list",
            };
            let how = match &other {
                Said::Refused(k) => k.clone(),
                Said::Flag(b) => b.to_string(),
                Said::Many(v) => (v.len() > 1).to_string(),
                _ => "ok".into(),
            };
            *made.entry(format!("{name} {how}")).or_default() += 1;
            if let Said::Page(_, Some((ts, id, _))) = &other {
                cursor = Some(ThoughtCursor::from_trailing(*ts, id.clone()));
            }
            answers.check(asked, &what, &one, &other);
            asked += 1;
            assert_eq!(one, other, "seed {seed}, step {n}"); // AT-THE-CUT
            if n % 7 == 0 {
                let whole = Step::List(all(), None, 10_000);
                let (one, other) = (
                    step(&sql_tasks, &sql_thoughts, &whole).await, // AT-THE-CUT: `one` is the file's
                    step(&ceg, &ceg, &whole).await,
                );
                answers.check(asked, &whole, &one, &other);
                asked += 1;
                assert_eq!(one, other, "seed {seed}, step {n}, all"); // AT-THE-CUT
            }
        }
        answers.finish();
        eprintln!("seed {seed}: {made:?}");
        assert!(
            made.keys().any(|k| k == "upsert thoughts_conflict"),
            "{made:?}"
        );
        assert!(made.keys().any(|k| k == "descendants true"), "{made:?}");
        assert!(made.keys().any(|k| k == "delete true"), "{made:?}");
    }

    async fn ids_and_parents(
        svc: &impl ThoughtService,
    ) -> std::collections::BTreeMap<String, String> {
        let page = svc.list_thoughts(all(), None, 10_000).await.unwrap();
        page.items
            .into_iter()
            .filter_map(|t| t.parent_thought_id.map(|p| (t.thought_id, p)))
            .collect()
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

    /// `n` thoughts under ten tasks; then 1,000 updates and 1,000 gets, each on a thought that is there.
    async fn time_of_calls(
        svc: &CegBackend,
        n: usize,
    ) -> (std::time::Duration, std::time::Duration) {
        let tasks: Vec<String> = (0..10).map(|i| format!("task-{i}")).collect();
        with_tasks(svc, &tasks.iter().map(String::as_str).collect::<Vec<_>>()).await;
        for i in 0..n {
            let mut t = thought(
                &format!("th-{i}"),
                &tasks[i % 10],
                ThoughtStatus::Pending,
                "occ",
            );
            t.updated_at = at(i as i64 % 1000);
            if i > 0 {
                t.parent_thought_id = Some(format!("th-{}", i / 2));
            }
            svc.upsert_thought(t).await.unwrap();
        }
        // each update has its own time, so that its places move, as they do for an agent that works
        let clock = Arc::new(FixedClock::new(at(2000)));
        install(clock.clone());
        let started = std::time::Instant::now();
        for i in 0..1000 {
            clock.advance(std::time::Duration::from_secs(1));
            let id = format!("th-{}", (i * 7) % n);
            assert!(svc
                .update_thought_status(&id, ThoughtStatus::Processing, None)
                .await
                .unwrap());
        }
        let updates = started.elapsed();
        let started = std::time::Instant::now();
        for i in 0..1000 {
            let id = format!("th-{}", (i * 7) % n);
            svc.get_thought(&id).await.unwrap().unwrap();
        }
        (updates, started.elapsed())
    }

    #[tokio::test]
    async fn a_call_costs_the_same_among_20_and_among_20000_thoughts() {
        install(Arc::new(FixedClock::new(at(2000))));
        let mut said = vec![];
        for n in [20, 2_000, 20_000] {
            let svc = on_ceg().await;
            let (updates, gets) = time_of_calls(&svc, n).await;
            eprintln!("among {n} thoughts: 1,000 updates {updates:?}, 1,000 gets {gets:?}");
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

    /// The keys of a space whose value says `word`.
    async fn keys_saying(svc: &CegBackend, space: &str, word: &str) -> Vec<Vec<u8>> {
        let mut found = vec![];
        for key in svc.for_tests().fact_keys(space).await.unwrap() {
            let raw = svc.for_tests().fact(space, &key).await.unwrap().unwrap();
            if String::from_utf8_lossy(&raw).contains(word) {
                found.push(key);
            }
        }
        found
    }

    /// Take a record out of the new store as a move that left it out does: the record and its places.
    async fn leave_out(svc: &CegBackend, record_space: &str, listed_space: &str, word: &str) {
        for key in keys_saying(svc, record_space, word).await {
            svc.for_tests()
                .delete_fact(record_space, &key)
                .await
                .unwrap();
            for place in svc.for_tests().fact_keys(listed_space).await.unwrap() {
                if place[place.len() - 32..] == key[..] {
                    svc.for_tests()
                        .delete_fact(listed_space, &place)
                        .await
                        .unwrap();
                }
            }
        }
    }

    /// A task whose record cannot be read, as a move that keeps a damaged line would leave it.
    async fn spoil_task(svc: &CegBackend, id: &str) {
        let word = format!("\"task_id\":\"{id}\"");
        for key in keys_saying(svc, "TASKS", &word).await {
            let raw = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let a = text.find("\"status\":\"").unwrap() + 10;
            let b = a + text[a..].find('"').unwrap();
            let spoilt = format!("{}bogus{}", &text[..a], &text[b..]);
            svc.for_tests()
                .put_fact("TASKS", &key, spoilt.as_bytes())
                .await
                .unwrap();
        }
    }

    /// SQLite with the foreign keys off for what breaks them, and back on.
    fn break_sqlite(backend: &SqliteBackend, sql: &str) {
        let conn = backend.conn_handle(); // AT-THE-CUT
        let conn = conn.lock(); // AT-THE-CUT
        conn.execute_batch(&format!( // AT-THE-CUT
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql}; PRAGMA foreign_keys = ON" // AT-THE-CUT
        )) // AT-THE-CUT
        .unwrap(); // AT-THE-CUT
    }

    /// Two thoughts of task "t", the second under the first, and a task "u" that stays.
    async fn a_task_with_two_thoughts(tasks: &impl TaskService, thoughts: &impl ThoughtService) {
        with_tasks(tasks, &["t", "u"]).await;
        thoughts
            .upsert_thought(thought("x", "t", ThoughtStatus::Pending, "occ"))
            .await
            .unwrap();
        let mut z = thought("z", "t", ThoughtStatus::Pending, "occ");
        z.parent_thought_id = Some("x".into());
        thoughts.upsert_thought(z).await.unwrap();
    }

    /// What a thought does when its task is not there: written again where it keeps its task; refused where it is new or
    /// names another task that is not there.
    async fn written_again_with_no_task(thoughts: &impl ThoughtService) -> Vec<String> {
        let mut x = thought("x", "t", ThoughtStatus::Processing, "occ");
        x.content = "changed".into();
        vec![
            kind(&thoughts.upsert_thought(x).await),
            kind(
                &thoughts
                    .upsert_thought(thought("w", "t", ThoughtStatus::Pending, "occ"))
                    .await,
            ),
            kind(
                &thoughts
                    .upsert_thought(thought("x", "gone", ThoughtStatus::Pending, "occ"))
                    .await,
            ),
        ]
    }

    /// The task is not there at all (left out of a move): its thoughts can be written again and deleted with it.
    #[tokio::test]
    async fn thoughts_of_a_task_that_is_not_there_can_be_written_and_deleted() {
        let want = ["ok", "thoughts_conflict", "thoughts_conflict"];
        // SQLite with no row of the task: it checks the reference of a thought again whenever the column is in the
        // update, and the value is the same or not, so there the thoughts are shut in. This store lets a thought that
        // is there and keeps its task be written again: on purpose, a departure from SQLite, because a move can leave
        // a task out and its thoughts could then never be changed again.
        let (backend, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        a_task_with_two_thoughts(&sql_tasks, &sqlite).await; // AT-THE-CUT
        break_sqlite(&backend, "DELETE FROM cirislens_tasks WHERE task_id = 't'"); // AT-THE-CUT
        assert_eq!(
            written_again_with_no_task(&sqlite).await, // AT-THE-CUT
            ["thoughts_conflict"; 3]                   // AT-THE-CUT
        );
        // the thoughts are not deleted by SQLite: no row of the task to fire the cascade. Its answer is a habit of the
        // way the state is made there, not a contract: the thoughts would be shut in for ever.
        assert!(!sql_tasks.delete_task("t").await.unwrap()); // AT-THE-CUT
        assert!(sqlite.get_thought("z").await.unwrap().is_some()); // AT-THE-CUT

        let ceg = on_ceg().await;
        a_task_with_two_thoughts(&ceg, &ceg).await;
        leave_out(&ceg, "TASKS", "TASKS_LISTED", "\"task_id\":\"t\"").await;
        assert!(ceg.get_task("t").await.unwrap().is_none());
        assert_eq!(written_again_with_no_task(&ceg).await, want);
        // the task is not there and its thoughts go: `true` says something went
        assert!(ceg.delete_task("t").await.unwrap());
        assert!(ceg.get_thought("x").await.unwrap().is_none());
        assert!(ceg.get_thought("z").await.unwrap().is_none());
        assert!(ids(&ceg, all()).await.is_empty());
        // and now there is nothing
        assert!(!ceg.delete_task("t").await.unwrap());
        // the task that stays is not touched
        assert!(ceg.get_task("u").await.unwrap().is_some());
    }

    /// The task is there and cannot be read: it and its thoughts go, on both stores.
    #[tokio::test]
    async fn a_task_that_is_there_and_cannot_be_read_goes_with_its_thoughts() {
        let (backend, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        a_task_with_two_thoughts(&sql_tasks, &sqlite).await; // AT-THE-CUT
        break_sqlite(
            &backend,
            "UPDATE cirislens_tasks SET status = 'bogus' WHERE task_id = 't'",
        ); // AT-THE-CUT
        let ceg = on_ceg().await;
        a_task_with_two_thoughts(&ceg, &ceg).await;
        spoil_task(&ceg, "t").await;
        assert!(ceg.get_task("t").await.is_err());
        assert_eq!(
            written_again_with_no_task(&sqlite).await,
            ["ok", "ok", "thoughts_conflict"]
        ); // AT-THE-CUT
           // the task is there, so a new thought under it is fine; only the task that is nowhere is refused
        assert_eq!(
            written_again_with_no_task(&ceg).await,
            ["ok", "ok", "thoughts_conflict"]
        );
        assert!(sql_tasks.delete_task("t").await.unwrap()); // AT-THE-CUT
        assert!(ceg.delete_task("t").await.unwrap());
        for id in ["x", "z", "w"] {
            assert!(sqlite.get_thought(id).await.unwrap().is_none()); // AT-THE-CUT
            assert!(ceg.get_thought(id).await.unwrap().is_none(), "{id}");
        }
        assert!(ceg.get_task("t").await.unwrap().is_none());
        assert!(ceg.get_task("u").await.unwrap().is_some());
    }

    /// The parent thought is not there (left out of a move): its child can be written again, a new child is refused.
    #[tokio::test]
    async fn a_thought_whose_parent_is_not_there_can_be_written_again() {
        async fn written(thoughts: &impl ThoughtService) -> Vec<String> {
            let mut z = thought("z", "t", ThoughtStatus::Pending, "occ");
            z.parent_thought_id = Some("x".into());
            z.content = "changed".into();
            let mut fresh = thought("n", "t", ThoughtStatus::Pending, "occ");
            fresh.parent_thought_id = Some("x".into());
            let mut moved = thought("z", "t", ThoughtStatus::Pending, "occ");
            moved.parent_thought_id = Some("other".into());
            vec![
                kind(&thoughts.upsert_thought(z).await),
                kind(&thoughts.upsert_thought(fresh).await),
                kind(&thoughts.upsert_thought(moved).await),
            ]
        }
        // as on the tasks: SQLite refuses all three, this store lets the thought that keeps its parent be written again
        let want = ["ok", "thoughts_conflict", "thoughts_conflict"];
        let (backend, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        a_task_with_two_thoughts(&sql_tasks, &sqlite).await; // AT-THE-CUT
        break_sqlite(
            &backend,
            "DELETE FROM cirislens_thoughts WHERE thought_id = 'x'",
        ); // AT-THE-CUT
        assert_eq!(written(&sqlite).await, ["thoughts_conflict"; 3]); // AT-THE-CUT
        let ceg = on_ceg().await;
        a_task_with_two_thoughts(&ceg, &ceg).await;
        leave_out(&ceg, "THOUGHTS", "THOUGHTS_LISTED", "\"thought_id\":\"x\"").await;
        assert!(ceg.get_thought("x").await.unwrap().is_none());
        assert_eq!(written(&ceg).await, want);
        assert_eq!(
            ceg.get_thought("z").await.unwrap().unwrap().content,
            "changed"
        );
        // and it goes with its task, which is there
        assert!(ceg.delete_task("t").await.unwrap());
        assert!(ceg.get_thought("z").await.unwrap().is_none());
    }

    /// A task that is deleted takes a thought of its own that cannot be read, and the lines of it. A thought that cannot be read
    /// can be written anew and deleted.
    #[tokio::test]
    async fn an_unreadable_thought_goes_with_its_task_and_can_be_written_anew() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t", "u"]).await;
        for (id, task) in [("a", "t"), ("b", "t"), ("c", "u")] {
            svc.upsert_thought(thought(id, task, ThoughtStatus::Pending, "occ"))
                .await
                .unwrap();
        }
        for id in ["a", "c"] {
            let key = keys_saying(&svc, "THOUGHTS", &format!("\"thought_id\":\"{id}\""))
                .await
                .remove(0);
            svc.for_tests()
                .put_fact("THOUGHTS", &key, b"not a record")
                .await
                .unwrap();
        }
        assert_eq!(kind(&svc.get_thought("a").await), "thoughts_backend");
        // written anew over the unreadable c, which has other lines now
        let mut c = thought("c", "u", ThoughtStatus::Failed, "other");
        c.updated_at = at(9);
        svc.upsert_thought(c.clone()).await.unwrap();
        assert_eq!(svc.get_thought("c").await.unwrap(), Some(c));
        // the task takes the unreadable thought too
        assert!(svc.delete_task("t").await.unwrap());
        assert_eq!(
            svc.for_tests().fact_keys("THOUGHTS").await.unwrap().len(),
            1
        );
        assert_eq!(
            svc.for_tests()
                .fact_keys("THOUGHTS_LISTED")
                .await
                .unwrap()
                .len(),
            5
        );
        let key = keys_saying(&svc, "THOUGHTS", "\"thought_id\":\"c\"")
            .await
            .remove(0);
        svc.for_tests()
            .put_fact("THOUGHTS", &key, b"not a record")
            .await
            .unwrap();
        assert!(svc.delete_thought("c").await.unwrap());
        assert!(svc
            .for_tests()
            .fact_keys("THOUGHTS_LISTED")
            .await
            .unwrap()
            .is_empty());
    }

    /// A thought that SQLite writes and cannot read back is refused whole.
    #[tokio::test]
    async fn a_thought_that_does_not_read_back_is_refused_and_kept_nowhere() {
        let late = Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap();
        let (_keep, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        with_tasks(&sql_tasks, &["t"]).await; // AT-THE-CUT
        with_tasks(&ceg, &["t"]).await;
        let mut t = thought("x", "t", ThoughtStatus::Pending, "occ");
        t.created_at = late;
        // SQLite writes it and then cannot read it: the record is shut. This store refuses it and keeps nothing.
        assert_eq!(kind(&sqlite.upsert_thought(t.clone()).await), "ok"); // AT-THE-CUT
        assert!(sqlite.get_thought("x").await.is_err()); // AT-THE-CUT
        assert_eq!(kind(&ceg.upsert_thought(t).await), "thoughts_backend");
        assert!(ceg.get_thought("x").await.unwrap().is_none());
    }

    /// One at a time: a task that is deleted against a thought that is put under it, a parent against its child, and two
    /// changes of one thought.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writers_that_race_are_decided_one_at_a_time() {
        let svc = Arc::new(on_ceg().await);
        for round in 0..150 {
            let task = format!("t-{round}");
            with_tasks(&*svc, &[task.as_str()]).await;
            let th = thought(&format!("th-{round}"), &task, ThoughtStatus::Pending, "occ");
            let (a, b, t2, th2) = (svc.clone(), svc.clone(), task.clone(), th.clone());
            let _ = tokio::join!(
                tokio::spawn(async move { a.delete_task(&t2).await }),
                tokio::spawn(async move { b.upsert_thought(th2).await }),
            );
            if svc.get_thought(&th.thought_id).await.unwrap().is_some() {
                assert!(
                    svc.get_task(&task).await.unwrap().is_some(),
                    "no task, round {round}"
                );
            }
        }
        with_tasks(&*svc, &["p"]).await;
        for round in 0..150 {
            let parent = thought(&format!("pa-{round}"), "p", ThoughtStatus::Pending, "occ");
            svc.upsert_thought(parent.clone()).await.unwrap();
            let mut child = thought(&format!("ch-{round}"), "p", ThoughtStatus::Pending, "occ");
            child.parent_thought_id = Some(parent.thought_id.clone());
            let (a, b, pid) = (svc.clone(), svc.clone(), parent.thought_id.clone());
            let _ = tokio::join!(
                tokio::spawn(async move { a.delete_thought(&pid).await }),
                tokio::spawn(async move { b.upsert_thought(child.clone()).await }),
            );
            let child = format!("ch-{round}");
            if svc.get_thought(&child).await.unwrap().is_some() {
                assert!(
                    svc.get_thought(&parent.thought_id).await.unwrap().is_some(),
                    "orphan, round {round}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_changes_of_one_thought_leave_the_lines_of_one() {
        let svc = Arc::new(on_ceg().await);
        with_tasks(&*svc, &["t"]).await;
        let rounds = 100;
        for round in 0..rounds {
            svc.upsert_thought(thought(
                &format!("th-{round}"),
                "t",
                ThoughtStatus::Pending,
                "occ",
            ))
            .await
            .unwrap();
        }
        let mut set = JoinSet::new();
        for round in 0..rounds {
            for status in [ThoughtStatus::Processing, ThoughtStatus::Failed] {
                let (s, id) = (svc.clone(), format!("th-{round}"));
                set.spawn(async move { s.update_thought_status(&id, status, None).await });
            }
        }
        while let Some(r) = set.join_next().await {
            r.unwrap().unwrap();
        }
        // time, task, occurrence, occurrence and status, status
        assert_eq!(
            svc.for_tests()
                .fact_keys("THOUGHTS_LISTED")
                .await
                .unwrap()
                .len(),
            5 * rounds
        );
    }

    /// The record of `id`, with a status that nobody knows: it decodes and does not read back.
    async fn spoil(svc: &CegBackend, id: &str) {
        for key in svc.for_tests().fact_keys("THOUGHTS").await.unwrap() {
            let raw = svc
                .for_tests()
                .fact("THOUGHTS", &key)
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            if text.contains(&format!("\"thought_id\":\"{id}\"")) {
                let a = text.find("\"status\":\"").unwrap() + 10;
                let b = a + text[a..].find('"').unwrap();
                let spoilt = format!("{}bogus{}", &text[..a], &text[b..]);
                svc.for_tests()
                    .put_fact("THOUGHTS", &key, spoilt.as_bytes())
                    .await
                    .unwrap();
                return;
            }
        }
        panic!("no thought {id}");
    }

    /// A thought that cannot be read has a child in another task: deleting its task is refused, as on SQLite, and nothing goes.
    #[tokio::test]
    async fn a_task_is_kept_for_a_child_of_a_thought_that_cannot_be_read() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t", "u"]).await;
        svc.upsert_thought(thought("a", "t", ThoughtStatus::Pending, "occ"))
            .await
            .unwrap();
        let mut c = thought("c", "u", ThoughtStatus::Pending, "occ");
        c.parent_thought_id = Some("a".into());
        svc.upsert_thought(c).await.unwrap();
        let key = keys_saying(&svc, "THOUGHTS", "\"thought_id\":\"a\"")
            .await
            .remove(0);
        svc.for_tests()
            .put_fact("THOUGHTS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(
            svc.delete_task("t").await.unwrap_err().kind(),
            "tasks_conflict"
        );
        assert!(svc.get_task("t").await.unwrap().is_some());
        assert_eq!(
            svc.for_tests().fact_keys("THOUGHTS").await.unwrap().len(),
            2
        );
    }

    /// A thought of the chain that cannot be read is the error, as on SQLite.
    #[tokio::test]
    async fn a_chain_with_a_thought_that_cannot_be_read_is_an_error() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        let mut parent = None;
        for id in ["a", "b", "c"] {
            let mut th = thought(id, "t", ThoughtStatus::Pending, "occ");
            th.parent_thought_id = parent.take();
            svc.upsert_thought(th).await.unwrap();
            parent = Some(id.to_owned());
        }
        assert_eq!(svc.get_descendants("a").await.unwrap().len(), 3);
        let key = keys_saying(&svc, "THOUGHTS", "\"thought_id\":\"b\"")
            .await
            .remove(0);
        svc.for_tests()
            .put_fact("THOUGHTS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(kind(&svc.get_descendants("a").await), "thoughts_backend");
    }

    /// The children of a thought are more than a page of the list, and the last one is of another task.
    #[tokio::test]
    async fn a_child_far_down_the_list_still_stops_the_delete() {
        async fn refused(tasks: &impl TaskService, svc: &impl ThoughtService) -> String {
            with_tasks(tasks, &["t", "u"]).await;
            svc.upsert_thought(thought("p", "t", ThoughtStatus::Pending, "occ"))
                .await
                .unwrap();
            for i in 0..70 {
                let mut k = thought(&format!("k-{i:02}"), "t", ThoughtStatus::Pending, "occ");
                k.parent_thought_id = Some("p".into());
                k.updated_at = at(100 + i);
                svc.upsert_thought(k).await.unwrap();
            }
            let mut x = thought("x", "u", ThoughtStatus::Pending, "occ");
            x.parent_thought_id = Some("p".into());
            x.updated_at = at(1);
            svc.upsert_thought(x).await.unwrap();
            tasks
                .delete_task("t")
                .await
                .map_or_else(|e| e.kind().to_owned(), |_| "ok".to_owned())
        }
        let (_keep, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        assert_eq!(refused(&sql_tasks, &sqlite).await, "tasks_conflict"); // AT-THE-CUT
        let ceg = on_ceg().await;
        assert_eq!(refused(&ceg, &ceg).await, "tasks_conflict");
    }

    /// A thought that does not read does not end the paging: the rest come, none twice.
    #[tokio::test]
    async fn a_thought_that_does_not_read_does_not_end_the_paging() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        for i in 0..10 {
            let mut th = thought(&format!("th-{i:02}"), "t", ThoughtStatus::Pending, "occ");
            th.updated_at = at(i);
            svc.upsert_thought(th).await.unwrap();
        }
        spoil(&svc, "th-05").await;
        let (mut seen, mut cursor) = (vec![], None);
        for _ in 0..10 {
            let page = svc.list_thoughts(all(), cursor, 3).await.unwrap();
            seen.extend(page.items.into_iter().map(|t| t.thought_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let want: Vec<String> = (0..10)
            .rev()
            .filter(|i| *i != 5)
            .map(|i| format!("th-{i:02}"))
            .collect();
        assert_eq!(seen, want);
    }

    /// A status change that SQLite writes and then cannot read is refused here, and the thought stays as it was.
    #[tokio::test]
    async fn a_status_change_that_does_not_read_back_is_refused_and_keeps_the_thought() {
        async fn shut(
            tasks: &impl TaskService,
            svc: &impl ThoughtService,
            clock: &FixedClock,
        ) -> (String, String) {
            clock.set(at(10));
            with_tasks(tasks, &["t"]).await;
            svc.upsert_thought(thought("th", "t", ThoughtStatus::Pending, "occ"))
                .await
                .unwrap();
            clock.set(Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap());
            let changed = kind(
                &svc.update_thought_status("th", ThoughtStatus::Processing, None)
                    .await,
            );
            clock.set(at(20));
            (changed, kind(&svc.get_thought("th").await))
        }
        let clock = Arc::new(FixedClock::new(at(0)));
        install(clock.clone());
        let (_keep, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        assert_eq!(
            shut(&sql_tasks, &sqlite, &clock).await, // AT-THE-CUT
            ("ok".to_owned(), "thoughts_backend".to_owned())
        );
        let ceg = on_ceg().await;
        assert_eq!(
            shut(&ceg, &ceg, &clock).await,
            ("thoughts_backend".to_owned(), "ok".to_owned())
        );
        assert_eq!(
            ceg.get_thought("th").await.unwrap().unwrap().status,
            ThoughtStatus::Pending
        );
        assert_eq!(
            ceg.for_tests()
                .fact_keys("THOUGHTS_LISTED")
                .await
                .unwrap()
                .len(),
            5
        );
    }

    /// More than a page of the store's own: every list is whole.
    #[tokio::test]
    async fn a_long_list_is_whole() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        for i in 0..700 {
            let mut th = thought(&format!("th-{i:03}"), "t", ThoughtStatus::Pending, "occ");
            th.updated_at = at(i / 3);
            svc.upsert_thought(th).await.unwrap();
        }
        assert_eq!(ids(&svc, all()).await.len(), 700);
        let mut f = all();
        f.source_task_id = Some("t".into());
        assert_eq!(ids(&svc, f).await.len(), 700);
    }

    /// No text of a record is in a key.
    #[tokio::test]
    async fn no_text_of_a_thought_is_in_a_key() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        let mut th = thought(
            "secret-id",
            "t",
            ThoughtStatus::Pending,
            "secret-occurrence",
        );
        th.content = "secret-content".into();
        svc.upsert_thought(th).await.unwrap();
        for space in ["THOUGHTS", "THOUGHTS_LISTED"] {
            for key in svc.for_tests().fact_keys(space).await.unwrap() {
                let text = String::from_utf8_lossy(&key).into_owned();
                assert!(!text.contains("secret"), "{space}");
            }
        }
    }

    /// A list beside a writer names every thought once: none left out, none twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_beside_a_writer_is_of_one_moment() {
        let svc = Arc::new(on_ceg().await);
        let clock = Arc::new(FixedClock::new(at(1_000)));
        install(clock.clone());
        with_tasks(&*svc, &["t"]).await;
        for i in 0..300 {
            let mut th = thought(&format!("th-{i:03}"), "t", ThoughtStatus::Pending, "occ");
            th.updated_at = at(i);
            svc.upsert_thought(th).await.unwrap();
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (svc, stop, clock) = (svc.clone(), stop.clone(), clock.clone());
            tokio::spawn(async move {
                let mut n = 0_usize;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    clock.advance(std::time::Duration::from_secs(1));
                    let status = if n.is_multiple_of(2) {
                        ThoughtStatus::Processing
                    } else {
                        ThoughtStatus::Pending
                    };
                    svc.update_thought_status(&format!("th-{:03}", (n * 7) % 300), status, None)
                        .await
                        .unwrap();
                    n += 1;
                }
            })
        };
        for round in 0..60 {
            let mut seen = ids(&*svc, all()).await;
            assert_eq!(seen.len(), 300, "round {round}");
            seen.sort();
            seen.dedup();
            assert_eq!(seen.len(), 300, "round {round}: one came twice");
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        writer.await.unwrap();
    }

    /// A thought that cannot be read is served without, and the rest come.
    #[tokio::test]
    async fn a_list_serves_the_rest_of_a_thought_that_cannot_be_read() {
        let svc = on_ceg().await;
        with_tasks(&svc, &["t"]).await;
        for i in 0..5 {
            let mut th = thought(&format!("th-{i}"), "t", ThoughtStatus::Pending, "occ");
            th.updated_at = at(i);
            svc.upsert_thought(th).await.unwrap();
        }
        let key = keys_saying(&svc, "THOUGHTS", "\"thought_id\":\"th-2\"")
            .await
            .remove(0);
        svc.for_tests()
            .put_fact("THOUGHTS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(ids(&svc, all()).await, ["th-4", "th-3", "th-1", "th-0"]);
    }

    /// A list says how many records it left out, and whether the store lost facts it cannot count. SQLite errs instead, so it says 0.
    #[tokio::test]
    async fn a_list_says_how_many_it_left_out() {
        let (_keep, sql_tasks, sqlite) = on_sqlite().await; // AT-THE-CUT
        let svc = on_ceg().await;
        with_tasks(&sql_tasks, &["t"]).await; // AT-THE-CUT
        with_tasks(&svc, &["t"]).await;
        for i in 0..5 {
            let mut th = thought(&format!("th-{i}"), "t", ThoughtStatus::Pending, "occ");
            th.updated_at = at(i);
            sqlite.upsert_thought(th.clone()).await.unwrap(); // AT-THE-CUT
            svc.upsert_thought(th).await.unwrap();
        }
        let mut by_task = all();
        by_task.source_task_id = Some("t".into());
        let page = sqlite // AT-THE-CUT
            .list_thoughts(by_task.clone(), None, 10)
            .await
            .unwrap();
        assert_eq!((page.left_out, page.may_lack), (0, false));
        let page = svc.list_thoughts(by_task.clone(), None, 10).await.unwrap();
        assert_eq!(
            (page.items.len(), page.left_out, page.may_lack),
            (5, 0, false)
        );
        let key = keys_saying(&svc, "THOUGHTS", "\"thought_id\":\"th-2\"")
            .await
            .remove(0);
        svc.for_tests()
            .put_fact("THOUGHTS", &key, b"not a record")
            .await
            .unwrap();
        let page = svc.list_thoughts(by_task.clone(), None, 10).await.unwrap();
        assert_eq!((page.items.len(), page.left_out), (4, 1));
        spoil(&svc, "th-3").await;
        let page = svc.list_thoughts(by_task.clone(), None, 10).await.unwrap();
        assert_eq!((page.items.len(), page.left_out), (3, 2));
        svc.for_tests().count_one_more_loss();
        let page = svc.list_thoughts(by_task, None, 10).await.unwrap();
        assert!(page.may_lack);
    }
}
