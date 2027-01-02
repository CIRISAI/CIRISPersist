//! `TaskService` on SQLite and on the new store: the same calls, the same answers (CIRISPersist#1389, step 5).
//!
//! 1. The scenes of `src/tasks/sqlite.rs`, each run on both.
//! 2. The same calls by chance on both, for several seeds.
//! 3. A call that touches a handful of facts, whatever the number of tasks.
#![cfg(all(feature = "sqlite", feature = "cirislens_tasks"))]

use chrono::{DateTime, TimeZone, Utc};
use ciris_persist::host::clock::{install, FixedClock};
#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend; // AT-THE-CUT
use ciris_persist::store::Backend;
use ciris_persist::tasks::sqlite::SqliteTaskBackend; // AT-THE-CUT
use ciris_persist::tasks::types::TaskUpsertOutcome;
use ciris_persist::tasks::{Error, Task, TaskCursor, TaskFilter, TaskService, TaskStatus};
use ciris_persist::ClaimResult;
use serde_json::json;
use std::sync::Arc;

#[path = "common/answers.rs"]
mod answers;

const STATUSES: [TaskStatus; 7] = [
    TaskStatus::Pending,
    TaskStatus::Active,
    TaskStatus::Completed,
    TaskStatus::Failed,
    TaskStatus::Cancelled,
    TaskStatus::Deferred,
    TaskStatus::Rejected,
];

async fn on_sqlite() -> (SqliteBackend, SqliteTaskBackend) {
    // AT-THE-CUT
    let backend = SqliteBackend::open_in_memory().await.unwrap(); // AT-THE-CUT
    backend.run_migrations().await.unwrap();
    let svc = SqliteTaskBackend::new(backend.conn_handle()); // AT-THE-CUT
    (backend, svc)
}

#[cfg(feature = "ceg")]
async fn on_ceg() -> CegBackend {
    CegBackend::open_in_memory().await.unwrap()
}

fn at(s: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + s, 123_456_000).unwrap()
}

fn task(id: &str, status: TaskStatus, occurrence: &str) -> Task {
    Task {
        task_id: id.into(),
        channel_id: "chan".into(),
        description: format!("desc-{id}"),
        status,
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

fn kind<T>(r: &Result<T, Error>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.kind().into(),
    }
}

fn all() -> TaskFilter {
    TaskFilter::default()
}

async fn ids(svc: &impl TaskService, f: TaskFilter) -> Vec<String> {
    let page = svc.list_tasks(f, None, 10_000).await.unwrap();
    page.items.into_iter().map(|t| t.task_id).collect()
}

/// Every column goes in and comes back; a parent has to be there.
async fn round_trip_and_parent(svc: &impl TaskService) {
    assert!(svc.get_task("nope").await.unwrap().is_none());
    assert_eq!(kind(&svc.get_task("").await), "tasks_invalid_argument");
    let parent = task("parent", TaskStatus::Pending, "occ-1");
    svc.upsert_task(parent).await.unwrap();
    let child = Task {
        task_id: "child".into(),
        channel_id: "chan-x".into(),
        description: "do the thing".into(),
        status: TaskStatus::Active,
        priority: 7,
        created_at: at(1),
        updated_at: at(2),
        parent_task_id: Some("parent".into()),
        context: Some(json!({"k": "v", "n": 42, "f": 1.5, "correlation_id": "c-1"})),
        outcome: Some(json!({"ok": true})),
        retry_count: 2,
        signed_by: Some("agent-key".into()),
        signature: Some("sig==".into()),
        signed_at: Some(at(3)),
        updated_info_available: true,
        updated_info_content: Some("see addendum".into()),
        agent_occurrence_id: "occ-1".into(),
        images: Some(json!(["sha:aaa"])),
    };
    let stored = svc.upsert_task(child.clone()).await.unwrap();
    assert_eq!(stored, TaskUpsertOutcome::Stored(child.clone()));
    assert_eq!(svc.get_task("child").await.unwrap(), Some(child.clone()));

    // the parent is not there, or is the task itself
    let mut orphan = task("orphan", TaskStatus::Pending, "occ-1");
    orphan.parent_task_id = Some("ghost".into());
    assert_eq!(
        kind(&svc.upsert_task(orphan.clone()).await),
        "tasks_conflict"
    );
    assert_eq!(
        kind(&svc.try_claim_shared_task(orphan.clone()).await),
        "tasks_conflict"
    );
    assert!(svc.get_task("orphan").await.unwrap().is_none());
    orphan.parent_task_id = Some("orphan".into());
    svc.upsert_task(orphan).await.unwrap();
    assert!(svc.delete_task("orphan").await.unwrap());

    // refused: empty texts, a negative count
    for bad in [
        Task {
            task_id: String::new(),
            ..child.clone()
        },
        Task {
            channel_id: String::new(),
            ..child.clone()
        },
        Task {
            description: String::new(),
            ..child.clone()
        },
        Task {
            agent_occurrence_id: String::new(),
            ..child.clone()
        },
        Task {
            retry_count: -1,
            ..child.clone()
        },
    ] {
        assert_eq!(
            kind(&svc.upsert_task(bad.clone()).await),
            "tasks_invalid_argument"
        );
        assert_eq!(
            kind(&svc.try_claim_shared_task(bad).await),
            "tasks_invalid_argument"
        );
    }
}

/// The same data is no change, other data overwrites, and the caller's `created_at` is taken also on an update.
async fn upsert_overwrites(svc: &impl TaskService) {
    let mut t = task("t", TaskStatus::Pending, "occ-1");
    svc.upsert_task(t.clone()).await.unwrap();
    svc.upsert_task(t.clone()).await.unwrap();
    assert_eq!(svc.get_task("t").await.unwrap(), Some(t.clone()));
    t.description = "second".into();
    t.status = TaskStatus::Active;
    t.updated_at = at(5);
    t.created_at = at(-86_400);
    t.context = Some(json!({"correlation_id": "x"}));
    svc.upsert_task(t.clone()).await.unwrap();
    assert_eq!(svc.get_task("t").await.unwrap(), Some(t.clone()));
    // a column that is not given is NULL again
    t.context = None;
    t.signed_at = None;
    svc.upsert_task(t.clone()).await.unwrap();
    assert_eq!(svc.get_task("t").await.unwrap(), Some(t));
}

async fn filters_and_cursor(svc: &impl TaskService) {
    let put = |id: &str, st, occ: &str, ch: &str, parent: Option<&str>, up: i64, cr: i64| {
        let mut t = task(id, st, occ);
        t.channel_id = ch.into();
        t.parent_task_id = parent.map(str::to_owned);
        t.updated_at = at(up);
        t.created_at = at(cr);
        t
    };
    let set = [
        put("a", TaskStatus::Pending, "o1", "c1", None, 10, 1),
        put("b", TaskStatus::Active, "o1", "c1", None, 20, 2),
        put("c", TaskStatus::Completed, "o1", "c2", Some("a"), 20, 3),
        put("d", TaskStatus::Active, "o2", "c1", Some("a"), 30, 4),
        put("ab", TaskStatus::Active, "o2", "c2", Some("b"), 20, 5),
    ];
    for t in &set {
        svc.upsert_task(t.clone()).await.unwrap();
    }
    assert_eq!(ids(svc, all()).await, ["d", "c", "b", "ab", "a"]);
    let f = |g: fn(&mut TaskFilter)| {
        let mut f = all();
        g(&mut f);
        f
    };
    assert_eq!(
        ids(svc, f(|f| f.agent_occurrence_id = Some("o1".into()))).await,
        ["c", "b", "a"]
    );
    assert_eq!(
        ids(svc, f(|f| f.status = Some(TaskStatus::Active))).await,
        ["d", "b", "ab"]
    );
    assert_eq!(
        ids(
            svc,
            f(|f| {
                f.status = Some(TaskStatus::Active);
                f.agent_occurrence_id = Some("o2".into());
            })
        )
        .await,
        ["d", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.channel_id = Some("c2".into()))).await,
        ["c", "ab"]
    );
    assert_eq!(
        ids(svc, f(|f| f.parent_task_id = Some("a".into()))).await,
        ["d", "c"]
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
    assert_eq!(
        ids(svc, f(|f| f.channel_id = Some("none".into()))).await,
        Vec::<String>::new()
    );

    // pages, one by one, over a tie of three
    let mut seen = vec![];
    let mut cursor = None;
    loop {
        let page = svc.list_tasks(all(), cursor, 2).await.unwrap();
        seen.extend(page.items.iter().map(|t| t.task_id.clone()));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(seen, ["d", "c", "b", "ab", "a"]);
    let page = svc.list_tasks(all(), None, 5).await.unwrap();
    assert!(page.next_cursor.is_some(), "a full page has a cursor");
    assert!(svc
        .list_tasks(all(), None, 6)
        .await
        .unwrap()
        .next_cursor
        .is_none());
    for bad in [0, -1, 10_001] {
        assert_eq!(
            kind(&svc.list_tasks(all(), None, bad).await),
            "tasks_invalid_argument"
        );
    }
    let mut c = TaskCursor::from_trailing(at(20), "b".into());
    c.version = "v2".into();
    assert_eq!(
        kind(&svc.list_tasks(all(), Some(c), 5).await),
        "tasks_invalid_argument"
    );
}

async fn every_status_in_all_three_doors(svc: &impl TaskService) {
    for (n, status) in STATUSES.into_iter().enumerate() {
        let (a, b) = (format!("t-{n}"), format!("m-{n}"));
        svc.upsert_task(task(&a, status, "occ")).await.unwrap();
        svc.upsert_task(task(&b, TaskStatus::Active, "occ"))
            .await
            .unwrap();
        assert!(svc.update_task_status(&b, status, None).await.unwrap());
        assert_eq!(svc.get_task(&b).await.unwrap().unwrap().status, status);
        let mut f = all();
        f.agent_occurrence_id = Some("occ".into());
        f.status = Some(status);
        let listed = ids(svc, f).await;
        assert!(
            listed.contains(&a) && listed.contains(&b),
            "{status:?}: {listed:?}"
        );
    }
}

async fn update_status(svc: &impl TaskService) {
    let clock = Arc::new(FixedClock::new(at(500)));
    install(clock.clone());
    assert!(!svc
        .update_task_status("ghost", TaskStatus::Active, None)
        .await
        .unwrap());
    assert_eq!(
        kind(&svc.update_task_status("", TaskStatus::Active, None).await),
        "tasks_invalid_argument"
    );
    svc.upsert_task(task("t", TaskStatus::Pending, "occ"))
        .await
        .unwrap();
    assert!(svc
        .update_task_status("t", TaskStatus::Active, None)
        .await
        .unwrap());
    let got = svc.get_task("t").await.unwrap().unwrap();
    assert_eq!(
        (got.status, got.outcome.clone(), got.updated_at),
        (TaskStatus::Active, None, at(500))
    );
    // a given outcome is written, none given keeps it, a null is written
    clock.set(at(501));
    svc.update_task_status("t", TaskStatus::Completed, Some(json!({"done": 1})))
        .await
        .unwrap();
    svc.update_task_status("t", TaskStatus::Failed, None)
        .await
        .unwrap();
    let got = svc.get_task("t").await.unwrap().unwrap();
    assert_eq!(
        (got.outcome.clone(), got.updated_at),
        (Some(json!({"done": 1})), at(501))
    );
    svc.update_task_status("t", TaskStatus::Failed, Some(json!(null)))
        .await
        .unwrap();
    assert_eq!(
        svc.get_task("t").await.unwrap().unwrap().outcome,
        Some(json!(null))
    );
    // it moves in the list
    svc.upsert_task(task("u", TaskStatus::Pending, "occ"))
        .await
        .unwrap();
    assert_eq!(ids(svc, all()).await, ["t", "u"]);
    clock.set(at(-5));
    svc.update_task_status("t", TaskStatus::Failed, None)
        .await
        .unwrap();
    assert_eq!(ids(svc, all()).await, ["u", "t"]);
}

async fn claim(svc: &impl TaskService) {
    let mut t = task("shared", TaskStatus::Pending, "occ");
    let ClaimResult::Stored(first) = svc.try_claim_shared_task(t.clone()).await.unwrap() else {
        panic!("not stored");
    };
    assert_eq!(first, t);
    t.description = "another".into();
    let ClaimResult::AlreadyClaimed(held) = svc.try_claim_shared_task(t.clone()).await.unwrap()
    else {
        panic!("not claimed");
    };
    assert_eq!(held.description, "desc-shared");
    assert_eq!(
        svc.get_task("shared").await.unwrap().unwrap().description,
        "desc-shared"
    );
}

async fn delete(svc: &impl TaskService) {
    assert!(!svc.delete_task("t").await.unwrap());
    assert_eq!(kind(&svc.delete_task("").await), "tasks_invalid_argument");
    svc.upsert_task(task("t", TaskStatus::Pending, "occ"))
        .await
        .unwrap();
    let mut child = task("k", TaskStatus::Pending, "occ");
    child.parent_task_id = Some("t".into());
    svc.upsert_task(child).await.unwrap();
    assert_eq!(kind(&svc.delete_task("t").await), "tasks_conflict");
    assert!(svc.get_task("t").await.unwrap().is_some());
    assert!(svc.delete_task("k").await.unwrap());
    assert!(svc.delete_task("t").await.unwrap());
    assert!(!svc.delete_task("t").await.unwrap());
    assert!(ids(svc, all()).await.is_empty());
    // two that are each other's parent hold each other
    svc.upsert_task(task("x", TaskStatus::Pending, "occ"))
        .await
        .unwrap();
    let mut y = task("y", TaskStatus::Pending, "occ");
    y.parent_task_id = Some("x".into());
    svc.upsert_task(y.clone()).await.unwrap();
    let mut x = task("x", TaskStatus::Pending, "occ");
    x.parent_task_id = Some("y".into());
    svc.upsert_task(x).await.unwrap();
    assert_eq!(kind(&svc.delete_task("x").await), "tasks_conflict");
    assert_eq!(kind(&svc.delete_task("y").await), "tasks_conflict");
}

async fn correlation(svc: &impl TaskService) {
    let with = |id: &str, occ: &str, cid: serde_json::Value| {
        let mut t = task(id, TaskStatus::Pending, occ);
        t.context = Some(json!({ "correlation_id": cid }));
        t
    };
    let first = with("a", "occ-1", json!("c"));
    assert!(matches!(
        svc.upsert_task(first.clone()).await.unwrap(),
        TaskUpsertOutcome::Stored(_)
    ));
    // the same task again is stored, another task with the same correlation is not
    assert!(matches!(
        svc.upsert_task(first.clone()).await.unwrap(),
        TaskUpsertOutcome::Stored(_)
    ));
    let TaskUpsertOutcome::AlreadyExists(held) = svc
        .upsert_task(with("b", "occ-1", json!("c")))
        .await
        .unwrap()
    else {
        panic!("stored twice");
    };
    assert_eq!(held, first);
    assert!(svc.get_task("b").await.unwrap().is_none());
    // another occurrence, another correlation, none, null
    for t in [
        with("c", "occ-2", json!("c")),
        with("d", "occ-1", json!("d")),
        with("e", "occ-1", json!(null)),
        with("f", "occ-1", json!(null)),
        task("g", TaskStatus::Pending, "occ-1"),
    ] {
        assert!(matches!(
            svc.upsert_task(t).await.unwrap(),
            TaskUpsertOutcome::Stored(_)
        ));
    }
    // a task that moves onto a held correlation does not move
    let TaskUpsertOutcome::AlreadyExists(held) = svc
        .upsert_task(with("d", "occ-1", json!("c")))
        .await
        .unwrap()
    else {
        panic!("moved");
    };
    assert_eq!(held.task_id, "a");
    assert_eq!(
        svc.get_task("d").await.unwrap().unwrap().context,
        Some(json!({"correlation_id": "d"}))
    );
    // after a delete, or a change of correlation, it is free
    svc.upsert_task(with("a", "occ-1", json!("z")))
        .await
        .unwrap();
    assert!(matches!(
        svc.upsert_task(with("b", "occ-1", json!("c")))
            .await
            .unwrap(),
        TaskUpsertOutcome::Stored(_)
    ));
    assert!(svc.delete_task("b").await.unwrap());
    assert!(matches!(
        svc.upsert_task(with("h", "occ-1", json!("c")))
            .await
            .unwrap(),
        TaskUpsertOutcome::Stored(_)
    ));
    // the claim that meets a held correlation finds nothing to read back
    let r = svc
        .try_claim_shared_task(with("i", "occ-1", json!("c")))
        .await;
    assert_eq!(kind(&r), "tasks_backend");
    // a correlation that is no text: the index holds it, and the text is not there to find it again
    svc.upsert_task(with("n1", "occ-1", json!(5)))
        .await
        .unwrap();
    assert_eq!(
        kind(&svc.upsert_task(with("n2", "occ-1", json!(5))).await),
        "tasks_backend"
    );
    assert_eq!(
        kind(&svc.upsert_task(with("n3", "occ-1", json!(5.0))).await),
        "tasks_backend"
    );
    assert_eq!(
        kind(&svc.upsert_task(with("e1", "occ-1", json!(""))).await),
        "ok"
    );
    assert_eq!(
        kind(&svc.upsert_task(with("e2", "occ-1", json!(""))).await),
        "tasks_backend"
    );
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
    round_trip_and_parent,
    upsert_overwrites,
    filters_and_cursor,
    every_status_in_all_three_doors,
    update_status,
    claim,
    delete,
    correlation,
);

/// What needs both: the new store is there.
#[cfg(feature = "ceg")]
mod on_both {
    use super::*;
    use chrono::Duration;

    /// The store is closed and opened again.
    #[tokio::test]
    async fn the_tasks_are_there_after_a_close_and_an_open() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        let mut child = task("child", TaskStatus::Active, "occ");
        child.parent_task_id = Some("parent".into());
        child.context = Some(json!({"correlation_id": "c"}));
        {
            let svc = CegBackend::open(&path).await.unwrap();
            svc.upsert_task(task("parent", TaskStatus::Pending, "occ"))
                .await
                .unwrap();
            svc.upsert_task(child.clone()).await.unwrap();
        }
        let svc = CegBackend::open(&path).await.unwrap();
        assert_eq!(svc.get_task("child").await.unwrap(), Some(child.clone()));
        assert_eq!(ids(&svc, all()).await.len(), 2);
        let mut other = child.clone();
        other.task_id = "other".into();
        assert!(matches!(
            svc.upsert_task(other).await.unwrap(),
            TaskUpsertOutcome::AlreadyExists(_)
        ));
        assert_eq!(kind(&svc.delete_task("parent").await), "tasks_conflict");
        assert!(svc.delete_task("child").await.unwrap());
        assert!(svc.delete_task("parent").await.unwrap());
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

    const IDS: [&str; 7] = ["a", "b", "ab", "t1", "t2", "Z", "é"];
    const OCCS: [&str; 2] = ["o1", "o2"];
    const CHANNELS: [&str; 2] = ["c1", "c2"];

    fn a_time(c: &mut Chance) -> DateTime<Utc> {
        // few instants, and two that differ below a microsecond
        let base = at(*c.pick(&[0, 1, 1, 2, 3, 3600, 86_400]));
        if c.one_in(5) {
            base + Duration::nanoseconds(600)
        } else {
            base
        }
    }

    fn a_context(c: &mut Chance) -> Option<serde_json::Value> {
        Some(match c.below(10) {
            0..=2 => return None,
            3 => json!({"other": 1}),
            4 => json!(["correlation_id"]),
            5 => json!({"correlation_id": 1}),
            6 => json!({"correlation_id": null}),
            7 => json!({"correlation_id": "", "k": 2.5}),
            _ => json!({"correlation_id": *c.pick(&["x", "y"])}),
        })
    }

    fn a_task(c: &mut Chance) -> Task {
        let id = *c.pick(&IDS);
        let mut t = task(id, *c.pick(&STATUSES), c.pick(&OCCS));
        t.channel_id = (*c.pick(&CHANNELS)).into();
        if c.one_in(40) {
            t.channel_id.clear();
        }
        if c.one_in(40) {
            t.description.clear();
        }
        t.priority = c.below(5) as i32 - 1;
        t.created_at = a_time(c);
        t.updated_at = a_time(c);
        t.parent_task_id = match c.below(5) {
            0 | 1 => Some((*c.pick(&IDS)).into()),
            2 if c.one_in(3) => Some("ghost".into()),
            _ => None,
        };
        t.context = a_context(c);
        t.outcome = c.one_in(3).then(|| json!({"n": c.below(9)}));
        t.retry_count = if c.one_in(30) { -1 } else { c.below(3) as i32 };
        t.signed_at = c.one_in(3).then(|| a_time(c));
        t.signed_by = c.one_in(3).then(|| "key".into());
        t.updated_info_available = c.one_in(2);
        t.updated_info_content = c.one_in(3).then(|| "news".into());
        t.images = c.one_in(4).then(|| json!(["a", "b"]));
        t
    }

    fn a_filter(c: &mut Chance) -> TaskFilter {
        let mut f = all();
        if c.one_in(2) {
            f.agent_occurrence_id = Some((*c.pick(&OCCS)).into());
        }
        if c.one_in(3) {
            f.status = Some(*c.pick(&STATUSES));
        }
        if c.one_in(4) {
            f.channel_id = Some((*c.pick(&CHANNELS)).into());
        }
        if c.one_in(4) {
            f.parent_task_id = Some((*c.pick(&IDS)).into());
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
        Stored(Task),
        Existing(Task),
        Claimed(Task),
        Lost(Task),
        Task(Option<Task>),
        Page(Vec<Task>, Option<(DateTime<Utc>, String, String)>),
        Flag(bool),
        Refused(String),
    }

    fn said<T>(r: Result<T, Error>, f: impl FnOnce(T) -> Said) -> Said {
        r.map_or_else(|e| Said::Refused(e.kind().into()), f)
    }

    async fn step(svc: &impl TaskService, what: &Step) -> Said {
        match what {
            Step::Upsert(t) => said(svc.upsert_task(t.clone()).await, |o| match o {
                TaskUpsertOutcome::Stored(t) => Said::Stored(t),
                TaskUpsertOutcome::AlreadyExists(t) => Said::Existing(t),
            }),
            Step::Claim(t) => said(svc.try_claim_shared_task(t.clone()).await, |o| match o {
                ClaimResult::Stored(t) => Said::Claimed(t),
                ClaimResult::AlreadyClaimed(t) => Said::Lost(t),
            }),
            Step::Get(id) => said(svc.get_task(id).await, Said::Task),
            Step::Update(id, st, out) => said(
                svc.update_task_status(id, *st, out.clone()).await,
                Said::Flag,
            ),
            Step::Delete(id) => said(svc.delete_task(id).await, Said::Flag),
            Step::List(f, cursor, limit) => said(
                svc.list_tasks(f.clone(), cursor.clone(), *limit).await,
                |p| {
                    Said::Page(
                        p.items,
                        p.next_cursor.map(|c| (c.last_ts, c.last_id, c.version)),
                    )
                },
            ),
        }
    }

    #[derive(serde::Serialize)]
    enum Step {
        Upsert(Task),
        Claim(Task),
        Get(String),
        Update(String, TaskStatus, Option<serde_json::Value>),
        Delete(String),
        List(TaskFilter, Option<TaskCursor>, i64),
    }

    fn a_step(c: &mut Chance, cursor: &Option<TaskCursor>) -> Step {
        let id = || ();
        let _ = id;
        match c.below(20) {
            0..=7 => Step::Upsert(a_task(c)),
            8 => Step::Claim(a_task(c)),
            9 | 10 => Step::Get(if c.one_in(30) {
                String::new()
            } else {
                (*c.pick(&IDS)).into()
            }),
            11..=13 => Step::Update(
                if c.one_in(30) {
                    String::new()
                } else {
                    (*c.pick(&IDS)).into()
                },
                *c.pick(&STATUSES),
                match c.below(4) {
                    0 => Some(json!({"o": c.below(3)})),
                    1 => Some(json!(null)),
                    _ => None,
                },
            ),
            14 | 15 => Step::Delete(if c.one_in(30) {
                String::new()
            } else {
                (*c.pick(&IDS)).into()
            }),
            _ => {
                let limit = if c.one_in(25) {
                    *c.pick(&[0, -1, 10_001])
                } else {
                    *c.pick(&[1, 1, 2, 3, 5, 100])
                };
                let cursor = match c.below(4) {
                    0 => cursor.clone(),
                    1 => {
                        let mut k = TaskCursor::from_trailing(a_time(c), (*c.pick(&IDS)).into());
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

    /// The same calls, by chance, for one seed: after each the same answer, and now and then the same whole list.
    async fn the_same_by_chance(seed: u64, steps: usize) {
        let clock = Arc::new(FixedClock::new(at(0)));
        install(clock.clone());
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        // the steps, and the whole list after every seventh
        let mut answers = answers::Answers::open("tasks", seed, steps + steps.div_ceil(7));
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
                Step::Claim(_) => "claim",
                Step::Get(_) => "get",
                Step::Update(..) => "update",
                Step::Delete(_) => "delete",
                Step::List(..) => "list",
            };
            let how = match &other {
                Said::Refused(k) => k.clone(),
                Said::Existing(_) => "existing".into(),
                Said::Lost(_) => "lost".into(),
                Said::Flag(b) => b.to_string(),
                _ => "ok".into(),
            };
            *made.entry(format!("{name} {how}")).or_default() += 1;
            if let Said::Page(_, Some((ts, id, _))) = &other {
                cursor = Some(TaskCursor::from_trailing(*ts, id.clone()));
            }
            answers.check(asked, &what, &one, &other);
            asked += 1;
            assert_eq!(one, other, "seed {seed}, step {n}"); // AT-THE-CUT
            if n % 7 == 0 {
                let whole = Step::List(all(), None, 10_000);
                let (one, other) = (step(&sqlite, &whole).await, step(&ceg, &whole).await); // AT-THE-CUT
                answers.check(asked, &whole, &one, &other);
                asked += 1;
                assert_eq!(one, other, "seed {seed}, step {n}, all"); // AT-THE-CUT
            }
        }
        answers.finish();
        eprintln!("seed {seed}: {made:?}");
        // what was tried has met: refusals, existing, claims lost, children
        assert!(
            made.keys().any(|k| k.starts_with("upsert tasks_conflict")),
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

    /// `n` tasks, each in a few places; then 1,000 updates and 1,000 gets, each on a task that is there.
    async fn time_of_calls(
        svc: &impl TaskService,
        n: usize,
    ) -> (std::time::Duration, std::time::Duration) {
        for i in 0..n {
            let mut t = task(&format!("task-{i}"), TaskStatus::Pending, "occ");
            t.channel_id = format!("chan-{}", i % 10);
            t.updated_at = at(i as i64 % 1000);
            t.context = Some(json!({"correlation_id": format!("c-{i}")}));
            svc.upsert_task(t).await.unwrap();
        }
        // each update has its own time, so that its places move, as they do for an agent that works
        let clock = Arc::new(FixedClock::new(at(2000)));
        install(clock.clone());
        let started = std::time::Instant::now();
        for i in 0..1000 {
            clock.advance(std::time::Duration::from_secs(1));
            let id = format!("task-{}", (i * 7) % n);
            assert!(svc
                .update_task_status(&id, TaskStatus::Active, None)
                .await
                .unwrap());
        }
        let updates = started.elapsed();
        let started = std::time::Instant::now();
        for i in 0..1000 {
            let id = format!("task-{}", (i * 7) % n);
            svc.get_task(&id).await.unwrap().unwrap();
        }
        (updates, started.elapsed())
    }

    #[tokio::test]
    async fn a_call_costs_the_same_among_20_and_among_20000_tasks() {
        install(Arc::new(FixedClock::new(at(2000))));
        let mut said = vec![];
        for n in [20, 2_000, 20_000] {
            let svc = on_ceg().await;
            let (updates, gets) = time_of_calls(&svc, n).await;
            eprintln!("among {n} tasks: 1,000 updates {updates:?}, 1,000 gets {gets:?}");
            said.push((updates, gets));
        }
        // the same work: not ten times more, where a scan would be a thousand times more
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

    /// Take a task out of the new store as a move that left it out does: the record and its places.
    async fn leave_out(svc: &CegBackend, id: &str) {
        let word = format!("\"task_id\":\"{id}\"");
        for key in svc.for_tests().fact_keys("TASKS").await.unwrap() {
            let raw = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
            if String::from_utf8_lossy(&raw).contains(&word) {
                svc.for_tests().delete_fact("TASKS", &key).await.unwrap();
                for place in svc.for_tests().fact_keys("TASKS_LISTED").await.unwrap() {
                    if place[place.len() - 32..] == key[..] {
                        svc.for_tests()
                            .delete_fact("TASKS_LISTED", &place)
                            .await
                            .unwrap();
                    }
                }
            }
        }
    }

    /// What a child task does when its parent is not there: written again where it keeps its parent; refused where it is
    /// new or names another parent that is not there.
    async fn written_with_no_parent(svc: &impl TaskService) -> Vec<String> {
        let mut c = task("c", TaskStatus::Active, "occ");
        c.parent_task_id = Some("p".into());
        let mut fresh = task("n", TaskStatus::Pending, "occ");
        fresh.parent_task_id = Some("p".into());
        let mut moved = task("c", TaskStatus::Active, "occ");
        moved.parent_task_id = Some("other".into());
        vec![
            kind(&svc.upsert_task(c).await),
            kind(&svc.upsert_task(fresh).await),
            kind(&svc.upsert_task(moved).await),
        ]
    }

    async fn a_parent_and_a_child(svc: &impl TaskService) {
        svc.upsert_task(task("p", TaskStatus::Pending, "occ"))
            .await
            .unwrap();
        let mut c = task("c", TaskStatus::Pending, "occ");
        c.parent_task_id = Some("p".into());
        svc.upsert_task(c).await.unwrap();
    }

    /// The parent task is not there (left out of a move): its child can be written again, a new child is refused, and the
    /// child can be deleted.
    #[tokio::test]
    async fn a_task_whose_parent_is_not_there_can_be_written_again() {
        // SQLite checks the parent of a task again whenever the column is in the update, so there the child is shut in. This
        // store lets a child that is there and keeps its parent be written again: on purpose, a departure from SQLite,
        // because a move can leave a parent out and its children could then never be changed again.
        let want = ["ok", "tasks_conflict", "tasks_conflict"];
        let (backend, sqlite) = on_sqlite().await; // AT-THE-CUT
        a_parent_and_a_child(&sqlite).await; // AT-THE-CUT
        {
            // AT-THE-CUT
            let conn = backend.conn_handle(); // AT-THE-CUT
            conn.lock() // AT-THE-CUT
                .execute_batch( // AT-THE-CUT
                    "PRAGMA foreign_keys = OFF; DELETE FROM cirislens_tasks WHERE task_id = 'p'; PRAGMA foreign_keys = ON", // AT-THE-CUT
                ) // AT-THE-CUT
                .unwrap(); // AT-THE-CUT
        } // AT-THE-CUT
        assert_eq!(written_with_no_parent(&sqlite).await, ["tasks_conflict"; 3]); // AT-THE-CUT
        assert!(sqlite.delete_task("c").await.unwrap()); // AT-THE-CUT
        let ceg = on_ceg().await;
        a_parent_and_a_child(&ceg).await;
        leave_out(&ceg, "p").await;
        assert!(ceg.get_task("p").await.unwrap().is_none());
        assert_eq!(written_with_no_parent(&ceg).await, want);
        assert_eq!(
            ceg.get_task("c").await.unwrap().unwrap().status,
            TaskStatus::Active
        );
        assert!(ceg.delete_task("c").await.unwrap());
        assert!(!ceg.delete_task("p").await.unwrap());
    }

    /// The parent task is there and cannot be read: a new child under it is fine, the parent cannot be deleted while it has a
    /// child, and then it can.
    #[tokio::test]
    async fn a_task_under_a_parent_that_cannot_be_read() {
        let ceg = on_ceg().await;
        a_parent_and_a_child(&ceg).await;
        spoil(&ceg, "p").await;
        assert_eq!(
            written_with_no_parent(&ceg).await,
            ["ok", "ok", "tasks_conflict"]
        );
        assert_eq!(kind(&ceg.delete_task("p").await), "tasks_conflict");
        assert!(ceg.delete_task("c").await.unwrap());
        assert!(ceg.delete_task("n").await.unwrap());
        assert!(ceg.delete_task("p").await.unwrap());
    }

    async fn only_key(svc: &CegBackend, space: &str) -> Vec<u8> {
        let keys = svc.for_tests().fact_keys(space).await.unwrap();
        assert_eq!(keys.len(), 1, "{space}");
        keys[0].clone()
    }

    /// A claim on a record that cannot be read is an error, not a won claim; a new write over it and a delete work, and no
    /// line of the old one is left to block a name.
    #[tokio::test]
    async fn an_unreadable_task_is_an_error_to_a_claim_and_can_be_written_anew_and_deleted() {
        let svc = on_ceg().await;
        let mut a = task("a", TaskStatus::Pending, "occ");
        a.context = Some(json!({"correlation_id": "c"}));
        svc.upsert_task(a.clone()).await.unwrap();
        let key = only_key(&svc, "TASKS").await;
        svc.for_tests()
            .put_fact("TASKS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(
            kind(&svc.try_claim_shared_task(a.clone()).await),
            "tasks_backend"
        );
        assert_eq!(kind(&svc.get_task("a").await), "tasks_backend");
        // written anew: another status and another correlation
        let mut again = a.clone();
        again.status = TaskStatus::Active;
        again.context = Some(json!({"correlation_id": "d"}));
        svc.upsert_task(again.clone()).await.unwrap();
        assert_eq!(svc.get_task("a").await.unwrap(), Some(again));
        // the old correlation is free, and the lines are those of one record
        let mut b = task("b", TaskStatus::Pending, "occ");
        b.context = Some(json!({"correlation_id": "c"}));
        assert!(matches!(
            svc.upsert_task(b).await.unwrap(),
            TaskUpsertOutcome::Stored(_)
        ));
        let mut f = all();
        f.status = Some(TaskStatus::Pending);
        assert_eq!(ids(&svc, f).await, ["b"]);
        assert_eq!(
            svc.for_tests()
                .fact_keys("TASKS_LISTED")
                .await
                .unwrap()
                .len(),
            2 * 6
        );
        // deleted while unreadable
        let key = TaskKey::of(&svc).await;
        svc.for_tests()
            .put_fact("TASKS", &key, b"not a record")
            .await
            .unwrap();
        assert!(svc.delete_task("a").await.unwrap());
        assert!(svc.delete_task("b").await.unwrap());
        assert!(svc.for_tests().fact_keys("TASKS").await.unwrap().is_empty());
        assert!(svc
            .for_tests()
            .fact_keys("TASKS_LISTED")
            .await
            .unwrap()
            .is_empty());
    }

    /// The record of `id`, with a status that nobody knows: it decodes and does not read back.
    async fn spoil(svc: &CegBackend, id: &str) {
        for key in svc.for_tests().fact_keys("TASKS").await.unwrap() {
            let raw = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            if text.contains(&format!("\"task_id\":\"{id}\"")) {
                let a = text.find("\"status\":\"").unwrap() + 10;
                let b = a + text[a..].find('"').unwrap();
                let spoilt = format!("{}bogus{}", &text[..a], &text[b..]);
                svc.for_tests()
                    .put_fact("TASKS", &key, spoilt.as_bytes())
                    .await
                    .unwrap();
                return;
            }
        }
        panic!("no task {id}");
    }

    /// A record that does not read back does not end the paging: the rest come, none twice.
    #[tokio::test]
    async fn a_task_that_does_not_read_does_not_end_the_paging() {
        let svc = on_ceg().await;
        for i in 0..10 {
            let mut t = task(&format!("t-{i:02}"), TaskStatus::Pending, "occ");
            t.updated_at = at(i);
            svc.upsert_task(t).await.unwrap();
        }
        spoil(&svc, "t-05").await;
        let (mut seen, mut cursor) = (vec![], None);
        for _ in 0..10 {
            let page = svc.list_tasks(all(), cursor, 3).await.unwrap();
            seen.extend(page.items.into_iter().map(|t| t.task_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let want: Vec<String> = (0..10)
            .rev()
            .filter(|i| *i != 5)
            .map(|i| format!("t-{i:02}"))
            .collect();
        assert_eq!(seen, want);
    }

    /// A status change that SQLite writes and then cannot read is refused here, and the task stays as it was.
    #[tokio::test]
    async fn a_status_change_that_does_not_read_back_is_refused_and_keeps_the_task() {
        async fn shut(svc: &impl TaskService, clock: &FixedClock) -> (String, String) {
            clock.set(at(10));
            svc.upsert_task(task("t", TaskStatus::Pending, "occ"))
                .await
                .unwrap();
            clock.set(Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap());
            let changed = kind(&svc.update_task_status("t", TaskStatus::Active, None).await);
            clock.set(at(20));
            (changed, kind(&svc.get_task("t").await))
        }
        let clock = Arc::new(FixedClock::new(at(0)));
        install(clock.clone());
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        assert_eq!(
            shut(&sqlite, &clock).await, // AT-THE-CUT
            ("ok".to_owned(), "tasks_backend".to_owned())
        );
        let ceg = on_ceg().await;
        assert_eq!(
            shut(&ceg, &clock).await,
            ("tasks_backend".to_owned(), "ok".to_owned())
        );
        assert_eq!(
            ceg.get_task("t").await.unwrap().unwrap().status,
            TaskStatus::Pending
        );
        // and its places are those of the one record
        assert_eq!(
            ceg.for_tests()
                .fact_keys("TASKS_LISTED")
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
        for i in 0..700 {
            let mut t = task(&format!("t-{i:03}"), TaskStatus::Pending, "occ");
            t.updated_at = at(i / 3);
            svc.upsert_task(t).await.unwrap();
        }
        assert_eq!(ids(&svc, all()).await.len(), 700);
        let mut f = all();
        f.agent_occurrence_id = Some("occ".into());
        f.status = Some(TaskStatus::Pending);
        assert_eq!(ids(&svc, f).await.len(), 700);
    }

    /// No text of a record is in a key.
    #[tokio::test]
    async fn no_text_of_a_task_is_in_a_key() {
        let svc = on_ceg().await;
        let mut t = task("secret-id", TaskStatus::Pending, "secret-occurrence");
        t.channel_id = "secret-channel".into();
        t.context = Some(json!({"correlation_id": "secret-correlation"}));
        svc.upsert_task(t).await.unwrap();
        for space in ["TASKS", "TASKS_LISTED"] {
            for key in svc.for_tests().fact_keys(space).await.unwrap() {
                let text = String::from_utf8_lossy(&key).into_owned();
                assert!(!text.contains("secret"), "{space}");
            }
        }
    }

    struct TaskKey;
    impl TaskKey {
        async fn of_id(svc: &CegBackend, id: &str) -> Vec<u8> {
            for key in svc.for_tests().fact_keys("TASKS").await.unwrap() {
                let raw = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
                if String::from_utf8_lossy(&raw).contains(&format!("\"task_id\":\"{id}\"")) {
                    return key;
                }
            }
            panic!("no task {id}");
        }

        /// The key of task "a": the one of two that is not the key of "b".
        async fn of(svc: &CegBackend) -> Vec<u8> {
            let keys = svc.for_tests().fact_keys("TASKS").await.unwrap();
            for key in keys {
                let raw = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
                if String::from_utf8_lossy(&raw).contains("\"task_id\":\"a\"") {
                    return key;
                }
            }
            panic!("no task a");
        }
    }

    /// A time that SQLite writes and then cannot read back is refused whole, and nothing of it is kept.
    #[tokio::test]
    async fn a_task_that_does_not_read_back_is_refused_as_on_sqlite() {
        // AT-THE-CUT
        let late = Utc.with_ymd_and_hms(12_000, 1, 1, 0, 0, 0).unwrap();
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let ceg = on_ceg().await;
        let mut t = task("x", TaskStatus::Pending, "occ");
        t.created_at = late;
        let (one, other) = (
            kind(&sqlite.upsert_task(t.clone()).await), // AT-THE-CUT
            kind(&ceg.upsert_task(t.clone()).await),
        );
        // The contract: a record that cannot be read back is refused whole and nothing of it is kept. SQLite does it by
        // reading back inside the write; here it is refused before anything is written. Not a habit: the same for all.
        assert_eq!(one, other); // AT-THE-CUT
        assert_eq!(one, "tasks_backend");
        assert_eq!(other, "tasks_backend");
        assert!(ceg.get_task("x").await.unwrap().is_none());
        assert!(sqlite.get_task("x").await.unwrap().is_none()); // AT-THE-CUT
        assert_eq!(
            kind(&sqlite.try_claim_shared_task(t.clone()).await), // AT-THE-CUT
            "tasks_backend"
        );
        assert_eq!(kind(&ceg.try_claim_shared_task(t).await), "tasks_backend");
    }

    async fn arc_ceg() -> Arc<CegBackend> {
        Arc::new(on_ceg().await)
    }

    /// One at a time: a claim, a correlation, a delete against a child, and two changes of one record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writers_that_race_are_decided_one_at_a_time() {
        let svc = arc_ceg().await;
        for round in 0..40 {
            let mut set = JoinSet::new();
            for _ in 0..8 {
                let (s, t) = (
                    svc.clone(),
                    task(&format!("shared-{round}"), TaskStatus::Pending, "occ"),
                );
                set.spawn(async move {
                    matches!(
                        s.try_claim_shared_task(t).await.unwrap(),
                        ClaimResult::Stored(_)
                    )
                });
            }
            let mut won = 0;
            while let Some(r) = set.join_next().await {
                won += usize::from(r.unwrap());
            }
            assert_eq!(won, 1, "claims, round {round}");
            let mut set = JoinSet::new();
            for n in 0..8 {
                let s = svc.clone();
                let mut t = task(&format!("corr-{round}-{n}"), TaskStatus::Pending, "occ");
                t.context = Some(json!({"correlation_id": format!("c-{round}")}));
                set.spawn(async move {
                    matches!(
                        s.upsert_task(t).await.unwrap(),
                        TaskUpsertOutcome::Stored(_)
                    )
                });
            }
            let mut won = 0;
            while let Some(r) = set.join_next().await {
                won += usize::from(r.unwrap());
            }
            assert_eq!(won, 1, "correlations, round {round}");
        }
        // a delete against a child: no child is left without its parent
        for round in 0..150 {
            let parent = format!("p-{round}");
            svc.upsert_task(task(&parent, TaskStatus::Pending, "occ"))
                .await
                .unwrap();
            let mut child = task(&format!("k-{round}"), TaskStatus::Pending, "occ");
            child.parent_task_id = Some(parent.clone());
            let (a, b) = (svc.clone(), svc.clone());
            let (p2, c2) = (parent.clone(), child.clone());
            let (x, y) = tokio::join!(
                tokio::spawn(async move { a.delete_task(&p2).await }),
                tokio::spawn(async move { b.upsert_task(c2).await }),
            );
            let _ = (x.unwrap(), y.unwrap());
            if svc.get_task(&child.task_id).await.unwrap().is_some() {
                assert!(
                    svc.get_task(&parent).await.unwrap().is_some(),
                    "orphan, round {round}"
                );
            }
        }
    }

    /// Two changes of one record at once leave the lines of the one that came last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_changes_of_one_task_leave_the_lines_of_one() {
        let svc = arc_ceg().await;
        let rounds = 100;
        for round in 0..rounds {
            svc.upsert_task(task(&format!("t-{round}"), TaskStatus::Pending, "occ"))
                .await
                .unwrap();
        }
        for round in 0..rounds {
            let id = format!("t-{round}");
            let (a, b, ia, ib) = (svc.clone(), svc.clone(), id.clone(), id);
            let _ = tokio::join!(
                tokio::spawn(
                    async move { a.update_task_status(&ia, TaskStatus::Active, None).await }
                ),
                tokio::spawn(
                    async move { b.update_task_status(&ib, TaskStatus::Failed, None).await }
                ),
            );
        }
        // time, occurrence, occurrence and status, channel, status
        assert_eq!(
            svc.for_tests()
                .fact_keys("TASKS_LISTED")
                .await
                .unwrap()
                .len(),
            5 * rounds
        );
    }

    /// A list beside a writer that never stops names every task once: none left out, none twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_beside_a_writer_is_of_one_moment() {
        let svc = Arc::new(on_ceg().await);
        let clock = Arc::new(FixedClock::new(at(1_000)));
        install(clock.clone());
        for i in 0..300 {
            let mut t = task(&format!("t-{i:03}"), TaskStatus::Pending, "occ");
            t.updated_at = at(i);
            svc.upsert_task(t).await.unwrap();
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (svc, stop, clock) = (svc.clone(), stop.clone(), clock.clone());
            tokio::spawn(async move {
                let mut n = 0_usize;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    clock.advance(std::time::Duration::from_secs(1));
                    let status = if n.is_multiple_of(2) {
                        TaskStatus::Active
                    } else {
                        TaskStatus::Pending
                    };
                    svc.update_task_status(&format!("t-{:03}", (n * 7) % 300), status, None)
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

    /// A task that cannot be read is served without, and the rest come.
    #[tokio::test]
    async fn a_list_serves_the_rest_of_a_task_that_cannot_be_read() {
        let svc = on_ceg().await;
        for i in 0..5 {
            let mut t = task(&format!("t-{i}"), TaskStatus::Pending, "occ");
            t.updated_at = at(i);
            svc.upsert_task(t).await.unwrap();
        }
        let key = TaskKey::of_id(&svc, "t-2").await;
        svc.for_tests()
            .put_fact("TASKS", &key, b"not a record")
            .await
            .unwrap();
        assert_eq!(ids(&svc, all()).await, ["t-4", "t-3", "t-1", "t-0"]);
    }

    /// A list says how many records it left out, and whether the store lost facts it cannot count. SQLite errs instead, so it says 0.
    #[tokio::test]
    async fn a_list_says_how_many_it_left_out() {
        let (_keep, sqlite) = on_sqlite().await; // AT-THE-CUT
        let svc = on_ceg().await;
        for i in 0..5 {
            let mut t = task(&format!("t-{i}"), TaskStatus::Pending, "occ");
            t.updated_at = at(i);
            sqlite.upsert_task(t.clone()).await.unwrap(); // AT-THE-CUT
            svc.upsert_task(t).await.unwrap();
        }
        let page = sqlite.list_tasks(all(), None, 10).await.unwrap(); // AT-THE-CUT
        assert_eq!((page.left_out, page.may_lack), (0, false));
        let page = svc.list_tasks(all(), None, 10).await.unwrap();
        assert_eq!(
            (page.items.len(), page.left_out, page.may_lack),
            (5, 0, false)
        );
        let key = TaskKey::of_id(&svc, "t-2").await;
        svc.for_tests()
            .put_fact("TASKS", &key, b"not a record")
            .await
            .unwrap();
        let page = svc.list_tasks(all(), None, 10).await.unwrap();
        assert_eq!((page.items.len(), page.left_out), (4, 1));
        // one that decodes and does not read back is left out too
        spoil(&svc, "t-3").await;
        let page = svc.list_tasks(all(), None, 10).await.unwrap();
        assert_eq!((page.items.len(), page.left_out), (3, 2));
        // facts lost, and nobody knows which
        svc.for_tests().count_one_more_loss();
        let page = svc.list_tasks(all(), None, 10).await.unwrap();
        assert!(page.may_lack);
    }
}
