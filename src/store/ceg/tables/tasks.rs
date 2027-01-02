//! An agent's tasks ([`TaskService`]).
//!
//! A task is a record keyed by its `task_id`. Its places in lists:
//! - every task, by `updated_at`, the latest first;
//! - by occurrence, by occurrence and status, by channel, by status, by parent, each by `updated_at`;
//! - by occurrence and `context.correlation_id`, where the task has one: there is one task at most for each.
//!
//! A task with the same time as another is in the same group of a list; the list sorts the group by `task_id`, as SQLite's
//! `ORDER BY updated_at DESC, task_id DESC` does.

use chrono::{DateTime, Utc};

use super::{micros, named, time_text, Row, Table, Unread};
use crate::store::ceg::blobs::facts::Batch;
use crate::store::ceg::{spaces, CegBackend, CegStore};
use crate::tasks::types::{
    Task, TaskCursor, TaskFilter, TaskListPage, TaskStatus, TaskUpsertOutcome,
};
use crate::tasks::Error;
use crate::tasks::TaskService;
use crate::ClaimResult;

use super::KeyedBy;

const BY_TIME: u8 = 1;
const BY_OCCURRENCE: u8 = 2;
const BY_OCCURRENCE_STATUS: u8 = 3;
const BY_CHANNEL: u8 = 4;
const BY_PARENT: u8 = 5;
const BY_CORRELATION: u8 = 6;
const BY_STATUS: u8 = 7;

pub(crate) const TASKS: Table = Table {
    name: "cirislens_tasks",
    rows: spaces::TASKS,
    lists: spaces::TASKS_LISTED,
    keyed_by: KeyedBy::Texts(&["task_id"]),
    places,
};

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
pub(crate) fn later_first(at: i64) -> [u8; 8] {
    (!((at as u64) ^ (1 << 63))).to_be_bytes()
}

/// The start of a list: its byte and a hash of what it is about.
fn list(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut list = vec![tag];
    list.extend_from_slice(&named(parts));
    list
}

fn text<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or("")
}

fn places(row: &Row) -> Vec<Vec<u8>> {
    let at = later_first(micros(row.text_opt("updated_at").ok().flatten()));
    let (occurrence, status) = (text(row, "agent_occurrence_id"), text(row, "status"));
    let with_time = |list: Vec<u8>| [list, at.to_vec()].concat();
    let mut all = vec![
        with_time(list(BY_TIME, &[])),
        with_time(list(BY_OCCURRENCE, &[occurrence.as_bytes()])),
        with_time(list(
            BY_OCCURRENCE_STATUS,
            &[occurrence.as_bytes(), status.as_bytes()],
        )),
        with_time(list(BY_CHANNEL, &[text(row, "channel_id").as_bytes()])),
        with_time(list(BY_STATUS, &[status.as_bytes()])),
    ];
    if let Ok(Some(parent)) = row.text_opt("parent_task_id") {
        all.push(with_time(list(BY_PARENT, &[parent.as_bytes()])));
    }
    if let Some(value) = correlation_value(row.text_opt("context_json").ok().flatten()) {
        all.push(list(
            BY_CORRELATION,
            &[occurrence.as_bytes(), value.as_bytes()],
        ));
    }
    all
}

/// What SQLite's unique index sees in `json_extract(context_json, '$.correlation_id')`, as a text that is equal where the
/// values are. Nothing where there is no such value or it is `null`.
fn correlation_value(context: Option<&str>) -> Option<String> {
    use serde_json::Value;
    let value: Value = serde_json::from_str(context?).ok()?;
    let number = |n: &serde_json::Number| match (n.as_i64(), n.as_f64()) {
        (Some(i), _) => format!("n{i}"),
        (None, Some(f)) if f.fract() == 0.0 && f.abs() < 9.0e18 => format!("n{}", f as i64),
        (None, Some(f)) => format!("f{}", f.to_bits()),
        (None, None) => format!("n{n}"),
    };
    Some(match value.get("correlation_id")? {
        Value::Null => return None,
        Value::String(s) => format!("t{s}"),
        Value::Bool(b) => format!("n{}", i32::from(*b)),
        Value::Number(n) => number(n),
        other => format!("t{other}"),
    })
}

/// As `correlation_id_from_task` on SQLite: a text that is not empty.
fn correlation_text(task: &Task) -> Option<&str> {
    task.context
        .as_ref()?
        .get("correlation_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

fn validate_task(t: &Task) -> Result<(), Error> {
    if t.task_id.is_empty() {
        return Err(Error::InvalidArgument("task_id required".into()));
    }
    if t.channel_id.is_empty() {
        return Err(Error::InvalidArgument("channel_id required".into()));
    }
    if t.description.is_empty() {
        return Err(Error::InvalidArgument("description required".into()));
    }
    if t.agent_occurrence_id.is_empty() {
        return Err(Error::InvalidArgument(
            "agent_occurrence_id required".into(),
        ));
    }
    if t.retry_count < 0 {
        return Err(Error::InvalidArgument(format!(
            "retry_count must be >= 0, got {}",
            t.retry_count
        )));
    }
    Ok(())
}

fn json_text(v: Option<&serde_json::Value>) -> Result<Option<String>, Error> {
    v.map(|value| {
        serde_json::to_string(value).map_err(|e| Error::Internal(format!("json encode: {e}")))
    })
    .transpose()
}

/// The task as the SQLite row has it.
fn to_row(task: &Task) -> Result<Row, Error> {
    let mut row = Row::default();
    row.set("task_id", task.task_id.as_str())
        .set("channel_id", task.channel_id.as_str())
        .set("description", task.description.as_str())
        .set("status", task.status.as_sql_str())
        .set("priority", task.priority)
        .set("created_at", time_text(task.created_at))
        .set("updated_at", time_text(task.updated_at))
        .set("parent_task_id", task.parent_task_id.clone())
        .set("context_json", json_text(task.context.as_ref())?)
        .set("outcome_json", json_text(task.outcome.as_ref())?)
        .set("retry_count", task.retry_count)
        .set("signed_by", task.signed_by.clone())
        .set("signature", task.signature.clone())
        .set("signed_at", task.signed_at.map(time_text))
        .set("updated_info_available", task.updated_info_available)
        .set("updated_info_content", task.updated_info_content.clone())
        .set("agent_occurrence_id", task.agent_occurrence_id.as_str())
        .set("images_json", json_text(task.images.as_ref())?);
    Ok(row)
}

/// A time as SQLite's decoder reads it: also one with a space and no zone.
fn when(row: &Row, column: &str) -> Result<DateTime<Utc>, Unread> {
    let s = row.text(column)?;
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .map(|at| at.with_timezone(&Utc))
        .map_err(|_| Unread(format!("the column {column} is no time")))
}

fn when_opt(row: &Row, column: &str) -> Result<Option<DateTime<Utc>>, Unread> {
    row.text_opt(column)?.map(|_| when(row, column)).transpose()
}

fn whole(row: &Row, column: &str) -> Result<i32, Unread> {
    i32::try_from(row.int(column)?).map_err(|_| Unread(format!("the column {column} is too big")))
}

fn to_task(row: &Row) -> Result<Task, Unread> {
    let status = row.text("status")?;
    Ok(Task {
        task_id: row.text("task_id")?.to_owned(),
        channel_id: row.text("channel_id")?.to_owned(),
        description: row.text("description")?.to_owned(),
        status: TaskStatus::parse_str(status)
            .ok_or_else(|| Unread("the column status is no known status".into()))?,
        priority: whole(row, "priority")?,
        created_at: when(row, "created_at")?,
        updated_at: when(row, "updated_at")?,
        parent_task_id: row.text_opt("parent_task_id")?.map(str::to_owned),
        context: row.json_opt("context_json")?,
        outcome: row.json_opt("outcome_json")?,
        retry_count: whole(row, "retry_count")?,
        signed_by: row.text_opt("signed_by")?.map(str::to_owned),
        signature: row.text_opt("signature")?.map(str::to_owned),
        signed_at: when_opt(row, "signed_at")?,
        updated_info_available: row.flag("updated_info_available")?,
        updated_info_content: row.text_opt("updated_info_content")?.map(str::to_owned),
        agent_occurrence_id: row.text("agent_occurrence_id")?.to_owned(),
        images: row.json_opt("images_json")?,
    })
}

/// The key of the other task that holds this correlation, if there is one.
fn other_holder(
    store: &CegStore,
    occurrence: &str,
    value: &str,
    own: &[u8],
) -> Result<Option<Vec<u8>>, ceg_store::Error> {
    let prefix = list(BY_CORRELATION, &[occurrence.as_bytes(), value.as_bytes()]);
    for place in store.facts(TASKS.lists, &prefix, 3)? {
        if !place.starts_with(&prefix) {
            break;
        }
        let key = &place[place.len() - 32..];
        if key != own {
            return Ok(Some(key.to_vec()));
        }
    }
    Ok(None)
}

/// The keys of the tasks whose parent this is, but itself: two are enough to say.
fn children_of(store: &CegStore, key: &[u8], id: &str) -> Result<bool, ceg_store::Error> {
    let prefix = list(BY_PARENT, &[id.as_bytes()]);
    for place in store.facts(TASKS.lists, &prefix, 3)? {
        if !place.starts_with(&prefix) {
            break;
        }
        if place[place.len() - 32..] != *key {
            return Ok(true);
        }
    }
    Ok(false)
}

type Failure = crate::store::ceg::Failed<Error>;

/// A parent has to be there, or be the task itself. A task that is there already and keeps the parent it has is not asked
/// again: as SQLite checks a foreign key only where it changes. So a parent that is gone (left out of a move, or lost) does
/// not shut its children out of being written. A new task, or one that names another parent, is asked as before. A task
/// that is there and cannot be read says nothing of its parent, so it is asked too.
fn parent_is_there(store: &CegStore, row: &Row) -> Result<(), Failure> {
    let Some(parent) = row.text_opt("parent_task_id")? else {
        return Ok(());
    };
    if parent == text(row, "task_id") || TASKS.has(store, &TASKS.at(&[parent]))? {
        return Ok(());
    }
    let old = match TASKS.get(store, &TASKS.key_of(row)?) {
        Ok(old) => old,
        Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => None,
        Err(e) => return Err(e.into()),
    };
    if old.is_some_and(|old| old.text_opt("parent_task_id").ok().flatten() == Some(parent)) {
        return Ok(());
    }
    Err(Error::Conflict("upsert_task: FOREIGN KEY constraint failed".into()).into())
}

fn put_one(store: &CegStore, row: &Row) -> Result<(), Failure> {
    let mut batch = Batch::default();
    TASKS.put(store, &mut batch, row)?;
    batch.write(store)?;
    Ok(())
}

impl TaskService for CegBackend {
    async fn upsert_task(&self, task: Task) -> Result<TaskUpsertOutcome, Error> {
        validate_task(&task)?;
        let row = to_row(&task)?;
        let told = correlation_text(&task).map(str::to_owned);
        self.statements("upsert_task", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = TASKS.key_of(&row)?;
            let value = correlation_value(row.text_opt("context_json")?);
            if let Some(value) = value {
                let occurrence = row.text("agent_occurrence_id")?;
                if let Some(other) = other_holder(store, occurrence, &value, &key)? {
                    // SQLite finds it again by the text alone
                    if told.is_none() {
                        return Err(Error::Backend(
                            "upsert_task: tasks_correlation_id_unique fired with no correlation_id"
                                .into(),
                        )
                        .into());
                    }
                    let existing = TASKS.get(store, &other)?;
                    let existing = existing.ok_or_else(|| {
                        Error::Backend("upsert_task correlation readback: no rows".into())
                    })?;
                    return Ok(TaskUpsertOutcome::AlreadyExists(to_task(&existing)?));
                }
            }
            parent_is_there(store, &row)?;
            // what is written has to read back
            let stored = to_task(&row)?;
            put_one(store, &row)?;
            Ok(TaskUpsertOutcome::Stored(stored))
        })
        .await
    }

    async fn get_task(&self, task_id: &str) -> Result<Option<Task>, Error> {
        if task_id.is_empty() {
            return Err(Error::InvalidArgument("task_id required".into()));
        }
        let (id, absence) = (task_id.to_owned(), self.absence());
        self.store("get_task", move |store| {
            let row = TASKS.get(store, &TASKS.at(&[&id]))?;
            if row.is_none() {
                absence.may_lack("get_task");
            }
            Ok(row.as_ref().map(to_task).transpose()?)
        })
        .await
    }

    async fn list_tasks(
        &self,
        filter: TaskFilter,
        cursor: Option<TaskCursor>,
        limit: i64,
    ) -> Result<TaskListPage, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "TaskCursor version {} unsupported",
                    cur.version
                )));
            }
        }
        let absence = self.absence();
        self.listing("list_tasks", move |store| {
            absence.may_lack("list_tasks");
            Ok(list_tasks(
                store,
                &absence,
                &filter,
                cursor.as_ref(),
                limit as usize,
            )?)
        })
        .await
    }

    async fn update_task_status(
        &self,
        task_id: &str,
        new_status: TaskStatus,
        outcome: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        if task_id.is_empty() {
            return Err(Error::InvalidArgument("task_id required".into()));
        }
        let outcome = json_text(outcome.as_ref())?;
        let (now, id) = (time_text(crate::host::clock::now()), task_id.to_owned());
        self.statements("update_task_status", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut row) = TASKS.get(store, &TASKS.at(&[&id]))? else {
                return Ok(false);
            };
            row.set("status", new_status.as_sql_str())
                .set("updated_at", now);
            // no outcome given keeps the one there is
            if outcome.is_some() {
                row.set("outcome_json", outcome);
            }
            // what is written has to read back; else what is there stays
            to_task(&row)?;
            put_one(store, &row)?;
            Ok(true)
        })
        .await
    }

    async fn try_claim_shared_task(&self, task: Task) -> Result<ClaimResult<Task>, Error> {
        validate_task(&task)?;
        let row = to_row(&task)?;
        let absence = self.absence();
        self.statements("try_claim_shared_task", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = TASKS.key_of(&row)?;
            if let Some(there) = TASKS.get(store, &key)? {
                return Ok(ClaimResult::AlreadyClaimed(to_task(&there)?));
            }
            // the insert is ignored, and the task is not there to read back
            if let Some(value) = correlation_value(row.text_opt("context_json")?) {
                let occurrence = row.text("agent_occurrence_id")?;
                if other_holder(store, occurrence, &value, &key)?.is_some() {
                    return Err(Error::Backend(
                        "try_claim_shared_task readback: Query returned no rows".into(),
                    )
                    .into());
                }
            }
            parent_is_there(store, &row)?;
            let stored = to_task(&row)?;
            // nothing was held, and if facts were lost that may be wrong
            absence.may_lack("try_claim_shared_task");
            put_one(store, &row)?;
            Ok(ClaimResult::Stored(stored))
        })
        .await
    }

    async fn delete_task(&self, task_id: &str) -> Result<bool, Error> {
        if task_id.is_empty() {
            return Err(Error::InvalidArgument("task_id required".into()));
        }
        let id = task_id.to_owned();
        self.statements("delete_task", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = TASKS.at(&[&id]);
            // a task that is there and cannot be read is there: its record and its thoughts go
            let there = TASKS.has(store, &key)?;
            if there && children_of(store, &key, &id)? {
                return Err(Error::Conflict(
                    "delete_task exec: FOREIGN KEY constraint failed".into(),
                )
                .into());
            }
            let mut batch = Batch::default();
            // its thoughts go with it, and a thought of another task that has one of them as its parent stops it.
            // They go also where the task is not there (left out of a move, or lost): they have no other way out.
            #[cfg(feature = "cirislens_thoughts")]
            let went = match super::thoughts::go_with_task(store, &id, &mut batch)? {
                Some(went) => went,
                None => {
                    return Err(Error::Conflict(
                        "delete_task exec: FOREIGN KEY constraint failed".into(),
                    )
                    .into())
                }
            };
            #[cfg(not(feature = "cirislens_thoughts"))]
            let went = 0;
            // `true` says that something went: the task, or, where the task was not there, its thoughts. `false` says that
            // nothing was there. The trait has no third answer, so the second case is told in the log, without a name.
            if !there && went == 0 {
                return Ok(false);
            }
            if there {
                TASKS.delete(store, &mut batch, &key)?;
            } else {
                tracing::warn!(
                    thoughts = went,
                    "ceg: delete_task: the task was not there, its thoughts went"
                );
            }
            batch.write(store)?;
            Ok(true)
        })
        .await
    }
}

/// The filter as SQLite reads it: texts are compared as texts.
fn passes(row: &Row, f: &TaskFilter, cursor: Option<&TaskCursor>) -> bool {
    let is = |column: &str, want: &str| row.text_opt(column).ok().flatten() == Some(want);
    let at = |column: &str| text(row, column);
    f.agent_occurrence_id
        .as_deref()
        .is_none_or(|w| is("agent_occurrence_id", w))
        && f.status.is_none_or(|w| is("status", w.as_sql_str()))
        && f.channel_id.as_deref().is_none_or(|w| is("channel_id", w))
        && f.parent_task_id
            .as_deref()
            .is_none_or(|w| is("parent_task_id", w))
        && f.updated_after
            .is_none_or(|w| at("updated_at") >= time_text(w).as_str())
        && f.updated_before
            .is_none_or(|w| at("updated_at") <= time_text(w).as_str())
        && f.created_before
            .is_none_or(|w| at("created_at") < time_text(w).as_str())
        && f.created_after
            .is_none_or(|w| at("created_at") >= time_text(w).as_str())
        && cursor.is_none_or(|c| {
            (at("updated_at"), at("task_id")) < (time_text(c.last_ts).as_str(), c.last_id.as_str())
        })
}

fn list_tasks(
    store: &CegStore,
    absence: &crate::store::ceg::lost::Absence,
    filter: &TaskFilter,
    cursor: Option<&TaskCursor>,
    limit: usize,
) -> Result<TaskListPage, ceg_store::Error> {
    // the narrowest list that the filter names
    let status = filter.status.map(TaskStatus::as_sql_str);
    let occurrence = filter.agent_occurrence_id.as_deref();
    let prefix = match (
        occurrence,
        status,
        &filter.channel_id,
        &filter.parent_task_id,
    ) {
        (Some(o), Some(st), ..) => list(BY_OCCURRENCE_STATUS, &[o.as_bytes(), st.as_bytes()]),
        (.., Some(c), _) => list(BY_CHANNEL, &[c.as_bytes()]),
        (.., Some(p)) => list(BY_PARENT, &[p.as_bytes()]),
        (Some(o), ..) => list(BY_OCCURRENCE, &[o.as_bytes()]),
        (None, Some(st), ..) => list(BY_STATUS, &[st.as_bytes()]),
        _ => list(BY_TIME, &[]),
    };
    // the times bound where to begin and where to stop
    let newest = [
        filter.updated_before.map(|t| t.timestamp_micros()),
        cursor.map(|c| c.last_ts.timestamp_micros()),
    ]
    .into_iter()
    .flatten()
    .min();
    let oldest = filter.updated_after.map(|t| t.timestamp_micros());
    let from = newest.map_or_else(
        || prefix.clone(),
        |n| [&prefix[..], &later_first(n)].concat(),
    );

    let mut items: Vec<Task> = vec![];
    let (serving, mut skipped) = (TASKS.serving("list_tasks"), 0_u32);
    serving.each_group_in(store, &prefix, &from, &mut |mut group| {
        let first = micros(group[0].text_opt("updated_at").ok().flatten());
        if oldest.is_some_and(|o| first < o) {
            return Ok(false);
        }
        group.sort_by(|a, b| text(b, "task_id").cmp(text(a, "task_id")));
        for row in group.iter().filter(|r| passes(r, filter, cursor)) {
            match to_task(row) {
                Ok(task) => items.push(task),
                // served without it, and counted
                Err(_) => {
                    absence.left_out("list_tasks");
                    skipped += 1;
                }
            }
        }
        Ok(items.len() < limit)
    })?;
    items.truncate(limit);
    let next_cursor = (items.len() == limit)
        .then(|| {
            items
                .last()
                .map(|l| TaskCursor::from_trailing(l.updated_at, l.task_id.clone()))
        })
        .flatten();
    Ok(TaskListPage {
        items,
        next_cursor,
        left_out: serving.passed_over() + skipped,
        may_lack: !absence.sure(),
    })
}
