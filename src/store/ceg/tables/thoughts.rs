//! An agent's thoughts ([`ThoughtService`]).
//!
//! A thought is a record keyed by its `thought_id`. Its places in lists: every thought by `updated_at`, the latest first;
//! by task, by occurrence, by occurrence and status, by status, and by parent, each by `updated_at` too. A thought with the
//! same time as another is in the same group; the list sorts the group by `thought_id`, as SQLite's
//! `ORDER BY updated_at DESC, thought_id DESC` does.
//!
//! The task of a thought has to be there, and so has its parent or the thought is its own parent. A task that is deleted
//! takes its thoughts with it ([`go_with_task`]); a thought that has children is not deleted.
//!
//! A thought that is there already and keeps its task and its parent is written again whether or not they are there now: a
//! move can leave a task or a parent out, and its thoughts could then never be changed again. SQLite asks again whenever
//! the column is in the update; this store does not, on purpose. A new thought is asked as before. A task that is deleted
//! takes its thoughts by the task's id alone, so also where the task is not there.
//!
//! A thought that cannot be read is found by its places, so it goes with its task. One that has lost its places as well is not
//! found, and stays with its text when its task is deleted.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::{micros, named, time_text, KeyedBy, Row, Table, Unread};
use crate::store::ceg::blobs::facts::{under, Batch};
use crate::store::ceg::{spaces, CegBackend, CegStore, Failed};
use crate::thoughts::types::{
    Thought, ThoughtCursor, ThoughtFilter, ThoughtListPage, ThoughtStatus, ThoughtType,
};
use crate::thoughts::Error;
use crate::thoughts::ThoughtService;

const BY_TIME: u8 = 1;
const BY_TASK: u8 = 2;
const BY_OCCURRENCE: u8 = 3;
const BY_OCCURRENCE_STATUS: u8 = 4;
const BY_STATUS: u8 = 5;
const BY_PARENT: u8 = 6;

pub(crate) const THOUGHTS: Table = Table {
    name: "cirislens_thoughts",
    rows: spaces::THOUGHTS,
    lists: spaces::THOUGHTS_LISTED,
    keyed_by: KeyedBy::Texts(&["thought_id"]),
    places,
};

type Failure = Failed<Error>;

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
fn later_first(at: i64) -> [u8; 8] {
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
        with_time(list(BY_TASK, &[text(row, "source_task_id").as_bytes()])),
        with_time(list(BY_OCCURRENCE, &[occurrence.as_bytes()])),
        with_time(list(
            BY_OCCURRENCE_STATUS,
            &[occurrence.as_bytes(), status.as_bytes()],
        )),
        with_time(list(BY_STATUS, &[status.as_bytes()])),
    ];
    if let Ok(Some(parent)) = row.text_opt("parent_thought_id") {
        all.push(with_time(list(BY_PARENT, &[parent.as_bytes()])));
    }
    all
}

fn validate_thought(t: &Thought) -> Result<(), Error> {
    if t.thought_id.is_empty() {
        return Err(Error::InvalidArgument("thought_id required".into()));
    }
    if t.source_task_id.is_empty() {
        return Err(Error::InvalidArgument("source_task_id required".into()));
    }
    if t.content.is_empty() {
        return Err(Error::InvalidArgument("content required".into()));
    }
    if t.agent_occurrence_id.is_empty() {
        return Err(Error::InvalidArgument(
            "agent_occurrence_id required".into(),
        ));
    }
    if t.thought_type.as_str().is_empty() {
        return Err(Error::InvalidArgument("thought_type required".into()));
    }
    if t.round_number < 0 {
        return Err(Error::InvalidArgument(format!(
            "round_number must be >= 0, got {}",
            t.round_number
        )));
    }
    if t.thought_depth < 0 {
        return Err(Error::InvalidArgument(format!(
            "thought_depth must be >= 0, got {}",
            t.thought_depth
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

/// The thought as the SQLite row has it.
fn to_row(t: &Thought) -> Result<Row, Error> {
    let mut row = Row::default();
    row.set("thought_id", t.thought_id.as_str())
        .set("source_task_id", t.source_task_id.as_str())
        .set("channel_id", t.channel_id.clone())
        .set("thought_type", t.thought_type.as_str())
        .set("status", t.status.as_sql_str())
        .set("created_at", time_text(t.created_at))
        .set("updated_at", time_text(t.updated_at))
        .set("round_number", t.round_number)
        .set("content", t.content.as_str())
        .set("context_json", json_text(t.context.as_ref())?)
        .set("thought_depth", t.thought_depth)
        .set("ponder_notes_json", json_text(t.ponder_notes.as_ref())?)
        .set("parent_thought_id", t.parent_thought_id.clone())
        .set("final_action_json", json_text(t.final_action.as_ref())?)
        .set("agent_occurrence_id", t.agent_occurrence_id.as_str());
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

fn whole(row: &Row, column: &str) -> Result<i32, Unread> {
    i32::try_from(row.int(column)?).map_err(|_| Unread(format!("the column {column} is too big")))
}

fn to_thought(row: &Row) -> Result<Thought, Unread> {
    let status = row.text("status")?;
    Ok(Thought {
        thought_id: row.text("thought_id")?.to_owned(),
        source_task_id: row.text("source_task_id")?.to_owned(),
        channel_id: row.text_opt("channel_id")?.map(str::to_owned),
        thought_type: ThoughtType(row.text("thought_type")?.to_owned()),
        status: ThoughtStatus::parse_str(status)
            .ok_or_else(|| Unread("the column status is no known status".into()))?,
        created_at: when(row, "created_at")?,
        updated_at: when(row, "updated_at")?,
        round_number: whole(row, "round_number")?,
        content: row.text("content")?.to_owned(),
        context: row.json_opt("context_json")?,
        thought_depth: whole(row, "thought_depth")?,
        ponder_notes: row.json_opt("ponder_notes_json")?,
        parent_thought_id: row.text_opt("parent_thought_id")?.map(str::to_owned),
        final_action: row.json_opt("final_action_json")?,
        agent_occurrence_id: row.text("agent_occurrence_id")?.to_owned(),
    })
}

/// Is there a task with this id? The tasks' own table is not needed for this: its records are in their space.
fn task_is_there(store: &CegStore, id: &str) -> Result<bool, ceg_store::Error> {
    let key = named(&[id.as_bytes()]);
    Ok(store
        .facts(spaces::TASKS, &key, 1)?
        .first()
        .is_some_and(|k| *k == key))
}

/// The task and the parent of a thought have to be there. A thought can be its own parent. A thought that is there already
/// and keeps the task or the parent it has is not asked about it again: as SQLite checks a foreign key only where it
/// changes. So a task or a parent that is gone (left out of a move, or lost) does not shut its thoughts out of being
/// written. A new thought, or one that names another task or parent, is asked as before. A thought that is there and cannot
/// be read says nothing of its references, so it is asked too.
fn references_are_there(store: &CegStore, row: &Row) -> Result<(), Failure> {
    let old = match THOUGHTS.get(store, &THOUGHTS.key_of(row)?) {
        Ok(old) => old,
        Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => None,
        Err(e) => return Err(e.into()),
    };
    let kept = |column: &str, now: &str| {
        old.as_ref()
            .is_some_and(|old| old.text_opt(column).ok().flatten() == Some(now))
    };
    let task = row.text("source_task_id")?;
    if !task_is_there(store, task)? && !kept("source_task_id", task) {
        return Err(
            Error::Conflict("upsert_thought insert: FOREIGN KEY constraint failed".into()).into(),
        );
    }
    if let Some(parent) = row.text_opt("parent_thought_id")? {
        if parent != text(row, "thought_id")
            && !THOUGHTS.has(store, &THOUGHTS.at(&[parent]))?
            && !kept("parent_thought_id", parent)
        {
            return Err(Error::Conflict(
                "upsert_thought insert: FOREIGN KEY constraint failed".into(),
            )
            .into());
        }
    }
    Ok(())
}

fn put_one(store: &CegStore, row: &Row) -> Result<(), Failure> {
    let mut batch = Batch::default();
    THOUGHTS.put(store, &mut batch, row)?;
    batch.write(store)?;
    Ok(())
}

/// Do any thoughts have the thought with this key as their parent, but itself and those whose keys are in `but`? The list of
/// children is named by the parent's key, so no text of the parent is needed.
fn has_children(
    store: &CegStore,
    key: &[u8],
    but: &BTreeSet<Vec<u8>>,
) -> Result<bool, ceg_store::Error> {
    let prefix = [&[BY_PARENT][..], key].concat();
    let mut from = prefix.clone();
    loop {
        let page = store.facts(THOUGHTS.lists, &from, 64)?;
        for place in &page {
            if !place.starts_with(&prefix) {
                return Ok(false);
            }
            let child = &place[place.len() - 32..];
            if child != key && !but.contains(child) {
                return Ok(true);
            }
        }
        match page.into_iter().last() {
            Some(last) if last.starts_with(&prefix) && from != last => {
                from = last;
                from.push(0);
            }
            _ => return Ok(false),
        }
    }
}

/// A task is deleted: its thoughts go with it, as SQLite's `ON DELETE CASCADE` takes them. Where a thought of another task
/// has one of them as its parent, nothing is taken and the answer is `None`: SQLite's foreign key refuses the delete.
/// Otherwise it is how many thoughts are taken. It works by the id alone: the task need not be there.
pub(super) fn go_with_task(
    store: &CegStore,
    task_id: &str,
    batch: &mut Batch,
) -> Result<Option<usize>, ceg_store::Error> {
    let prefix = list(BY_TASK, &[task_id.as_bytes()]);
    // by the places, so that a thought that cannot be read goes too, and its children are found by its key
    let keys: BTreeSet<Vec<u8>> = under(store, THOUGHTS.lists, &prefix)?
        .iter()
        .map(|place| place[place.len() - 32..].to_vec())
        .collect();
    for key in &keys {
        if has_children(store, key, &keys)? {
            return Ok(None);
        }
    }
    for key in &keys {
        THOUGHTS.delete(store, batch, key)?;
    }
    Ok(Some(keys.len()))
}

impl ThoughtService for CegBackend {
    async fn upsert_thought(&self, thought: Thought) -> Result<(), Error> {
        validate_thought(&thought)?;
        let row = to_row(&thought)?;
        self.statements("upsert_thought", move |s| {
            let (store, _alone) = (s.store, s.lock());
            references_are_there(store, &row)?;
            // what is written has to read back
            to_thought(&row)?;
            put_one(store, &row)?;
            Ok(())
        })
        .await
    }

    async fn get_thought(&self, thought_id: &str) -> Result<Option<Thought>, Error> {
        if thought_id.is_empty() {
            return Err(Error::InvalidArgument("thought_id required".into()));
        }
        let (id, absence) = (thought_id.to_owned(), self.absence());
        self.store("get_thought", move |store| {
            let row = THOUGHTS.get(store, &THOUGHTS.at(&[&id]))?;
            if row.is_none() {
                absence.may_lack("get_thought");
            }
            Ok(row.as_ref().map(to_thought).transpose()?)
        })
        .await
    }

    async fn list_thoughts(
        &self,
        filter: ThoughtFilter,
        cursor: Option<ThoughtCursor>,
        limit: i64,
    ) -> Result<ThoughtListPage, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "ThoughtCursor version {} unsupported",
                    cur.version
                )));
            }
        }
        let absence = self.absence();
        self.listing("list_thoughts", move |store| {
            absence.may_lack("list_thoughts");
            Ok(list_thoughts(
                store,
                &absence,
                &filter,
                cursor.as_ref(),
                limit as usize,
            )?)
        })
        .await
    }

    async fn update_thought_status(
        &self,
        thought_id: &str,
        new_status: ThoughtStatus,
        final_action: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        if thought_id.is_empty() {
            return Err(Error::InvalidArgument("thought_id required".into()));
        }
        let final_action = json_text(final_action.as_ref())?;
        let (now, id) = (time_text(crate::host::clock::now()), thought_id.to_owned());
        self.statements("update_thought_status", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut row) = THOUGHTS.get(store, &THOUGHTS.at(&[&id]))? else {
                return Ok(false);
            };
            row.set("status", new_status.as_sql_str())
                .set("updated_at", now);
            // no action given keeps the one there is
            if final_action.is_some() {
                row.set("final_action_json", final_action);
            }
            // what is written has to read back; else what is there stays
            to_thought(&row)?;
            put_one(store, &row)?;
            Ok(true)
        })
        .await
    }

    async fn get_descendants(&self, thought_id: &str) -> Result<Vec<Thought>, Error> {
        if thought_id.is_empty() {
            return Err(Error::InvalidArgument("thought_id required".into()));
        }
        let (id, absence) = (thought_id.to_owned(), self.absence());
        self.listing("get_descendants", move |store| {
            absence.may_lack("get_descendants");
            let root_key = THOUGHTS.at(&[&id]);
            let Some(root) = THOUGHTS.get(store, &root_key)? else {
                return Ok(vec![]);
            };
            // each thought once, also where the parents make a ring. A thought of the chain that cannot be read is an error
            let mut seen = BTreeSet::from([root_key.clone()]);
            let mut found = vec![(root_key, root)];
            let mut next = 0;
            while next < found.len() {
                let parent = found[next].0.clone();
                next += 1;
                let prefix = [&[BY_PARENT][..], &parent[..]].concat();
                for place in under(store, THOUGHTS.lists, &prefix)? {
                    let key = place[place.len() - 32..].to_vec();
                    if !seen.insert(key.clone()) {
                        continue;
                    }
                    if let Some(row) = THOUGHTS.get(store, &key)? {
                        found.push((key, row));
                    }
                }
            }
            let depth = |r: &Row| r.int_opt("thought_depth").ok().flatten().unwrap_or(0);
            found.sort_by(|(_, a), (_, b)| {
                (depth(a), text(a, "thought_id")).cmp(&(depth(b), text(b, "thought_id")))
            });
            Ok(found
                .iter()
                .map(|(_, row)| to_thought(row))
                .collect::<Result<Vec<_>, _>>()?)
        })
        .await
    }

    async fn delete_thought(&self, thought_id: &str) -> Result<bool, Error> {
        if thought_id.is_empty() {
            return Err(Error::InvalidArgument("thought_id required".into()));
        }
        let id = thought_id.to_owned();
        self.statements("delete_thought", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = THOUGHTS.at(&[&id]);
            if !THOUGHTS.has(store, &key)? {
                return Ok(false);
            }
            if has_children(store, &key, &BTreeSet::new())? {
                return Err(Error::Conflict(
                    "delete_thought exec: FOREIGN KEY constraint failed".into(),
                )
                .into());
            }
            let mut batch = Batch::default();
            THOUGHTS.delete(store, &mut batch, &key)?;
            batch.write(store)?;
            Ok(true)
        })
        .await
    }
}

/// The filter as SQLite reads it: texts are compared as texts.
fn passes(row: &Row, f: &ThoughtFilter, cursor: Option<&ThoughtCursor>) -> bool {
    let is = |column: &str, want: &str| row.text_opt(column).ok().flatten() == Some(want);
    let at = |column: &str| text(row, column);
    f.source_task_id
        .as_deref()
        .is_none_or(|w| is("source_task_id", w))
        && f.status.is_none_or(|w| is("status", w.as_sql_str()))
        && f.agent_occurrence_id
            .as_deref()
            .is_none_or(|w| is("agent_occurrence_id", w))
        && f.parent_thought_id
            .as_deref()
            .is_none_or(|w| is("parent_thought_id", w))
        && f.updated_after
            .is_none_or(|w| at("updated_at") >= time_text(w).as_str())
        && f.updated_before
            .is_none_or(|w| at("updated_at") <= time_text(w).as_str())
        && f.created_before
            .is_none_or(|w| at("created_at") < time_text(w).as_str())
        && f.created_after
            .is_none_or(|w| at("created_at") >= time_text(w).as_str())
        && cursor.is_none_or(|c| {
            (at("updated_at"), at("thought_id"))
                < (time_text(c.last_ts).as_str(), c.last_id.as_str())
        })
}

fn list_thoughts(
    store: &CegStore,
    absence: &crate::store::ceg::lost::Absence,
    filter: &ThoughtFilter,
    cursor: Option<&ThoughtCursor>,
    limit: usize,
) -> Result<ThoughtListPage, ceg_store::Error> {
    // the narrowest list that the filter names
    let status = filter.status.map(ThoughtStatus::as_sql_str);
    let occurrence = filter.agent_occurrence_id.as_deref();
    let prefix = if let Some(task) = &filter.source_task_id {
        list(BY_TASK, &[task.as_bytes()])
    } else if let Some(parent) = &filter.parent_thought_id {
        list(BY_PARENT, &[parent.as_bytes()])
    } else if let (Some(o), Some(st)) = (occurrence, status) {
        list(BY_OCCURRENCE_STATUS, &[o.as_bytes(), st.as_bytes()])
    } else if let Some(o) = occurrence {
        list(BY_OCCURRENCE, &[o.as_bytes()])
    } else if let Some(st) = status {
        list(BY_STATUS, &[st.as_bytes()])
    } else {
        list(BY_TIME, &[])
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

    let mut items: Vec<Thought> = vec![];
    let (serving, mut skipped) = (THOUGHTS.serving("list_thoughts"), 0_u32);
    serving.each_group_in(store, &prefix, &from, &mut |mut group| {
        let first = micros(group[0].text_opt("updated_at").ok().flatten());
        if oldest.is_some_and(|o| first < o) {
            return Ok(false);
        }
        group.sort_by(|a, b| text(b, "thought_id").cmp(text(a, "thought_id")));
        for row in group.iter().filter(|r| passes(r, filter, cursor)) {
            match to_thought(row) {
                Ok(thought) => items.push(thought),
                // served without it, and counted
                Err(_) => {
                    absence.left_out("list_thoughts");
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
                .map(|l| ThoughtCursor::from_trailing(l.updated_at, l.thought_id.clone()))
        })
        .flatten();
    Ok(ThoughtListPage {
        items,
        next_cursor,
        left_out: serving.passed_over() + skipped,
        may_lack: !absence.sure(),
    })
}
