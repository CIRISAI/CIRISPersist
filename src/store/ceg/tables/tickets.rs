//! Tickets ([`TicketService`]).
//!
//! A ticket is a record keyed by its `ticket_id`. Its places in lists: every ticket by `last_updated`, the latest first; by
//! occurrence, by occurrence and `sop`, by occurrence, `sop` and status, by email, by `sop`, by status and by type, each by
//! `last_updated` too; and by `deadline`, the earliest first, where a ticket has one. A ticket with the same time as another
//! is in the same group; the list sorts the group by `ticket_id`, as SQLite's `ORDER BY last_updated DESC, ticket_id DESC`
//! does.

use chrono::{DateTime, Utc};

use super::{micros, named, time_text, KeyedBy, Row, Table, Unread};
use crate::store::ceg::blobs::facts::Batch;
use crate::store::ceg::{spaces, CegBackend, CegStore, Failed};
use crate::tickets::types::{Ticket, TicketCursor, TicketFilter, TicketListPage, TicketStatus};
use crate::tickets::Error;
use crate::tickets::TicketService;

const BY_TIME: u8 = 1;
const BY_OCCURRENCE: u8 = 2;
const BY_OCCURRENCE_SOP: u8 = 3;
const BY_OCCURRENCE_SOP_STATUS: u8 = 4;
const BY_EMAIL: u8 = 5;
const BY_SOP: u8 = 6;
const BY_STATUS: u8 = 7;
const BY_TYPE: u8 = 8;
const BY_DEADLINE: u8 = 9;

pub(crate) const TICKETS: Table = Table {
    name: "cirislens_tickets",
    rows: spaces::TICKETS,
    lists: spaces::TICKETS_LISTED,
    keyed_by: KeyedBy::Texts(&["ticket_id"]),
    places,
};

type Failure = Failed<Error>;

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
fn later_first(at: i64) -> [u8; 8] {
    (!((at as u64) ^ (1 << 63))).to_be_bytes()
}

/// A time in a place, so that the earlier one comes first.
fn earlier_first(at: i64) -> [u8; 8] {
    ((at as u64) ^ (1 << 63)).to_be_bytes()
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
    let at = later_first(micros(row.text_opt("last_updated").ok().flatten()));
    let (occurrence, sop, status) = (
        text(row, "agent_occurrence_id"),
        text(row, "sop"),
        text(row, "status"),
    );
    let with_time = |list: Vec<u8>| [list, at.to_vec()].concat();
    let mut all = vec![
        with_time(list(BY_TIME, &[])),
        with_time(list(BY_OCCURRENCE, &[occurrence.as_bytes()])),
        with_time(list(
            BY_OCCURRENCE_SOP,
            &[occurrence.as_bytes(), sop.as_bytes()],
        )),
        with_time(list(
            BY_OCCURRENCE_SOP_STATUS,
            &[occurrence.as_bytes(), sop.as_bytes(), status.as_bytes()],
        )),
        with_time(list(BY_EMAIL, &[text(row, "email").as_bytes()])),
        with_time(list(BY_SOP, &[sop.as_bytes()])),
        with_time(list(BY_STATUS, &[status.as_bytes()])),
        with_time(list(BY_TYPE, &[text(row, "ticket_type").as_bytes()])),
    ];
    if let Ok(Some(deadline)) = row.text_opt("deadline") {
        all.push(
            [
                list(BY_DEADLINE, &[]),
                earlier_first(micros(Some(deadline))).to_vec(),
            ]
            .concat(),
        );
    }
    all
}

fn validate_ticket(t: &Ticket) -> Result<(), Error> {
    if t.ticket_id.is_empty() {
        return Err(Error::InvalidArgument("ticket_id required".into()));
    }
    if t.sop.is_empty() {
        return Err(Error::InvalidArgument("sop required".into()));
    }
    if t.ticket_type.is_empty() {
        return Err(Error::InvalidArgument("ticket_type required".into()));
    }
    if t.email.is_empty() {
        return Err(Error::InvalidArgument("email required".into()));
    }
    if t.agent_occurrence_id.is_empty() {
        return Err(Error::InvalidArgument(
            "agent_occurrence_id required".into(),
        ));
    }
    if !(1..=10).contains(&t.priority) {
        return Err(Error::InvalidArgument(format!(
            "priority must be in [1, 10], got {}",
            t.priority
        )));
    }
    Ok(())
}

/// The ticket as the SQLite row has it.
fn to_row(t: &Ticket) -> Result<Row, Error> {
    let metadata = serde_json::to_string(&t.metadata)
        .map_err(|e| Error::Internal(format!("json encode: {e}")))?;
    let mut row = Row::default();
    row.set("ticket_id", t.ticket_id.as_str())
        .set("sop", t.sop.as_str())
        .set("ticket_type", t.ticket_type.as_str())
        .set("status", t.status.as_sql_str())
        .set("priority", t.priority)
        .set("email", t.email.as_str())
        .set("user_identifier", t.user_identifier.clone())
        .set("submitted_at", time_text(t.submitted_at))
        .set("deadline", t.deadline.map(time_text))
        .set("last_updated", time_text(t.last_updated))
        .set("completed_at", t.completed_at.map(time_text))
        .set("metadata", metadata)
        .set("notes", t.notes.clone())
        .set("automated", t.automated)
        .set("correlation_id", t.correlation_id.clone())
        .set("agent_occurrence_id", t.agent_occurrence_id.as_str())
        .set("created_at", time_text(t.created_at));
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

fn to_ticket(row: &Row) -> Result<Ticket, Unread> {
    let status = row.text("status")?;
    Ok(Ticket {
        ticket_id: row.text("ticket_id")?.to_owned(),
        sop: row.text("sop")?.to_owned(),
        ticket_type: row.text("ticket_type")?.to_owned(),
        status: TicketStatus::parse_str(status)
            .ok_or_else(|| Unread("the column status is no known status".into()))?,
        priority: i32::try_from(row.int("priority")?)
            .map_err(|_| Unread("the column priority is too big".into()))?,
        email: row.text("email")?.to_owned(),
        user_identifier: row.text_opt("user_identifier")?.map(str::to_owned),
        submitted_at: when(row, "submitted_at")?,
        deadline: when_opt(row, "deadline")?,
        last_updated: when(row, "last_updated")?,
        completed_at: when_opt(row, "completed_at")?,
        metadata: row
            .json_opt("metadata")?
            .ok_or_else(|| Unread("the column metadata is empty".into()))?,
        notes: row.text_opt("notes")?.map(str::to_owned),
        automated: row.flag("automated")?,
        correlation_id: row.text_opt("correlation_id")?.map(str::to_owned),
        agent_occurrence_id: row.text("agent_occurrence_id")?.to_owned(),
        created_at: when(row, "created_at")?,
    })
}

fn put_one(store: &CegStore, row: &Row) -> Result<(), Failure> {
    let mut batch = Batch::default();
    TICKETS.put(store, &mut batch, row)?;
    batch.write(store)?;
    Ok(())
}

impl TicketService for CegBackend {
    async fn upsert_ticket(&self, ticket: Ticket) -> Result<(), Error> {
        validate_ticket(&ticket)?;
        let mut row = to_row(&ticket)?;
        self.statements("upsert_ticket", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // an update keeps the times of the first write; a record that cannot be read is written anew
            let old = match TICKETS.get(store, &TICKETS.key_of(&row)?) {
                Ok(old) => old,
                Err(ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)) => None,
                Err(e) => return Err(e.into()),
            };
            if let Some(old) = old {
                for column in ["submitted_at", "created_at"] {
                    row.set(column, old.text_opt(column)?.map(str::to_owned));
                }
            }
            // what is written has to read back
            to_ticket(&row)?;
            put_one(store, &row)?;
            Ok(())
        })
        .await
    }

    async fn get_ticket(&self, ticket_id: &str) -> Result<Option<Ticket>, Error> {
        if ticket_id.is_empty() {
            return Err(Error::InvalidArgument("ticket_id required".into()));
        }
        let (id, absence) = (ticket_id.to_owned(), self.absence());
        self.store("get_ticket", move |store| {
            let row = TICKETS.get(store, &TICKETS.at(&[&id]))?;
            if row.is_none() {
                absence.may_lack("get_ticket");
            }
            Ok(row.as_ref().map(to_ticket).transpose()?)
        })
        .await
    }

    async fn list_tickets(
        &self,
        filter: TicketFilter,
        cursor: Option<TicketCursor>,
        limit: i64,
    ) -> Result<TicketListPage, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "TicketCursor version {} unsupported",
                    cur.version
                )));
            }
        }
        let absence = self.absence();
        self.listing("list_tickets", move |store| {
            absence.may_lack("list_tickets");
            Ok(list_tickets(
                store,
                &absence,
                &filter,
                cursor.as_ref(),
                limit as usize,
            )?)
        })
        .await
    }

    async fn assign_ticket(
        &self,
        ticket_id: &str,
        user_identifier: &str,
        new_status: Option<TicketStatus>,
    ) -> Result<bool, Error> {
        if ticket_id.is_empty() {
            return Err(Error::InvalidArgument("ticket_id required".into()));
        }
        if user_identifier.is_empty() {
            return Err(Error::InvalidArgument("user_identifier required".into()));
        }
        let status = new_status.unwrap_or(TicketStatus::Assigned).as_sql_str();
        let (now, id) = (time_text(crate::host::clock::now()), ticket_id.to_owned());
        let user = user_identifier.to_owned();
        self.statements("assign_ticket", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut row) = TICKETS.get(store, &TICKETS.at(&[&id]))? else {
                return Ok(false);
            };
            // the same user again changes nothing
            if row.text_opt("user_identifier")? == Some(user.as_str()) {
                return Ok(true);
            }
            row.set("user_identifier", user)
                .set("status", status)
                .set("last_updated", now);
            to_ticket(&row)?;
            put_one(store, &row)?;
            Ok(true)
        })
        .await
    }

    async fn update_ticket_status(
        &self,
        ticket_id: &str,
        new_status: TicketStatus,
        completed_at: Option<DateTime<Utc>>,
        notes: Option<String>,
    ) -> Result<bool, Error> {
        if ticket_id.is_empty() {
            return Err(Error::InvalidArgument("ticket_id required".into()));
        }
        let (now, id) = (time_text(crate::host::clock::now()), ticket_id.to_owned());
        self.statements("update_ticket_status", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let Some(mut row) = TICKETS.get(store, &TICKETS.at(&[&id]))? else {
                return Ok(false);
            };
            row.set("status", new_status.as_sql_str())
                .set("last_updated", now);
            if let Some(at) = completed_at {
                row.set("completed_at", time_text(at));
            }
            if let Some(n) = notes {
                row.set("notes", n);
            }
            // what is written has to read back; else what is there stays
            to_ticket(&row)?;
            put_one(store, &row)?;
            Ok(true)
        })
        .await
    }
}

/// The filter as SQLite reads it: texts are compared as texts.
fn passes(row: &Row, f: &TicketFilter, cursor: Option<&TicketCursor>) -> bool {
    let is = |column: &str, want: &str| row.text_opt(column).ok().flatten() == Some(want);
    let at = |column: &str| text(row, column);
    f.sop.as_deref().is_none_or(|w| is("sop", w))
        && f.ticket_type
            .as_deref()
            .is_none_or(|w| is("ticket_type", w))
        && f.status.is_none_or(|w| is("status", w.as_sql_str()))
        && f.email.as_deref().is_none_or(|w| is("email", w))
        && f.agent_occurrence_id
            .as_deref()
            .is_none_or(|w| is("agent_occurrence_id", w))
        && f.automated
            .is_none_or(|w| row.int_opt("automated").ok().flatten() == Some(i64::from(w)))
        && f.deadline_before.is_none_or(|w| {
            row.text_opt("deadline")
                .ok()
                .flatten()
                .is_some_and(|d| d <= time_text(w).as_str())
        })
        && f.last_updated_after
            .is_none_or(|w| at("last_updated") >= time_text(w).as_str())
        && f.last_updated_before
            .is_none_or(|w| at("last_updated") <= time_text(w).as_str())
        && cursor.is_none_or(|c| {
            (at("last_updated"), at("ticket_id"))
                < (time_text(c.last_ts).as_str(), c.last_id.as_str())
        })
}

fn list_tickets(
    store: &CegStore,
    absence: &crate::store::ceg::lost::Absence,
    filter: &TicketFilter,
    cursor: Option<&TicketCursor>,
    limit: usize,
) -> Result<TicketListPage, ceg_store::Error> {
    let status = filter.status.map(TicketStatus::as_sql_str);
    let occurrence = filter.agent_occurrence_id.as_deref();
    let sop = filter.sop.as_deref();
    // the narrowest list that the filter names
    let prefix = if let Some(email) = &filter.email {
        Some(list(BY_EMAIL, &[email.as_bytes()]))
    } else if let (Some(o), Some(sop), Some(st)) = (occurrence, sop, status) {
        Some(list(
            BY_OCCURRENCE_SOP_STATUS,
            &[o.as_bytes(), sop.as_bytes(), st.as_bytes()],
        ))
    } else if let (Some(o), Some(sop)) = (occurrence, sop) {
        Some(list(BY_OCCURRENCE_SOP, &[o.as_bytes(), sop.as_bytes()]))
    } else if let Some(o) = occurrence {
        Some(list(BY_OCCURRENCE, &[o.as_bytes()]))
    } else if let Some(sop) = sop {
        Some(list(BY_SOP, &[sop.as_bytes()]))
    } else if let Some(st) = status {
        Some(list(BY_STATUS, &[st.as_bytes()]))
    } else if let Some(tt) = &filter.ticket_type {
        Some(list(BY_TYPE, &[tt.as_bytes()]))
    } else if filter.deadline_before.is_none() {
        Some(list(BY_TIME, &[]))
    } else {
        None
    };

    let mut found: Vec<Row> = vec![];
    let mut skipped = 0_u32;
    let Some(prefix) = prefix else {
        // only a deadline is asked: the tickets that are due, and no other, are read and then put in order
        let prefix = list(BY_DEADLINE, &[]);
        let bound = filter.deadline_before.map(|t| t.timestamp_micros());
        let serving = TICKETS.serving("list_tickets");
        serving.each_in(store, &prefix, &prefix, &mut |row| {
            let due = micros(row.text_opt("deadline").ok().flatten());
            if bound.is_some_and(|b| due > b) {
                return Ok(false);
            }
            if passes(&row, filter, cursor) {
                keep(&mut found, row, absence, &mut skipped);
            }
            Ok(true)
        })?;
        found.sort_by(|a, b| {
            (text(b, "last_updated"), text(b, "ticket_id"))
                .cmp(&(text(a, "last_updated"), text(a, "ticket_id")))
        });
        return Ok(page(
            found,
            limit,
            serving.passed_over() + skipped,
            !absence.sure(),
        ));
    };

    // the times bound where to begin and where to stop
    let newest = [
        filter.last_updated_before.map(|t| t.timestamp_micros()),
        cursor.map(|c| c.last_ts.timestamp_micros()),
    ]
    .into_iter()
    .flatten()
    .min();
    let oldest = filter.last_updated_after.map(|t| t.timestamp_micros());
    let from = newest.map_or_else(
        || prefix.clone(),
        |n| [&prefix[..], &later_first(n)].concat(),
    );
    let serving = TICKETS.serving("list_tickets");
    serving.each_group_in(store, &prefix, &from, &mut |mut group| {
        let first = micros(group[0].text_opt("last_updated").ok().flatten());
        if oldest.is_some_and(|o| first < o) {
            return Ok(false);
        }
        group.sort_by(|a, b| text(b, "ticket_id").cmp(text(a, "ticket_id")));
        for row in group.into_iter().filter(|r| passes(r, filter, cursor)) {
            keep(&mut found, row, absence, &mut skipped);
        }
        Ok(found.len() < limit)
    })?;
    Ok(page(
        found,
        limit,
        serving.passed_over() + skipped,
        !absence.sure(),
    ))
}

/// A row that reads goes on the list. One that does not is served without, and counted; it does not count towards the limit.
fn keep(
    found: &mut Vec<Row>,
    row: Row,
    absence: &crate::store::ceg::lost::Absence,
    skipped: &mut u32,
) {
    if to_ticket(&row).is_ok() {
        found.push(row);
    } else {
        absence.left_out("list_tickets");
        *skipped += 1;
    }
}

fn page(rows: Vec<Row>, limit: usize, left_out: u32, may_lack: bool) -> TicketListPage {
    let mut items: Vec<Ticket> = rows.iter().filter_map(|r| to_ticket(r).ok()).collect();
    items.truncate(limit);
    let next_cursor = (items.len() == limit)
        .then(|| {
            items
                .last()
                .map(|l| TicketCursor::from_trailing(l.last_updated, l.ticket_id.clone()))
        })
        .flatten();
    TicketListPage {
        items,
        next_cursor,
        left_out,
        may_lack,
    }
}
