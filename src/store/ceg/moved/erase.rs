//! The tables of purges, tombstones and stubs (`super`; `design/ceg-store/step4/FACTS-ERASE.md`).
//!
//! **What is not written:** that the host asked for the end of a purge ("asked"). SQLite has no record of it, and nobody may guess it: with it a sweep deletes.
use rusqlite::Row;

use super::super::erase::{record_of, Kept, Stub, CUT, LAST};
use super::super::spaces::{PURGE_NOTICES, PURGE_ORDER, ROW_STUBS, TOMBSTONED, TOMBSTONES};
use crate::federation::steward_purge::{PurgeExecution, PurgeTombstone};
use crate::store::moving::facts::{
    column, count, id_in_hex, instant, instant_or_none, json, yes_or_no, Fact, Given, NotRead,
    Table, PLAIN,
};

pub(super) const TABLES: &[Table] = &[
    Table {
        name: "purge_executions",
        // "of bytes": a tombstone of this notice names bytes
        select: "SELECT *, EXISTS (SELECT 1 FROM purge_tombstones t WHERE t.notice_id = e.notice_id AND t.plane = 'blob') AS of_bytes \
                 FROM purge_executions e ORDER BY notice_id",
        key: &["notice_id"],
        facts: of_a_header,
        ..PLAIN
    },
    // Once, behind all headers: with each line it would be written over by the next. It keeps the next header behind all others also when the clock went back. Of the
    // headers whose time reads: one that does not is told by itself
    Table {
        name: "purge_executions",
        select: "SELECT admitted_at FROM purge_executions WHERE reads_as_a_time(admitted_at) = 2 ORDER BY admitted_at DESC LIMIT 1",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: PURGE_NOTICES,
                key: LAST.to_vec(),
                value: json(&instant(line, "admitted_at")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "purge_tombstones",
        // SQLite gives two with one ordinal in the order in which they came
        select: "SELECT *, row_number() OVER (PARTITION BY notice_id ORDER BY rowid) - 1 AS nth FROM purge_tombstones ORDER BY notice_id, rowid",
        // not `record_ref`, which can be a name that somebody gave
        key: &["notice_id", "nth"],
        facts: of_a_tombstone,
        ..PLAIN
    },
    Table {
        name: "purge_row_stubs",
        select: "SELECT * FROM purge_row_stubs ORDER BY row_id",
        key: &["row_id"],
        facts: |line, _| {
            let stub = Stub {
                notice_id: column(line, "notice_id")?,
                stub: column(line, "stub")?,
            };
            Ok(vec![Fact {
                space: ROW_STUBS,
                key: id_in_hex(line, "row_id")?.to_vec(),
                value: json(&stub),
            }])
        },
        ..PLAIN
    },
];

/// Columns that no fact has: the table, the column, the reason.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[];

fn of_a_header(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let notice = id_in_hex(line, "notice_id")?;
    let header = PurgeExecution {
        notice_id: hex::encode(notice),
        selection_digest: column(line, "selection_digest")?,
        claimant_key_id: column(line, "claimant_key_id")?,
        legal_basis: column(line, "legal_basis")?,
        record_count: count(line, "record_count")?,
        notice_jcs: column(line, "notice_jcs")?,
        cosignatures_json: column(line, "cosignatures_json")?,
        executed_by: column(line, "executed_by")?,
        origin: column(line, "origin")?,
        executed_at: instant(line, "executed_at")?,
        admitted_at: instant(line, "admitted_at")?,
        // "open" only where there is none: an open purge can be ended, and that deletes
        finalized_at: instant_or_none(line, "finalized_at")?,
    };
    let place = u64::try_from(header.admitted_at.timestamp_micros());
    let place = place.map_err(|_| NotRead("admitted_at"))?.to_be_bytes();
    let ends_a_withdrawal = header.finalized_at.is_some()
        && header.legal_basis == crate::federation::steward_purge::WITHDRAWAL_DESCENT_BASIS
        && yes_or_no(line, "of_bytes")?;
    let mut facts = vec![
        Fact {
            space: PURGE_NOTICES,
            key: notice.to_vec(),
            value: json(&header),
        },
        Fact {
            space: PURGE_ORDER,
            key: [&place[..], &notice].concat(),
            value: vec![],
        },
    ];
    // the host is told that bytes of it can lie there still, until a sweep has looked. Of no other basis: only a withdrawal is ever settled
    if ends_a_withdrawal {
        facts.push(Fact {
            space: PURGE_NOTICES,
            key: [CUT, &notice].concat(),
            value: vec![],
        });
    }
    Ok(facts)
}

fn of_a_tombstone(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let notice = id_in_hex(line, "notice_id")?;
    let (plane, name): (String, String) = (column(line, "plane")?, column(line, "record_ref")?);
    let record = record_of(&plane, &name);
    let plane = serde_json::from_value(plane.into()).map_err(|_| NotRead("plane"))?;
    let kept = Kept {
        nth: count(line, "nth")?,
        tombstone: PurgeTombstone {
            notice_id: hex::encode(notice),
            ordinal: count(line, "ordinal")?,
            plane,
            record_ref: name,
            derived_from: column(line, "derived_from")?,
        },
    };
    Ok(vec![
        Fact {
            space: TOMBSTONES,
            key: [&notice[..], &record].concat(),
            value: json(&kept),
        },
        Fact {
            space: TOMBSTONED,
            key: [&record[..], &notice].concat(),
            value: vec![],
        },
    ])
}

#[cfg(test)]
pub(super) mod tests;
