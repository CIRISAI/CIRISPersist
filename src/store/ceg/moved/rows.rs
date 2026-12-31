//! The tables of: under which rows a blob came, trust edges carried over an upgrade, proven voices (`super`; `design/ceg-store/step4/FACTS.md`).
//!
//! The receipts that were merged into a statement are no table: the mover puts them with the statement (`super::super::copy`).
use super::super::held::proof_key;
use super::super::rule::number_of;
use super::super::spaces::{BLOBS_RECEIVED, ROOT_EDGES, VOICE_PROOF};
use crate::store::moving::facts::{column, id, Fact, Table, PLAIN};

pub(super) const TABLES: &[Table] = &[
    Table {
        name: "local_blob_received",
        select: "SELECT sha256, row_id FROM local_blob_received ORDER BY sha256, row_id",
        key: &["sha256", "row_id"],
        facts: |line, _| {
            Ok(vec![Fact {
                space: BLOBS_RECEIVED,
                key: [id(line, "sha256")?, id(line, "row_id")?].concat(),
                value: vec![],
            }])
        },
        ..PLAIN
    },
    Table {
        name: "local_root_edges_carried",
        select: "SELECT edge_row_id FROM local_root_edges_carried ORDER BY edge_row_id",
        key: &["edge_row_id"],
        facts: |line, _| {
            Ok(vec![Fact {
                space: ROOT_EDGES,
                key: id(line, "edge_row_id")?.to_vec(),
                value: vec![],
            }])
        },
        ..PLAIN
    },
    // By their rules, whatever those are: whoever asks names the rules of today, and a proof of others is never given
    Table {
        name: "local_voice_proofs",
        select: "SELECT statement_id, rules FROM local_voice_proofs ORDER BY statement_id",
        key: &["statement_id"],
        facts: |line, _| {
            let rules: String = column(line, "rules")?;
            Ok(vec![Fact {
                space: VOICE_PROOF,
                key: proof_key(number_of(&[&rules]), &id(line, "statement_id")?),
                value: vec![],
            }])
        },
        ..PLAIN
    },
];

/// Columns that no fact has: the table, the column, the reason.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[];

#[cfg(test)]
pub(super) mod tests;
