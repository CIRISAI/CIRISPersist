//! Held rows for the unit tests of S and the table, made as the loader makes
//! them: `PRow::from_voices` over proven statements, with real identity
//! references, so the readings of `Held::of`, `seats_of` and `kind_of` run.

use super::{Key, PRow, RowId};
use crate::federation::edition2::door::AdmittedRow;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;
use ciris_verify_core::namespace_match::family_id;

/// The identity reference of key `n`.
pub(super) fn key(n: u8) -> Key {
    identity_ref(&[n; 32])
}

pub(super) fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

pub(super) fn map(m: Vec<(&str, Value)>) -> Value {
    Value::Map(m.into_iter().map(|(k, v)| (text(k), v)).collect())
}

/// One verified statement: its id, the key that signed it and its `iss`.
pub(super) struct V {
    pub stmt: u8,
    pub kid: u8,
    pub iss: u8,
}

pub(super) fn v(stmt: u8, kid: u8, iss: u8) -> V {
    V { stmt, kid, iss }
}

/// The proven statements of a row of family `prefix`, about `sub`, with
/// `author` where it has one.
pub(super) fn admitted(
    id: u8,
    prefix: &str,
    sub: u8,
    author: Option<u8>,
    payload: Value,
    voices: &[V],
) -> Vec<AdmittedRow> {
    voices
        .iter()
        .map(|x| AdmittedRow {
            row_id: RowId([id; 32]),
            statement_id: [x.stmt; 32],
            kid: [x.kid; 32],
            iss: key(x.iss),
            sub: key(sub),
            row_type: "row".to_owned(),
            family: family_id(prefix),
            author: author.map(key),
            asserted_at_ms: 1_000,
            payload: payload.clone(),
            names: Vec::new(),
            role: None,
            bytes: Vec::new(),
        })
        .collect()
}

/// A row, presented as the loader presents it.
pub(super) fn row(
    id: u8,
    prefix: &str,
    sub: u8,
    author: Option<u8>,
    payload: Value,
    voices: &[V],
) -> PRow {
    let vs = admitted(id, prefix, sub, author, payload, voices);
    PRow::from_voices(&vs, &vec![None; vs.len()]).expect("a presentable row")
}
