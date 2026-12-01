//! The pinned tables as the crate's values: the vendored
//! `governance_policy.json`, the acts table and the family model decoded
//! and handed to `tables::law_from_tables` and `window::spec_from_policy`
//! (`ADOPTING.md`, "A window's table from its policy row"). Persist writes
//! no table of its own. Lane WINDOW.

use super::k5::seat::SeatLaw;
use super::k5::tables::{law_from_tables, ActsRow, LawRefusal, ProtocolRow};
use super::k5::window::{
    spec_from_policy, Active, Cell, Comparison, CountedCells, PolicyRefusal, PolicyRow,
    PolicyTable, RuleCell, Stated, WindowSpec, Words,
};
use serde_json::Value as J;
use std::collections::BTreeMap;

/// A table that cannot be decoded as the crate's rows: the row (a family, a
/// protocol kind, an acts line) and the cell. Nothing is defaulted; a cell the
/// file does not carry stops the decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableError {
    /// The row: a family, a protocol kind, or `line N`.
    pub row: String,
    /// The cell, as the file names it.
    pub cell: String,
    /// What is wrong with it.
    pub why: String,
}

fn err<T>(row: &str, cell: &str, why: &str) -> Result<T, TableError> {
    Err(TableError {
        row: row.into(),
        cell: cell.into(),
        why: why.into(),
    })
}

fn field<'a>(row: &str, j: &'a J, cell: &str) -> Result<&'a J, TableError> {
    match j.get(cell) {
        Some(v) => Ok(v),
        None => err(row, cell, "absent"),
    }
}

fn string(row: &str, j: &J, cell: &str) -> Result<String, TableError> {
    match field(row, j, cell)?.as_str() {
        Some(s) => Ok(s.into()),
        None => err(row, cell, "not a string"),
    }
}

fn uint(row: &str, j: &J, cell: &str) -> Result<u64, TableError> {
    match field(row, j, cell)?.as_u64() {
        Some(n) => Ok(n),
        None => err(row, cell, "not an unsigned integer"),
    }
}

fn boolean(row: &str, j: &J, cell: &str) -> Result<bool, TableError> {
    match field(row, j, cell)?.as_bool() {
        Some(b) => Ok(b),
        None => err(row, cell, "not a boolean"),
    }
}

/// An optional number: absent or `null` is `None`; anything else must be one.
fn opt_uint(row: &str, j: &J, cell: &str) -> Result<Option<u64>, TableError> {
    match j.get(cell) {
        None | Some(J::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) => Ok(Some(n)),
            None => err(row, cell, "not an unsigned integer"),
        },
    }
}

fn strings(row: &str, j: &J, cell: &str) -> Result<Vec<String>, TableError> {
    let Some(a) = field(row, j, cell)?.as_array() else {
        return err(row, cell, "not a list");
    };
    a.iter()
        .map(|x| match x.as_str() {
            Some(s) => Ok(s.to_string()),
            None => err(row, cell, "a list member is not a string"),
        })
        .collect()
}

fn rule(row: &str, cell: &str, j: &J) -> Result<RuleCell, TableError> {
    let c = field(row, j, cell)?;
    let roles = match c.get("roles") {
        None | Some(J::Null) => Vec::new(),
        Some(_) => strings(row, c, "roles")?,
    };
    Ok(RuleCell {
        kind: string(row, c, "kind")?,
        num: opt_uint(row, c, "num")?,
        den: opt_uint(row, c, "den")?,
        count: opt_uint(row, c, "count")?,
        roles,
        choices: opt_uint(row, c, "choices")?,
    })
}

fn cell(row: &str, name: &str, j: &J) -> Result<Cell, TableError> {
    let c = field(row, j, name)?;
    let cc_ref = match c.get("cc_ref") {
        None | Some(J::Null) => None,
        Some(v) => match v.as_str() {
            Some(s) => Some(s.to_string()),
            None => return err(row, name, "cc_ref is not a string"),
        },
    };
    Ok(Cell {
        value: string(row, c, "value")?,
        cc_ref,
    })
}

fn stated(row: &str, name: &str, j: &J) -> Result<Stated, TableError> {
    match field(row, j, name)? {
        J::Null => Ok(Stated::Null),
        J::String(s) => Ok(Stated::Text(s.clone())),
        o @ J::Object(_) => Ok(Stated::Fraction(uint(row, o, "num")?, uint(row, o, "den")?)),
        _ => err(row, name, "not null, a string or a fraction"),
    }
}

fn words(row: &str, name: &str, j: &J) -> Result<Words, TableError> {
    match field(row, j, name)? {
        J::Array(_) => Ok(Words::Listed(strings(row, j, name)?)),
        J::String(s) => Ok(Words::Word(s.clone())),
        _ => err(row, name, "not a list or a word"),
    }
}

fn policy_row(j: &J) -> Result<PolicyRow, TableError> {
    let fam = string("?", j, "family")?;
    let r = fam.as_str();
    let c = field(r, j, "counted")?;
    let cmp = field(r, j, "comparison")?;
    Ok(PolicyRow {
        family: fam.clone(),
        cc_ref: string(r, j, "cc_ref")?,
        kind: string(r, j, "kind")?,
        standing_set: string(r, j, "standing_set")?,
        base: string(r, j, "base")?,
        enact: stated(r, "enact", j)?,
        cancel: stated(r, "cancel", j)?,
        floor: stated(r, "floor", j)?,
        enact_rule: rule(r, "enact_rule", j)?,
        cancel_rule: rule(r, "cancel_rule", j)?,
        floor_rule: rule(r, "floor_rule", j)?,
        counted: CountedCells {
            count_set: cell(r, "count_set", c)?,
            voice: cell(r, "voice", c)?,
            counted_at: cell(r, "counted_at", c)?,
            voices: cell(r, "voices", c)?,
            target_silent: cell(r, "target_silent", c)?,
            changes_set: cell(r, "changes_set", c)?,
            target_voice: cell(r, "target_voice", c)?,
        },
        cancel_over: string(r, j, "cancel_over")?,
        at_window: string(r, j, "at_window")?,
        concluder: string(r, j, "concluder")?,
        opener: string(r, j, "opener")?,
        opener_says: string(r, j, "opener_says")?,
        outcome_words: words(r, "outcome_words", j)?,
        answer_words: words(r, "answer_words", j)?,
        default_at_close: string(r, j, "default_at_close")?,
        landed_means: string(r, j, "landed_means")?,
        refused_means: string(r, j, "refused_means")?,
        comparison: Comparison {
            enact: string(r, cmp, "enact")?,
            cancel: string(r, cmp, "cancel")?,
            floor: string(r, cmp, "floor")?,
        },
        stated_census: opt_uint(r, j, "stated_census")?,
        window_secs: uint(r, j, "window_secs")?,
        window_class: string(r, j, "window_class")?,
        irreversible: boolean(r, j, "irreversible")?,
        reverse_path: boolean(r, j, "reverse_path")?,
        corridor: string(r, j, "corridor")?,
        model: strings(r, j, "model")?,
        status: string(r, j, "status")?,
        note: string(r, j, "note")?,
    })
}

fn parse(json: &str) -> Result<J, TableError> {
    serde_json::from_str(json).map_err(|e| TableError {
        row: "-".into(),
        cell: "-".into(),
        why: e.to_string(),
    })
}

/// The `families` of `governance_policy.json`, each decoded into the crate's
/// [`PolicyRow`] unchanged. A cell the file does not carry is a
/// [`TableError`]; no cell is defaulted.
pub fn policy_rows(json: &str) -> Result<Vec<PolicyRow>, TableError> {
    let j = parse(json)?;
    let Some(fams) = field("-", &j, "families")?.as_array() else {
        return err("-", "families", "not a list");
    };
    fams.iter().map(policy_row).collect()
}

fn count_map(j: &J, name: &str) -> Result<BTreeMap<String, u64>, TableError> {
    let Some(m) = field("-", j, name)?.as_object() else {
        return err("-", name, "not an object");
    };
    m.iter()
        .map(|(k, v)| match v.as_u64() {
            Some(n) => Ok((k.clone(), n)),
            None => err(k, name, "not an unsigned integer"),
        })
        .collect()
}

/// The table's `min_count` and `window_classes`.
pub fn policy_table(json: &str) -> Result<PolicyTable, TableError> {
    let j = parse(json)?;
    Ok(PolicyTable {
        min_count: count_map(&j, "min_count")?,
        window_classes: count_map(&j, "window_classes")?,
    })
}

/// `protocols.kinds` of `governance_policy.json`: each `kind` and `rule`.
pub fn protocol_rows(json: &str) -> Result<Vec<ProtocolRow>, TableError> {
    let j = parse(json)?;
    let p = field("-", &j, "protocols")?;
    let Some(kinds) = field("protocols", p, "kinds")?.as_array() else {
        return err("protocols", "kinds", "not a list");
    };
    kinds
        .iter()
        .map(|k| {
            let kind = string("protocols", k, "kind")?;
            let rule = string(&kind, k, "rule")?;
            Ok(ProtocolRow { kind, rule })
        })
        .collect()
}

/// The six columns of the acts table (`governance_policy_acts.tsv`), by the
/// header's own names; extra columns are read for nothing. Leading blank and
/// `#` lines (the file's own notes) are skipped; the first line after them is
/// the header and all six names must be in it. A later blank line is skipped;
/// any other short line is a [`TableError`].
pub fn acts_rows(tsv: &str) -> Result<Vec<ActsRow>, TableError> {
    // The file opens with `#` note lines and then its header; none follow.
    let mut lines = tsv
        .lines()
        .enumerate()
        .skip_while(|(_, l)| l.trim().is_empty() || l.starts_with('#'));
    let Some((_, head)) = lines.next() else {
        return err("line 1", "header", "absent");
    };
    let names: Vec<&str> = head.split('\t').collect();
    let at = |n: &str| match names.iter().position(|c| *c == n) {
        Some(i) => Ok(i),
        None => err("line 1", n, "no such column"),
    };
    let cols = [
        at("act")?,
        at("scope")?,
        at("community_kind")?,
        at("policy")?,
        at("choice")?,
        at("cc_ref")?,
    ];
    let mut out = Vec::new();
    for (n, line) in lines.filter(|(_, l)| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        let row = format!("line {}", n + 1);
        if f.len() < names.len() {
            return err(&row, "-", "fewer cells than the header");
        }
        let g = |i: usize| f[cols[i]].to_string();
        out.push(ActsRow {
            act: g(0),
            scope: g(1),
            community_kind: g(2),
            policy: g(3),
            choice: g(4),
            cc_ref: g(5),
        });
    }
    Ok(out)
}

/// The seat law's table cells: `k5::tables::law_from_tables`, its result and
/// refusals returned unchanged.
pub fn law_cells(
    acts: &[ActsRow],
    families: &[PolicyRow],
    protocols: &[ProtocolRow],
) -> Result<SeatLaw, Vec<LawRefusal>> {
    law_from_tables(acts, families, protocols)
}

/// Ticks per second of persist's instant type (milliseconds).
const MS_PER_SEC: i64 = 1000;

/// Why [`window_spec`] gave no table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecError {
    /// The crate's refusals, unchanged (a length that overflows `u64` or the
    /// instant type is one of them: `window_secs` `Unknown`).
    Policy(Vec<PolicyRefusal>),
}

/// A window's table from its policy row: `k5::window::spec_from_policy`, the
/// spec or the crate's refusals returned unchanged.
///
/// The crate scales the window's length itself (`secs` is `window_secs *
/// ticks_per_second`); this wrapper is the one place a spec is built and only
/// passes persist's ticks per second ([`MS_PER_SEC`]: persist's instants are
/// milliseconds). No other code in persist may construct or modify a spec.
pub fn window_spec(
    row: &PolicyRow,
    table: &PolicyTable,
    active: Option<Active>,
    seat: Option<&str>,
) -> Result<WindowSpec<super::Ms>, SpecError> {
    spec_from_policy::<super::Ms>(row, table, active, seat, MS_PER_SEC.unsigned_abs())
        .map_err(SpecError::Policy)
}

// ---------------------------------------------------------------------------
// The seat law
// ---------------------------------------------------------------------------

/// Why [`seat_law`] gave no law.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatLawError {
    /// The policy file or the acts table could not be decoded.
    Table(TableError),
    /// The crate's refusals from `tables::law_from_tables`, unchanged.
    Law(Vec<LawRefusal>),
}

/// The seat law: the vendored policy file and acts table decoded and handed
/// to the crate's `tables::law_from_tables`, which fills ALL eleven cells (the
/// eight text cells included). Persist authors no cell of it.
///
/// `policy_json` is `governance_policy.json`; `acts_tsv` is
/// `governance_policy_acts.tsv`.
///
/// # Errors
/// [`SeatLawError`]: a table that does not decode, or the crate's refusals.
pub fn seat_law(policy_json: &str, acts_tsv: &str) -> Result<SeatLaw, SeatLawError> {
    let families = policy_rows(policy_json).map_err(SeatLawError::Table)?;
    let protocols = protocol_rows(policy_json).map_err(SeatLawError::Table)?;
    let acts = acts_rows(acts_tsv).map_err(SeatLawError::Table)?;
    law_cells(&acts, &families, &protocols).map_err(SeatLawError::Law)
}
