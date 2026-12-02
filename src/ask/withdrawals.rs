//! v62.0.3 (CC 2.4.1.1, ruling C16) — **is a row withdrawn?** The Kernel's
//! answer (`copy::withdrawn_by`, `withdraws::admits` per withdrawal) over
//! the row and every held `withdraws` / `recants` naming it as its target,
//! with the parties persist can read at v62. Every admitted withdrawal
//! erases (C16: there is no erasure-only subset); the crate decides which
//! withdrawal is admitted, persist only presents.
//!
//! Presented:
//! - **rule 1** (`same_author`): the two keys are keys of one identity: the
//!   `iss` each statement speaks for (a statement's key is a key of its
//!   `iss`, CC 2.6.1.7 step 8), or the same key. Matched by identity, not by
//!   key. A withdrawal's `iss` counts only where Verify proves its key of it
//!   ([`crate::ask::admit::recheck`] Kept, or held for nothing about its
//!   key): an unproven claim to an identity is read as its bare key.
//! - **rule 2** (`subjects`, `same_person`, `not_affiliation`): the keys the
//!   target names in `subject_key_ids`; a key and a key of the same person
//!   (the seat lane's `person_of_key`, or a key whose statements are under
//!   that identity); a signer whose own key record types it `user` or
//!   `agent` (a person's or a keyed agent's key) is not an affiliation's.
//! - **rule 5** (`agent`, `head`, `owner_at_head`): the target's signer is
//!   an `agent` key by its own record; the withdrawal's `refs.head`; the
//!   agent's live owner and binding rows AT that head
//!   ([`crate::ask::seats::live_binding_at_head`], the crate's
//!   `seat::live_binding_at` over the head's own past), passed through.
//! - **the past** (`Past::in_past`): each row's held causal past
//!   (`rows::past_of`); a past that is not complete waits on its least
//!   missing row.
//!
//! - **the kept list** (`kept`, CC 2.4.1.1, C24): the family model's
//!   `subject_may_withdraw` cell of the target's family, false on the kept
//!   list. It binds rules 2 to 4 only: a kept-list row is still withdrawn by
//!   its signer (rule 1) and the signer's owner (rule 5). A cell this reader
//!   cannot answer (open, or a selector form it does not know) reads as kept:
//!   fail closed for the named parties.
//!
//! NOT presented (no v62 read yet; such a withdrawal admits nothing here):
//! rule 0's quorum and the target's `additional_scrubs` (rule 0 never reaches
//! a file row); rule 3's proxy chain (`proxy_live`, `competing`) and rule 4's
//! delegate (`delegate_live`, `owner_recovery`), which wait on the
//! Constitution tabling the delegation row. `accountability_record` (which
//! stops rule 5 for a signer's own record) has no slot in the Kernel's
//! `Parties` at 0.6.6.

use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::copy::{self, Gone};
use crate::present::k5::withdraws::{Parties, WithdrawRow};
use crate::present::k5::Wait;
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What `copy::withdrawn_by` answers for one row.
pub type Withdrawn = Result<Option<Gone<Id>>, Wait<Id>>;

/// The most rows one past is read over.
const PAST_LIMIT: usize = 4096;

/// A row as `withdraws::WithdrawRow` reads it.
#[derive(Clone, Debug)]
struct WRow {
    id: Id,
    signer: Key,
    subjects: Vec<Key>,
    head: Option<Id>,
    agent: bool,
}

impl WithdrawRow for WRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn subjects(&self) -> &[Key] {
        &self.subjects
    }
    fn agent(&self) -> bool {
        self.agent
    }
    fn head(&self) -> Option<&Id> {
        self.head.as_ref()
    }
}

/// The `iss` the row's presenting statement was admitted under.
fn iss_of(r: &PRow) -> Option<String> {
    r.voices.first().map(|v| v.iss.clone())
}

/// The held `withdraws` / `recants` rows naming `id` as their target.
///
/// # Errors
/// A read failure.
pub async fn withdrawals_naming<D>(dir: &D, id: &RowId) -> Result<Vec<PRow>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut ws = Vec::new();
    let named = dir
        .edition2_rows_naming(id, "target")
        .await
        .map_err(|e| rows::Error::Directory(Box::new(e)))?;
    for w in named {
        if let Loaded::Row(r) = rows::load_row(dir, &w).await? {
            if matches!(r.row_type.as_str(), "withdraws" | "recants") {
                ws.push(*r);
            }
        }
    }
    Ok(ws)
}

/// The Kernel's answer for the held row `target` over the held withdrawals
/// naming it.
///
/// # Errors
/// A read failure.
pub async fn withdrawn_held<D>(dir: &D, target: &PRow) -> Result<Withdrawn, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let ws = withdrawals_naming(dir, &target.id).await?;
    withdrawn_over(dir, target, &ws).await
}

/// The Kernel's answer for `target` (held or only offered) over `ws`, with
/// every party persist can read (see the module).
///
/// # Errors
/// A read failure.
pub async fn withdrawn_over<D>(
    dir: &D,
    target: &PRow,
    ws: &[PRow],
) -> Result<Withdrawn, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    if ws.is_empty() {
        return Ok(Ok(None));
    }
    // The identity each signing key spoke for. The target's is its own
    // statement's; a WITHDRAWAL's counts only where Verify proves its key a
    // key of its `iss` over the held key records and concluded occurrences
    // (the door's recheck): an unproven `iss` is no one's identity, and its
    // withdrawal is read as its bare key's.
    let mut iss: BTreeMap<Key, String> = BTreeMap::new();
    if let Some(i) = iss_of(target) {
        iss.insert(target.signer.clone(), i);
    }
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    let concluded = crate::ask::concluded::SeatsConcluded::new(dir.as_dyn_directory());
    for w in ws {
        let Some(v) = w.voices.first() else { continue };
        let proven = matches!(
            // Boxed: the door's re-offer check reads this, and this reads the
            // door (a bounded recursion: a withdrawal is no file row).
            Box::pin(crate::ask::admit::recheck(
                dir,
                &v.statement_id,
                &concluded,
                now_ms
            ))
            .await,
            Ok(crate::ask::admit::Admitted::Kept { .. })
                | Ok(crate::ask::admit::Admitted::Held {
                    key_not_yet_of_iss: None,
                    waits_on_key: None,
                    ..
                })
        );
        if proven {
            iss.entry(w.signer.clone()).or_insert_with(|| v.iss.clone());
        }
    }
    let subjects: Vec<Key> = target
        .payload
        .as_ref()
        .and_then(|p| p.get_text("subject_key_ids"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    // Persons of the subjects and the withdrawals' signers (rule 2).
    let mut person: BTreeMap<Key, Option<Key>> = BTreeMap::new();
    for k in subjects.iter().chain(ws.iter().map(|w| &w.signer)) {
        if !person.contains_key(k) {
            let p = crate::ask::seats::person_of_key(dir, k)
                .await
                .ok()
                .flatten();
            person.insert(k.clone(), p);
        }
    }
    // A signer whose own key record types it a person's or an agent's.
    let mut not_affiliation: BTreeMap<Key, bool> = BTreeMap::new();
    for w in ws {
        let id = iss_of(w).unwrap_or_else(|| w.signer.clone());
        let types = crate::ask::admit::identity_types_of(dir, &id)
            .await
            .map_err(|e| rows::Error::Directory(Box::new(e)))?;
        not_affiliation.insert(
            w.signer.clone(),
            types.is_some_and(|t| t.iter().any(|x| x == "user" || x == "agent")),
        );
    }
    // Rule 5: is the target's signer an agent key, and its owner reading.
    let target_identity = iss_of(target).unwrap_or_else(|| target.signer.clone());
    let agent = crate::ask::admit::identity_types_of(dir, &target_identity)
        .await
        .map_err(|e| rows::Error::Directory(Box::new(e)))?
        .is_some_and(|t| t.iter().any(|x| x == "agent"));
    // Rule 5: the agent's live owner at each withdrawal's head, read over the
    // head's own past (Kernel K22: `seat::live_binding_at`), passed through.
    let mut at_head: BTreeMap<Id, Option<(Key, BTreeSet<Id>)>> = BTreeMap::new();
    if agent {
        for w in ws {
            if let Some(h) = w.refs.iter().find(|n| n.role == "head").map(|n| n.row) {
                if let std::collections::btree_map::Entry::Vacant(e) = at_head.entry(h) {
                    let read = crate::ask::seats::live_binding_at_head(dir, &h, &target.signer)
                        .await
                        .ok()
                        .flatten();
                    e.insert(read);
                }
            }
        }
    }
    // The pasts the rules read: the target's and each withdrawal's.
    let mut pasts: BTreeMap<Id, rows::Past> = BTreeMap::new();
    for r in std::iter::once(target).chain(ws.iter()) {
        match rows::past_of(dir, &r.id, PAST_LIMIT).await {
            Ok(p) => {
                pasts.insert(r.id, p);
            }
            Err(rows::Error::PastLimit { .. }) => {}
            Err(e) => return Err(e),
        }
    }

    let w_target = WRow {
        id: target.id,
        signer: target.signer.clone(),
        subjects,
        head: None,
        agent,
    };
    let w_rows: Vec<WRow> = ws
        .iter()
        .map(|w| WRow {
            id: w.id,
            signer: w.signer.clone(),
            subjects: Vec::new(),
            head: w.refs.iter().find(|n| n.role == "head").map(|n| n.row),
            agent: false,
        })
        .collect();

    let same_author = |a: &Key, b: &Key| {
        a == b || matches!((iss.get(a), iss.get(b)), (Some(x), Some(y)) if x == y)
    };
    let same_person = |n: &Key, s: &Key| {
        n == s
            || iss.get(s).is_some_and(|i| i == n)
            || matches!(
                (person.get(n).cloned().flatten(), person.get(s).cloned().flatten()),
                (Some(x), Some(y)) if x == y
            )
    };
    let not_aff = |s: &Key| not_affiliation.get(s).copied().unwrap_or(false);
    let no_row = |_: &Key, _: &Key| -> Option<Id> { None };
    let no = |_: &Key| false;
    let on_kept_list = kept(target);
    let not_kept = |i: &Id| *i == target.id && on_kept_list;
    let owner_at_head = |head: &Id, a: &Key| -> Option<(Key, BTreeSet<Id>)> {
        if *a != target.signer {
            return None;
        }
        at_head.get(head).cloned().flatten()
    };
    let parties = Parties {
        not_affiliation: &not_aff,
        same_person: &same_person,
        same_author: &same_author,
        proxy_live: &no_row,
        delegate_live: &no_row,
        owner_recovery: &no_row,
        owner_at_head: &owner_at_head,
        competing: &no,
        kept: &not_kept,
    };
    let past = |a: &Id, b: &Id| -> Result<bool, Id> {
        let Some(p) = pasts.get(b) else {
            return Ok(false);
        };
        if a == b || p.rows.contains_key(a) || p.objects.contains(a) {
            return Ok(true);
        }
        match p.lacks.iter().next() {
            Some(x) => Err(*x),
            None => Ok(false),
        }
    };
    Ok(copy::withdrawn_by(
        &w_target,
        w_rows.iter(),
        &past,
        &parties,
    ))
}

/// The family model's `subject_may_withdraw` cell, by family pattern.
fn subject_cells() -> &'static BTreeMap<String, serde_json::Value> {
    static CELLS: std::sync::OnceLock<BTreeMap<String, serde_json::Value>> =
        std::sync::OnceLock::new();
    CELLS.get_or_init(|| {
        let doc: serde_json::Value =
            serde_json::from_str(crate::federation::namespace::family_table::FAMILY_MODEL_JSON)
                .unwrap_or_default();
        doc["rows"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        let fam = r["family"].as_str()?.to_owned();
                        let c = &r["subject_may_withdraw"];
                        Some((fam, c.get("value").unwrap_or(c).clone()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// Is `row` on the kept list (its family's `subject_may_withdraw` is false
/// for it)? An unknown family, an open cell or a selector this reader does
/// not know reads as kept.
fn kept(row: &PRow) -> bool {
    let pattern = crate::present::audience::registry_pattern(&row.family);
    let Some(cell) = subject_cells().get(&pattern) else {
        return true;
    };
    let may = match cell {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Object(m) => {
            let dimension = row
                .payload
                .as_ref()
                .and_then(|p| p.get_text("dimension"))
                .and_then(Value::as_text);
            let picked = m.iter().find(|(sel, _)| {
                selector_holds(sel, &pattern, dimension, row.author.is_none()) == Some(true)
            });
            let unknown = m.keys().any(|sel| {
                selector_holds(sel, &pattern, dimension, row.author.is_none()).is_none()
            });
            match (picked, unknown) {
                (Some((_, v)), false) => v.as_bool(),
                (None, false) => m.get("*").and_then(serde_json::Value::as_bool),
                _ => None,
            }
        }
        _ => None,
    };
    may != Some(true)
}

/// Whether the selector `sel` holds for a row of `pattern`; `None` for a
/// form this reader does not know. `*` is the default and is not matched
/// here.
fn selector_holds(
    sel: &str,
    pattern: &str,
    dimension: Option<&str>,
    counted: bool,
) -> Option<bool> {
    if sel == "*" {
        return Some(false);
    }
    if sel == "act=group" {
        return Some(counted);
    }
    if sel == "act=own" {
        return Some(!counted);
    }
    let leaves = sel.strip_prefix("leaf=")?;
    let literal = pattern
        .split(':')
        .take_while(|s| !(s.starts_with('{') || *s == "*"))
        .count();
    let rest: Vec<&str> = dimension
        .map(|d| d.split(':').skip(literal).collect())
        .unwrap_or_default();
    Some(leaves.split('|').any(|alt| {
        let fixed: Vec<&str> = alt.split(':').take_while(|s| !s.starts_with('{')).collect();
        !fixed.is_empty() && rest.len() >= fixed.len() && rest[..fixed.len()] == fixed[..]
    }))
}
