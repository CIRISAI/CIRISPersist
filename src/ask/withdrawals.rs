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
//!   agent's one live owner and its live binding rows (the seat lane's owner
//!   reading).
//! - **the past** (`Past::in_past`): each row's held causal past
//!   (`rows::past_of`); a past that is not complete waits on its least
//!   missing row.
//!
//! NOT presented (no v62 read yet; such a withdrawal admits nothing here):
//! rule 0's quorum and the target's `additional_scrubs`; rule 3's proxy
//! chain (`proxy_live`, `competing`); rule 4's delegate (`delegate_live`,
//! `owner_recovery`); the kept list (`kept`). Rule 5's owner is read as the
//! seat lane reads it now, not at the withdrawal's head.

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
    let owner: Option<(Key, BTreeSet<Id>)> = if agent {
        owner_of_agent(dir, &target.signer).await?
    } else {
        None
    };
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
    let not_kept = |_: &Id| false;
    let owner_at_head = |head: &Id, a: &Key| -> Option<(Key, BTreeSet<Id>)> {
        (*a == target.signer)
            .then(|| owner.clone())
            .flatten()
            .filter(|(_, live)| live.contains(head))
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

/// Rule 5's reading of an agent key: its one live owner and the live binding
/// rows the seat lane keeps for it.
async fn owner_of_agent<D>(dir: &D, agent: &Key) -> Result<Option<(Key, BTreeSet<Id>)>, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id(
        "ownership:{relation}:{target_kind}:{version}",
    );
    let ids = rows::rows_about_in_family(dir, &family, agent).await?;
    match crate::ask::seats::owner_reading(dir, agent, &ids).await {
        Ok(r) => Ok(r.owner.map(|o| (o, r.live.into_iter().collect()))),
        Err(_) => Ok(None),
    }
}
