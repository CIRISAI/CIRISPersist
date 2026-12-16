//! **The author's own copy** (CC 3.3.6.4; the Constitution's "way back"): a
//! row withdrawn by its author stays on a device that holds a key of the
//! author's device list, and is deleted everywhere else, a home server the
//! author owns included.
//!
//! The one rule lives here, in [`decide`]. The disclosures cut, the file
//! bytes cut and the chunk cut all ask it through
//! [`crate::ask::disclosures::withdrawal_reading`], so there is one answer.
//!
//! - **The keys.** The host reports the keys this device holds
//!   ([`crate::Engine::set_local_device_keys`]); the engine's own key counts
//!   too. A key counts if it is the author's or is on the author's person's
//!   device list NOW (read here, not told by the caller). An owner binding
//!   never counts.
//! - **Never reported.** A row withdrawn by its author, which would be cut
//!   for this reason, is kept and counted as waiting for the device's keys.
//!   Other cuts (by the person it is about, by a moderator) are not delayed.
//! - **A read that waits or fails** keeps the row and counts it.
//! - **Decided once.** The first time a withdrawal is processed with the
//!   keys known and the copy kept, the decision is recorded per row as a
//!   local header; later passes do not decide it again (a device removed
//!   from the list later keeps what it kept). The person's answer
//!   ([`Answer`]) is recorded the same way and wins.

use std::collections::BTreeSet;
use std::future::Future;

use sha2::{Digest, Sha256};

use crate::federation::edition2::names::RowId;
use crate::federation::steward_purge::{self as sp, PurgeExecution};
use crate::federation::FederationDirectory;
use crate::present::Key;

/// The legal basis of a decision header (a local, informational record).
pub const OWN_COPY_BASIS: &str = "own_copy_decision";

tokio::task_local! {
    static KEYS: Option<BTreeSet<Key>>;
}

/// Runs `f` with the device keys the host reported (`None`: never reported).
/// Outside this scope [`decide`] does not delay or keep anything, which is
/// the behaviour of a caller that has no engine.
pub async fn with_device_keys<F: Future>(keys: Option<BTreeSet<Key>>, f: F) -> F::Output {
    KEYS.scope(keys, f).await
}

/// The keys of the running scope: `None` outside any scope, `Some(None)`
/// where the host never reported them.
fn scoped() -> Option<Option<BTreeSet<Key>>> {
    KEYS.try_with(Clone::clone).ok()
}

/// What the person decided, or what the rule decided for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Keep this device's copy of the withdrawn row.
    Keep,
    /// Delete it.
    Delete,
}

/// Why a copy waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitsFor {
    /// The host never reported the keys this device holds.
    DeviceKeys,
    /// The author's device list cannot be read right now.
    DeviceList(String),
}

/// Why a copy stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeps {
    /// This device holds a key of the author's device list (or the author's).
    DeviceKey,
    /// The person answered keep, or the first pass decided it and recorded it.
    Recorded,
}

/// The rule's answer for one row at this holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing here keeps the copy: the cut goes ahead.
    Cut,
    /// The copy stays.
    Keeps(Keeps),
    /// Not decided yet: the copy stays for now.
    Waits(WaitsFor),
}

fn header(
    kind: &str,
    row: &RowId,
    node: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> PurgeExecution {
    let notice_jcs = serde_json::json!({ "own_copy": kind, "target": row.hex() }).to_string();
    PurgeExecution {
        notice_id: hex::encode(Sha256::digest(notice_jcs.as_bytes())),
        selection_digest: sp::selection_digest(&[] as &[&str]),
        claimant_key_id: node.to_owned(),
        legal_basis: OWN_COPY_BASIS.to_owned(),
        record_count: 0,
        notice_jcs,
        cosignatures_json: "[]".to_owned(),
        executed_by: node.to_owned(),
        origin: sp::origin::LOCAL.to_owned(),
        executed_at: at,
        admitted_at: at,
        finalized_at: Some(at),
    }
}

fn kind_of(a: Answer) -> &'static str {
    match a {
        Answer::Keep => "kept",
        Answer::Delete => "deleted",
    }
}

/// The recorded decision for `row`, if any. A delete outranks a keep.
///
/// # Errors
/// A directory read failure.
pub async fn recorded<D>(dir: &D, row: &RowId) -> Result<Option<Answer>, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    for a in [Answer::Delete, Answer::Keep] {
        let h = header(
            kind_of(a),
            row,
            "",
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        );
        if dir.purge_execution(&h.notice_id).await?.is_some() {
            return Ok(Some(a));
        }
    }
    Ok(None)
}

/// Records the decision `a` for `row` (idempotent).
///
/// # Errors
/// A directory write failure.
pub async fn record<D>(
    dir: &D,
    row: &RowId,
    a: Answer,
    node: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<(), crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    dir.put_erasure_execution(&header(kind_of(a), row, node, at), &[])
        .await
}

/// **The rule.** `row` is withdrawn by `w_signer`; `t_signer` signed it; this
/// holder's engine key is `node`. With `persist`, a kept copy is recorded.
///
/// # Errors
/// A directory read or write failure on the record (a person or device-list
/// read that fails is a [`Decision::Waits`], never an error).
pub async fn decide<D>(
    dir: &D,
    row: &RowId,
    t_signer: &Key,
    w_signer: &Key,
    node: &Key,
    persist: bool,
) -> Result<Decision, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(reported) = scoped() else {
        return Ok(Decision::Cut);
    };
    // Whose withdrawal is it: only the author's own (or a key of the same
    // person) is delayed or kept here; any other cut goes ahead as before.
    let author = crate::ask::seats::person_of_key(dir, t_signer).await;
    let by_author = w_signer == t_signer
        || match (
            &author,
            crate::ask::seats::person_of_key(dir, w_signer).await,
        ) {
            (Ok(Some(a)), Ok(Some(w))) => *a == w,
            _ => false,
        };
    if !by_author {
        return Ok(Decision::Cut);
    }
    match recorded(dir, row).await? {
        Some(Answer::Delete) => return Ok(Decision::Cut),
        Some(Answer::Keep) => return Ok(Decision::Keeps(Keeps::Recorded)),
        None => {}
    }
    let Some(device_keys) = reported else {
        tracing::warn!(
            row = %row.hex(),
            "the author's withdrawal waits: this device's keys were never reported"
        );
        return Ok(Decision::Waits(WaitsFor::DeviceKeys));
    };
    let (person, list) = match author {
        Ok(p) => match device_list(dir, t_signer, p).await {
            Ok(pl) => pl,
            Err(e) => return Ok(Decision::Waits(WaitsFor::DeviceList(e))),
        },
        Err(e) => return Ok(Decision::Waits(WaitsFor::DeviceList(e.to_string()))),
    };
    if !holds_a_key(&device_keys, node, t_signer, &person, &list) {
        return Ok(Decision::Cut);
    }
    if persist {
        record(dir, row, Answer::Keep, node, crate::host::clock::now()).await?;
    }
    Ok(Decision::Keeps(Keeps::DeviceKey))
}

/// The author's person and that person's device list NOW. `person` is what
/// [`crate::ask::seats::person_of_key`] answered for the author (`None`: the
/// author is its own person). The error is the reason the list cannot be
/// read.
///
/// # Errors
/// The text of the read failure.
pub async fn device_list<D>(
    dir: &D,
    author: &Key,
    person: Option<Key>,
) -> Result<(Key, BTreeSet<Key>), String>
where
    D: FederationDirectory + ?Sized,
{
    let person = person.unwrap_or_else(|| author.clone());
    let list = crate::ask::seats::person_keys(dir, &person)
        .await
        .map_err(|e| e.to_string())?;
    Ok((person, list))
}

/// Does this holder hold a key that is the author's or on the author's
/// person's device list? The holder's keys are the ones the host reported
/// and the engine's own. An owner binding is not looked at: it never counts.
#[must_use]
pub fn holds_a_key(
    device_keys: &BTreeSet<Key>,
    node: &Key,
    author: &Key,
    person: &Key,
    list: &BTreeSet<Key>,
) -> bool {
    device_keys
        .iter()
        .chain(std::iter::once(node))
        .any(|k| k == author || k == person || list.contains(k))
}
