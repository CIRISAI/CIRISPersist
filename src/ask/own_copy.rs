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
//! - **A read that waits or fails** keeps the row and counts it. The holder
//!   asks about its own keys first; a stranger or a server whose keys are all
//!   assigned does not wait for an unreadable list of somebody else's.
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
/// Outside this scope no keys are known and [`decide`] waits for them.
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

/// The key the row is written for: the row's author (the person in whose
/// name it was signed), else the key that signed it.
#[must_use]
pub fn author_of(t: &crate::present::row::PRow) -> Key {
    t.author.clone().unwrap_or_else(|| t.signer.clone())
}

/// The person `t` is of and the person `w` withdraws it for, as the reading of
/// whether `w` counts found them ([`crate::ask::withdrawals::read_over`]): a
/// device that signs under its own name is its person, also once it has left
/// the person's list. The key that signed the row withdraws it as its author.
pub(crate) fn persons(
    t: &crate::present::row::PRow,
    w: &crate::present::row::PRow,
    between: &crate::ask::withdrawals::Between,
) -> (Key, Key) {
    let author = between.target.clone().unwrap_or_else(|| author_of(t));
    let by = if w.signer == t.signer {
        author.clone()
    } else {
        let read = between.by.get(&w.id).cloned();
        read.unwrap_or_else(|| author_of(w))
    };
    (author, by)
}

/// The person the row `t` is of, where no withdrawal of it is held:
/// [`author_of`], and for a row a device signed under its own name the person
/// it is a device of ([`crate::ask::authority::author_of`]).
///
/// # Errors
/// The reason the answer is not known yet.
pub(crate) async fn person_of_row<D>(dir: &D, t: &crate::present::row::PRow) -> Result<Key, String>
where
    D: FederationDirectory + ?Sized,
{
    let Some(v) = t.voices.first().filter(|v| v.iss == v.key) else {
        return Ok(author_of(t));
    };
    let room = crate::ask::seats::room_of_row(t);
    let author = crate::ask::authority::author_of(dir, t, &v.key, room.as_deref());
    match Box::pin(author).await {
        Ok(Ok(p)) => Ok(p.unwrap_or_else(|| author_of(t))),
        Ok(Err(lacks)) => Err(format!("whose row it is waits on {}", lacks.hex())),
        Err(e) => Err(e.to_string()),
    }
}

/// The person a key belongs to (a room key's is its voice, with the room it is
/// one in), or why that cannot be told.
type Whose = Result<Option<(Key, Option<String>)>, String>;

/// The keys this holder holds (the host's and the engine's own), each with
/// the person it belongs to, read once.
#[derive(Clone, Debug)]
pub struct Mine {
    keys: Vec<(Key, Whose)>,
}

/// Reads who each of this holder's keys belongs to.
pub async fn mine<D>(dir: &D, device_keys: &BTreeSet<Key>, node: &Key) -> Mine
where
    D: FederationDirectory + ?Sized,
{
    let mut all: BTreeSet<Key> = device_keys.clone();
    if !node.is_empty() {
        all.insert(node.clone());
    }
    let mut keys = Vec::with_capacity(all.len());
    for k in all {
        let p = crate::ask::seats::person_of_own_key(dir, &k).await;
        keys.push((k, p.map_err(|e| e.to_string())));
    }
    Mine { keys }
}

/// Does one of this holder's keys belong to the author's person? The holder
/// asks about ITS OWN keys first (it holds their records): a key that is the
/// author's, or whose person is the author (or the author's person), keeps
/// the copy. Only a key of this holder that cannot be assigned, or an author
/// whose person cannot be read while no key matched, leaves it open.
///
/// # Errors
/// The reason the answer is not known yet.
pub async fn holds<D>(dir: &D, mine: &Mine, author: &Key) -> Result<bool, String>
where
    D: FederationDirectory + ?Sized,
{
    let ap = crate::ask::seats::person_of_key(dir, author, crate::ask::seats::Reader::Everyone)
        .await
        .map_err(|e| e.to_string());
    let author_person: Option<&Key> = match &ap {
        Ok(Some(q)) => Some(q),
        _ => None,
    };
    let mut open: Option<String> = None;
    for (k, p) in &mine.keys {
        if k == author || author_person.is_some_and(|q| q == k) {
            return Ok(true);
        }
        match p {
            Ok(Some((p, _))) if p == author || author_person.is_some_and(|q| q == p) => {
                return Ok(true);
            }
            Ok(_) => {}
            Err(e) => open = Some(format!("a key of this device cannot be assigned: {e}")),
        }
    }
    // Then each of my keys' person's own list (a list this holder has): the
    // author's key on one of them keeps the copy.
    for (k, p) in &mine.keys {
        let Ok(p) = p else { continue };
        let (who, room) = p.as_ref().map_or((k, None), |(p, r)| (p, r.as_deref()));
        match crate::ask::seats::person_keys_in(dir, who, room).await {
            Ok(list) if list.contains(author) => return Ok(true),
            Ok(_) => {}
            Err(e) => open = Some(format!("the device list of {who} cannot be read: {e}")),
        }
    }
    // Only a key of mine that cannot be assigned leaves it open; an author
    // whose person cannot be read does not stop a holder none of whose keys
    // is on any list of the author's.
    if let Some(e) = open {
        return Err(e);
    }
    Ok(false)
}

/// **The rule.** `row` is withdrawn in the name of `w_signer`; its author is
/// `author` (the withdrawal and the row, each by its person, `persons`); this
/// holder's engine key is `node`. With `persist`, a
/// kept copy is recorded. Outside a key scope no keys are known, so the
/// author's own withdrawal waits.
///
/// # Errors
/// A directory read or write failure on the record (a person read that fails
/// is a [`Decision::Waits`], never an error).
pub async fn decide<D>(
    dir: &D,
    row: &RowId,
    author: &Key,
    w_signer: &Key,
    node: &Key,
    persist: bool,
) -> Result<Decision, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    let reported = scoped().flatten();
    // Whose withdrawal is it: only the author's own (or a key of the same
    // person) is delayed or kept here; any other cut goes ahead as before.
    let ap =
        crate::ask::seats::person_of_key(dir, author, crate::ask::seats::Reader::Everyone).await;
    let by_author = if w_signer == author {
        true
    } else {
        match (
            &ap,
            crate::ask::seats::person_of_key(dir, w_signer, crate::ask::seats::Reader::Everyone)
                .await,
        ) {
            (Ok(a), Ok(Some(w))) => w == *author || a.as_ref().is_some_and(|a| *a == w),
            (_, Ok(None)) => false,
            (Err(e), _) => return Ok(Decision::Waits(WaitsFor::DeviceList(e.to_string()))),
            (_, Err(e)) => return Ok(Decision::Waits(WaitsFor::DeviceList(e.to_string()))),
        }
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
            "the author's withdrawal waits: this device's keys were not reported"
        );
        return Ok(Decision::Waits(WaitsFor::DeviceKeys));
    };
    let m = mine(dir, &device_keys, node).await;
    match holds(dir, &m, author).await {
        Err(e) => Ok(Decision::Waits(WaitsFor::DeviceList(e))),
        Ok(false) => Ok(Decision::Cut),
        Ok(true) => {
            if persist {
                record(dir, row, Answer::Keep, node, crate::host::clock::now()).await?;
            }
            Ok(Decision::Keeps(Keeps::DeviceKey))
        }
    }
}
