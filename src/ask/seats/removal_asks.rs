//! **The removal requests held against a key** (CC 2.7.x, the Constitution's
//! persons-and-devices page, D3): the rows that ask that a device's key (or a
//! room key) be removed, and who asked.
//!
//! A request is a held `identity:occurrence_revocation` row whose
//! `occurrence_key_id` is the target. It counts here only where
//! 1. it is not withdrawn (a withdrawal the Kernel admits, `withdraws::admits`
//!    through [`crate::ask::disclosures::withdrawal_reading`]), and
//! 2. the target is, or was, a key of the person the row names
//!    (`identity_key_id`), and a key that signed it is not the target and is,
//!    or ever was, on that person's list (`devices_of` with history, and the
//!    person's own key). A stranger's row asks nothing.
//!
//! A voice's list of room keys is read the same way: the request names the
//! voice (its first room key) as `identity_key_id`, the list is the voice's
//! own, and the asker is a key of it. Witness:
//! `tests/counted_voice_entries.rs`. A removal of a member from a room's
//! roster is no request of this kind: it is another family, counted by the
//! room.
//!
//! How far the vote or the day has gone is not read: a request that has
//! landed, or been voted down, is still a request held. That is the point: any
//! later row of the removed key undoes a one-day removal, so a device asked to
//! leave stays silent until its person answers (see
//! [`crate::Engine::may_sign_by_itself`]).

use super::{devices_of, fam, text_member, AskError, P_OCCURRENCE_REVOCATION};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::Key;
use std::collections::BTreeSet;

/// A request to remove a key, held here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskedRemoval {
    /// The request's row id.
    pub request: RowId,
    /// The key that asked (a key on the person's list, never the target).
    pub asked_by: Key,
    /// The request's own `asserted_at`, POSIX ms.
    pub since_ms: u64,
    /// The removal took effect: a landing of the request (`window:landed`) is
    /// held here, or the target is off the person's list (a removal by the
    /// majority of the list lands with no landing row).
    pub landed: bool,
}

/// Whether a held `window:landed` row names `request` as its target.
async fn landing_held<D>(dir: &D, request: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    for id in rows::select(dir, &RowSelector::Naming(*request)).await? {
        // A row that cannot be read is no landing held.
        let Ok(Loaded::Row(r)) = rows::load_row(dir, &id).await else {
            continue;
        };
        let is_landing =
            text_member(&r, "dimension").is_some_and(|d| d.starts_with("window:landed:"));
        if is_landing
            && r.refs
                .iter()
                .any(|n| n.role == "target" && n.row == *request)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The requests against a key, oldest first, and the rows the reading waits on
/// (a past not held, a withdrawal that cannot be read yet, a list that cannot be
/// read).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemovalAsks {
    /// The requests that count.
    pub asked: Vec<AskedRemoval>,
    /// Rows missing before a request can be decided.
    pub waiting: Vec<RowId>,
}

/// The removal requests held against `target`.
///
/// A single row that cannot be read, a request whose withdrawal or whose
/// person's list cannot be read, is SKIPPED with a verdict line
/// (`removal_request`), so no permanent fault of one row keeps a healthy device
/// silent. A row that is only missing is `waiting`.
///
/// # Errors
/// [`AskError`] only for the listing of the rows that name the key (a storage
/// error).
pub async fn removal_requests_against<D>(dir: &D, target: &Key) -> Result<RemovalAsks, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = RemovalAsks::default();
    let ids = rows::select(dir, &RowSelector::OccurrenceKey(target.clone())).await?;
    let mut waiting: BTreeSet<RowId> = BTreeSet::new();
    for id in ids {
        let r = match rows::load_row(dir, &id).await {
            Ok(Loaded::Row(r)) => r,
            Ok(_) => continue,
            // One row that cannot be read or presented (damaged, a shape this
            // build does not know) must not silence a healthy device for good:
            // it is skipped, with a verdict line.
            Err(_) => {
                crate::ask::verdict_log::verdict(
                    "removal_request",
                    Some(&id),
                    "skipped",
                    "the row cannot be read",
                    &[],
                );
                continue;
            }
        };
        if !fam(&r, P_OCCURRENCE_REVOCATION)
            || text_member(&r, "occurrence_key_id").as_deref() != Some(target.as_str())
        {
            continue;
        }
        let Some(person) = text_member(&r, "identity_key_id") else {
            continue;
        };
        // withdrawn?
        match crate::ask::disclosures::withdrawal_reading(dir, &id, None).await {
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {}
            Ok(Err(lacks)) => {
                waiting.extend(lacks);
                continue;
            }
            // The withdrawal side cannot be read: the request is skipped, not
            // counted, so the device is not held silent by a row nobody can read.
            Err(_) => {
                crate::ask::verdict_log::verdict(
                    "removal_request",
                    Some(&id),
                    "skipped",
                    "its withdrawal cannot be read",
                    &[],
                );
                continue;
            }
        }
        // signed by a key that is or was on the person's list, not the target
        let list = match devices_of(dir, &person, true, crate::ask::seats::Reader::Everyone).await {
            Ok(l) => l,
            Err(AskError::Waiting { lacks, .. }) => {
                waiting.extend(lacks);
                continue;
            }
            // The person's list cannot be read (a damaged row of it): skipped.
            Err(_) => {
                crate::ask::verdict_log::verdict(
                    "removal_request",
                    Some(&id),
                    "skipped",
                    "the person's list cannot be read",
                    &[],
                );
                continue;
            }
        };
        // The target is, or was, a key of THIS person's list: a row naming
        // another person's list (or none) asks nothing of this key.
        if &person != target && !list.iter().any(|d| &d.key == target) {
            continue;
        }
        let on_list = |k: &Key| k == &person || list.iter().any(|d| &d.key == k);
        let asker = r
            .voices
            .iter()
            .map(|v| &v.key)
            .chain(std::iter::once(&r.signer))
            .find(|k| *k != target && on_list(k));
        let Some(asker) = asker else {
            continue;
        };
        let off_list = &person != target
            && list.iter().any(|d| &d.key == target)
            && super::person_keys(dir, &person)
                .await
                .is_ok_and(|keys| !keys.contains(target));
        out.asked.push(AskedRemoval {
            request: id,
            asked_by: asker.clone(),
            since_ms: r.asserted_at_ms.try_into().unwrap_or(0),
            landed: off_list || landing_held(dir, &id).await?,
        });
    }
    out.asked.sort_by_key(|a| (a.since_ms, a.request));
    out.waiting = waiting.into_iter().collect();
    Ok(out)
}
