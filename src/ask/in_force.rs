//! v62.10.0 — what the three rows of [`produce::session_claim`],
//! [`produce::device_grant`] and [`produce::duty_conferral`] say IS IN FORCE,
//! read from the held rows. The earlier readers (`session_claim::handler_for`,
//! `delegations_to`, `reachable_under_scope`) read the typed attestation
//! table, which an edition-2 row never reaches; these read the held
//! statements.
//!
//! Each read gathers the rows about its subject, drops what a later row of the
//! signer replaced (a `supersedes` naming it) and what a withdrawal ended
//! (`withdrawals::withdrawn_held`, the one withdrawn filter), and keeps the
//! window the row states, judged at the caller's instant. The caller's
//! instant is an argument: no read takes the clock.
//!
//! [`produce::session_claim`]: crate::ask::produce::session_claim
//! [`produce::device_grant`]: crate::ask::produce::device_grant
//! [`produce::duty_conferral`]: crate::ask::produce::duty_conferral

use std::collections::BTreeSet;

use ciris_verify_core::cde::Value;

use super::root::{in_force, ReaderAcks, RootError};
use super::rows::{self, RowSet};
use super::seats::{self, AskError};
use super::withdrawals::withdrawn_held;
use crate::federation::admission::SESSION_LEASE_MAX_SECS;
use crate::federation::edition2::emit::{family_of_dimension, DELEGATES_TO_FAMILY};
use crate::federation::edition2::names::RowId;
use crate::federation::session_claim::{resolve_claim, SessionClaim, SESSION_CLAIM_DIMENSION};
use crate::federation::types::attestation_type;
use crate::federation::FederationDirectory;
use crate::present::PRow;

fn text(r: &PRow, member: &str) -> Option<String> {
    r.payload
        .as_ref()?
        .get_text(member)?
        .as_text()
        .map(str::to_owned)
}

fn uint(r: &PRow, member: &str) -> Option<u64> {
    r.payload.as_ref()?.get_text(member)?.as_u64()
}

fn target_of(r: &PRow) -> Option<RowId> {
    r.refs.iter().find(|n| n.role == "target").map(|n| n.row)
}

/// The row ids a later row of `by` replaced: a `supersedes` it authored
/// naming them under `refs.target`.
fn replaced_by(rows: &RowSet, by: &str) -> BTreeSet<RowId> {
    rows.rows
        .values()
        .filter(|r| r.row_type == attestation_type::SUPERSEDES && r.author.as_deref() == Some(by))
        .filter_map(target_of)
        .collect()
}

/// Is the held row ended by a withdrawal the crate counts?
async fn ended<D>(dir: &D, r: &PRow) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(matches!(withdrawn_held(dir, r).await?, Ok(Some(_))))
}

fn ms_instant(ms: u64) -> Option<chrono::DateTime<chrono::Utc>> {
    i64::try_from(ms)
        .ok()
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
}

// ---------------------------------------------------------------- sessions

/// **THE CLAIM IN FORCE FOR A SESSION** among `occurrences`: each occurrence's
/// own live claim rows of `(community, session)` (a self-report: author and
/// `sub` the occurrence), a renewal replacing the claim it names, a withdrawn
/// claim gone, a claim whose `valid_until` is at or before `now_ms` lapsed;
/// then the earliest `claimed_at` wins, ties on the lowest key
/// (`session_claim::resolve_claim`). `None`: nobody holds the session, and
/// nobody acts.
///
/// # Errors
/// [`AskError`] for a failed read.
pub async fn session_holder<D>(
    dir: &D,
    occurrences: &[&str],
    community: &str,
    session: &str,
    now_ms: u64,
) -> Result<Option<SessionClaim>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = family_of_dimension(SESSION_CLAIM_DIMENSION).ok_or(AskError::Undecided {
        what: "the session dimension resolves to no registered family at this pin",
    })?;
    let mut claims = Vec::new();
    for &occ in occurrences {
        let ids = rows::rows_about_in_family(dir, &family, occ).await?;
        let set = RowSet::gather(dir, &ids).await?;
        let replaced = replaced_by(&set, occ);
        for r in set.rows.values() {
            let claim_row = r.family == family
                && (r.row_type == attestation_type::SCORES
                    || r.row_type == attestation_type::SUPERSEDES)
                && r.author.as_deref() == Some(occ)
                && r.sub == occ;
            if !claim_row || replaced.contains(&r.id) {
                continue;
            }
            if text(r, "community_id").as_deref() != Some(community)
                || text(r, "session_id").as_deref() != Some(session)
            {
                continue;
            }
            let (Some(claimed), Some(until)) = (uint(r, "claimed_at"), uint(r, "valid_until"))
            else {
                continue;
            };
            let lease_ok = until > claimed
                && (until - claimed) / 1000 <= u64::try_from(SESSION_LEASE_MAX_SECS).unwrap_or(0);
            if !lease_ok || now_ms >= until || ended(dir, r).await? {
                continue;
            }
            let Some(claimed_at) = ms_instant(claimed) else {
                continue;
            };
            claims.push(SessionClaim {
                occurrence_key_id: occ.to_owned(),
                claimed_at,
            });
        }
    }
    Ok(resolve_claim(&claims))
}

/// [`session_holder`] over the live device keys of `identity` (its own
/// occurrences, `seats::devices_of`) and the identity's own key: what
/// `session_claim::handler_for` answered.
///
/// # Errors
/// [`AskError`] for a failed read.
pub async fn handler_for<D>(
    dir: &D,
    identity: &str,
    community: &str,
    session: &str,
    now_ms: u64,
) -> Result<Option<SessionClaim>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let devices = seats::devices_of(dir, &identity.to_owned(), false).await?;
    let mut keys: Vec<String> = devices.into_iter().map(|d| d.key).collect();
    if !keys.iter().any(|k| k == identity) {
        keys.push(identity.to_owned());
    }
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    session_holder(dir, &refs, community, session, now_ms).await
}

// ----------------------------------------------------------- device grants

/// A device grant in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantInForce {
    /// The grant's row.
    pub row: RowId,
    /// The owner who granted it (its author).
    pub owner: String,
    /// The capability it confers.
    pub scope: Vec<String>,
    /// `delegation_purpose`, where stated.
    pub purpose: Option<String>,
    /// The term's start, ms (`delegation_valid_from`, else `asserted_at`).
    pub valid_from_ms: u64,
    /// The term's end, ms, where stated.
    pub valid_until_ms: Option<u64>,
    /// Whether the client key has voiced the row (a statement over the same
    /// payload with its own `iss`): the family's `delegate` second signer.
    pub voiced_by_client: bool,
}

fn scope_of(r: &PRow) -> Vec<String> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("scope"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_text().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// **THE DEVICE GRANTS IN FORCE TO A CLIENT KEY** at `now_ms`: the authored
/// `delegates_to` rows about `client` (an owner's grant; a counted row is a
/// duty conferral, [`duty_conferrals_to`]), none withdrawn, whose stated term
/// holds (`valid_from <= now < valid_until`). An owner binding (purpose
/// `owner_binding`) and an `infra:*` scope are no device grant and are left
/// out. Whether the client key has voiced a grant is stated on it
/// ([`GrantInForce::voiced_by_client`]), not decided here.
///
/// # Errors
/// [`AskError`] for a failed read.
pub async fn device_grants_to<D>(
    dir: &D,
    client: &str,
    now_ms: u64,
) -> Result<Vec<GrantInForce>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = rows::rows_about_in_family(dir, DELEGATES_TO_FAMILY, client).await?;
    let set = RowSet::gather(dir, &ids).await?;
    let mut out = Vec::new();
    for r in set.rows.values() {
        let Some(owner) = r.author.clone() else {
            continue;
        };
        let scope = scope_of(r);
        let purpose = text(r, "delegation_purpose");
        if r.family != DELEGATES_TO_FAMILY
            || r.row_type != attestation_type::DELEGATES_TO
            || r.sub != client
            || scope.is_empty()
            || scope.iter().any(|s| s.starts_with("infra:"))
            || purpose.as_deref() == Some(crate::federation::types::owner_binding::PURPOSE)
        {
            continue;
        }
        let from = uint(r, "delegation_valid_from")
            .unwrap_or(u64::try_from(r.asserted_at_ms).unwrap_or(0));
        let until = uint(r, "delegation_valid_until");
        if now_ms < from || until.is_some_and(|u| now_ms >= u) || ended(dir, r).await? {
            continue;
        }
        out.push(GrantInForce {
            row: r.id,
            owner,
            scope,
            purpose,
            valid_from_ms: from,
            valid_until_ms: until,
            voiced_by_client: r.voices.iter().any(|v| v.iss == client),
        });
    }
    Ok(out)
}

// ------------------------------------------------------- duty conferrals

/// A duty conferral in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DutyInForce {
    /// The conferral's row.
    pub row: RowId,
    /// The duties it confers.
    pub duties: Vec<String>,
    /// The term's end, ms, where stated.
    pub valid_until_ms: Option<u64>,
    /// The accord holders in force whose voice is on the row.
    pub holders_voiced: usize,
    /// The accord holders in force.
    pub holders: usize,
}

/// Is `voiced` of `holders` a strict majority (CC 4.2.1)?
#[must_use]
pub fn is_strict_majority(voiced: usize, holders: usize) -> bool {
    holders > 0 && voiced * 2 > holders
}

/// **THE DUTY CONFERRALS IN FORCE FOR A KEY** at `now_ms`: the counted
/// `delegates_to` rows about `key` (no author) placed at `federation`, naming
/// in `refs.head` a bundle of the accord in force for `reader`, voiced by a
/// strict majority of that accord's holders in force (distinct holders; a
/// voice of a key that is no holder counts for nothing), none withdrawn,
/// inside the stated term. A conferral placed at a room is counted at that
/// room's roster, which this read does not do: it is not listed.
///
/// # Errors
/// [`RootError`] for a failed read or an accord that cannot be read.
pub async fn duty_conferrals_to<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    key: &str,
    now_ms: u64,
) -> Result<Vec<DutyInForce>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let gather = |e: rows::Error| RootError::Gather(Box::new(e));
    let ids = rows::rows_about_in_family(dir, DELEGATES_TO_FAMILY, key)
        .await
        .map_err(gather)?;
    let counted: Vec<RowId> = {
        let set = RowSet::gather(dir, &ids).await.map_err(gather)?;
        set.rows
            .values()
            .filter(|r| r.author.is_none() && r.row_type == attestation_type::DELEGATES_TO)
            .map(|r| r.id)
            .collect()
    };
    if counted.is_empty() {
        return Ok(Vec::new());
    }
    let accord = in_force(dir, reader, None).await?;
    let set = RowSet::gather(dir, &counted).await.map_err(gather)?;
    let mut out = Vec::new();
    for r in set.rows.values() {
        let at_federation = text(r, "cohort_scope").as_deref() == Some("federation");
        let head_ok = r
            .refs
            .iter()
            .any(|n| n.role == "head" && accord.heads.contains(&n.row));
        let scope = scope_of(r);
        let until = uint(r, "delegation_valid_until");
        if !at_federation
            || !head_ok
            || scope.is_empty()
            || until.is_some_and(|u| now_ms >= u)
            || uint(r, "delegation_valid_from").is_some_and(|f| now_ms < f)
        {
            continue;
        }
        let voiced: BTreeSet<&str> = r
            .voices
            .iter()
            .map(|v| v.iss.as_str())
            .filter(|i| accord.holders.contains(*i))
            .collect();
        if !is_strict_majority(voiced.len(), accord.holders.len())
            || ended(dir, r).await.map_err(gather)?
        {
            continue;
        }
        out.push(DutyInForce {
            row: r.id,
            duties: scope,
            valid_until_ms: until,
            holders_voiced: voiced.len(),
            holders: accord.holders.len(),
        });
    }
    Ok(out)
}
