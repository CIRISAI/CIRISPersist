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
//! instant is an argument: no read takes the clock itself (the withdrawal
//! reading, `withdrawals::withdrawn_held`, reads it for the door's recheck of
//! a withdrawal's key).
//!
//! A row is read only from its PROVEN statements: `rows::load_row` presents a
//! row from the statements whose signer is proven a key of its `iss` and
//! leaves the rest out (`Loaded::Unproven`), so `author`, `sub` and a voice's
//! `iss` read here are a verified voice's, never a claim by whoever wrote the
//! bytes.
//!
//! [`produce::session_claim`]: crate::ask::produce::session_claim
//! [`produce::device_grant`]: crate::ask::produce::device_grant
//! [`produce::duty_conferral`]: crate::ask::produce::duty_conferral

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;

use super::root::{in_force, ReaderAcks, RootError};
use super::rows::{self, RowSet};
use super::seats::{self, AskError};
use super::withdrawals::{withdrawals_naming, withdrawn_held};
use crate::federation::admission::{DELEGATED_DUTY_SCOPES, SESSION_LEASE_MAX_SECS};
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

/// Is the held row out of force for a withdrawal? A withdrawal the crate
/// counts ends it; a withdrawal the crate still WAITS on (`Err(Wait)`) reads
/// as ended too: a row is in force only where nothing leaves it open.
async fn ended<D>(dir: &D, r: &PRow) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(!matches!(withdrawn_held(dir, r).await?, Ok(None)))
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
                && (until - claimed)
                    <= u64::try_from(SESSION_LEASE_MAX_SECS)
                        .unwrap_or(0)
                        .saturating_mul(1000);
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
}

/// Did a later row of the SAME attester replace `r` (`supersedes` naming it,
/// authored by `r`'s author)?
fn superseded_authored(set: &RowSet, r: &PRow) -> bool {
    r.author.is_some()
        && set.rows.values().any(|s| {
            s.row_type == attestation_type::SUPERSEDES
                && s.author == r.author
                && s.sub == r.sub
                && target_of(s) == Some(r.id)
        })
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
/// duty conferral, [`duty_conferrals_to`]), voiced by the OWNER and by the
/// CLIENT key itself (a scoped grant seats only with the delegate's own
/// statement, CC 2.6.1.9, CC 2.7.5), not replaced by a later row of the
/// owner (`supersedes`), none withdrawn, whose stated term holds
/// (`valid_from <= now < valid_until`). An owner binding (purpose
/// `owner_binding`) and an `infra:*` scope are no device grant and are left
/// out. The delegate's `membership:acceptance` is the family's other way to
/// seat a scoped delegation; no device client answers one, so this read asks
/// for the client's statement only.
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
        let voiced_by = |who: &str| r.voices.iter().any(|v| v.iss == who);
        if !voiced_by(client)
            || !voiced_by(&owner)
            || superseded_authored(&set, r)
            || now_ms < from
            || until.is_some_and(|u| now_ms >= u)
            || ended(dir, r).await?
        {
            continue;
        }
        out.push(GrantInForce {
            row: r.id,
            owner,
            scope,
            purpose,
            valid_from_ms: from,
            valid_until_ms: until,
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
    /// The accord holders (at the head the row names) whose voice is on the
    /// row.
    pub holders_voiced: usize,
    /// The accord holders at that head.
    pub holders: usize,
}

/// Is `voiced` of `holders` a strict majority (CC 4.2.1)?
#[must_use]
pub fn is_strict_majority(voiced: usize, holders: usize) -> bool {
    holders > 0 && voiced * 2 > holders
}

/// The distinct holders among `r`'s proven voices, not counting `except`.
fn holders_voicing(r: &PRow, holders: &BTreeSet<String>, except: &str) -> usize {
    r.voices
        .iter()
        .map(|v| v.iss.as_str())
        .filter(|i| *i != except && holders.contains(*i))
        .collect::<BTreeSet<&str>>()
        .len()
}

/// The accord holders at the bundle `head`, read as a node anchored at it,
/// when `head` is that reading's bundle.
async fn holders_at<D>(dir: &D, head: &RowId) -> Result<Option<BTreeSet<String>>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let reader = ReaderAcks {
        anchor: Some(*head),
        thumbs: None,
        acks: Vec::new(),
        after: None,
    };
    let at = in_force(dir, Some(&reader), None).await?;
    Ok((at.bundle == Some(*head)).then_some(at.holders))
}

/// **THE DUTY CONFERRALS IN FORCE FOR A KEY** at `now_ms`: the counted
/// `delegates_to` rows about `key` (no author; family `self:delegates_to`,
/// `sub` the key) placed at `federation`, stating duties that are each one of
/// `DELEGATED_DUTY_SCOPES`, naming in `refs.head` a bundle of the accord in
/// force for `reader`, voiced by a strict majority of the holders AT THAT
/// BUNDLE (CC 2.4.1.1 counts at the head the row names; distinct holders; a
/// voice of a key that is no holder counts for nothing) and by the key itself
/// (a duty seats only with the delegate's own statement, CC 2.7.5), not
/// replaced by a counted `supersedes` of the same count, inside the stated
/// term. A conferral is ended by a counted withdrawal: a strict majority of
/// the holders OTHER than the key voice a `withdraws` naming it (CC 2.7.5);
/// one holder's, or a non-holder's, ends nothing. A conferral placed at a
/// room is counted at that room's roster, which this read does not do: it is
/// not listed.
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
    let set = RowSet::gather(dir, &ids).await.map_err(gather)?;
    let counted: Vec<&PRow> = set
        .rows
        .values()
        .filter(|r| {
            r.author.is_none()
                && r.row_type == attestation_type::DELEGATES_TO
                && r.family == DELEGATES_TO_FAMILY
                && r.sub == key
                && text(r, "cohort_scope").as_deref() == Some("federation")
        })
        .collect();
    if counted.is_empty() {
        return Ok(Vec::new());
    }
    let accord = in_force(dir, reader, None).await?;
    let mut at_head: BTreeMap<RowId, Option<BTreeSet<String>>> = BTreeMap::new();
    let mut out = Vec::new();
    for r in counted {
        let Some(head) = r.refs.iter().find(|n| n.role == "head").map(|n| n.row) else {
            continue;
        };
        if !accord.heads.contains(&head) {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(v) = at_head.entry(head) {
            v.insert(holders_at(dir, &head).await?);
        }
        let Some(Some(holders)) = at_head.get(&head) else {
            continue;
        };
        let scope = scope_of(r);
        let until = uint(r, "delegation_valid_until");
        if scope.is_empty()
            || !scope
                .iter()
                .all(|d| DELEGATED_DUTY_SCOPES.contains(&d.as_str()))
            || until.is_some_and(|u| now_ms >= u)
            || uint(r, "delegation_valid_from").is_some_and(|f| now_ms < f)
            || !r.voices.iter().any(|v| v.iss == key)
        {
            continue;
        }
        let voiced = holders_voicing(r, holders, "");
        if !is_strict_majority(voiced, holders.len()) {
            continue;
        }
        // A counted `supersedes` of the same count replaces it.
        let replaced = set.rows.values().any(|s| {
            s.row_type == attestation_type::SUPERSEDES
                && s.author.is_none()
                && s.sub == key
                && target_of(s) == Some(r.id)
                && is_strict_majority(holders_voicing(s, holders, ""), holders.len())
        });
        if replaced || duty_ended(dir, r, holders, key).await.map_err(gather)? {
            continue;
        }
        out.push(DutyInForce {
            row: r.id,
            duties: scope,
            valid_until_ms: until,
            holders_voiced: voiced,
            holders: holders.len(),
        });
    }
    Ok(out)
}

/// Is the counted conferral `r` ended: a held withdrawal naming it that a
/// strict majority of the holders other than `key` voice.
async fn duty_ended<D>(
    dir: &D,
    r: &PRow,
    holders: &BTreeSet<String>,
    key: &str,
) -> Result<bool, rows::Error>
where
    D: FederationDirectory + ?Sized,
{
    let others = holders.iter().filter(|h| h.as_str() != key).count();
    for w in withdrawals_naming(dir, &r.id).await? {
        if w.sub == r.sub
            && w.family == r.family
            && is_strict_majority(holders_voicing(&w, holders, key), others)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
