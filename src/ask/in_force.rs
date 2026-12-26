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

use super::rows::{self, RowSet};
use super::seats::{self, AskError};
use super::withdrawals::withdrawn_held;
use crate::federation::admission::SESSION_LEASE_MAX_SECS;
use crate::federation::edition2::emit::{family_of_dimension, DELEGATES_TO_FAMILY};
use crate::federation::edition2::names::RowId;
use crate::federation::session_claim::{resolve_claim, SessionClaim, SESSION_CLAIM_DIMENSION};
use crate::federation::types::attestation_type;
use crate::federation::FederationDirectory;
use crate::present::k5::seat::Obj;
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

/// Is the held row ended by a withdrawal the crate counts? A withdrawal the
/// crate still WAITS on (a row of its past or its signer's record not held)
/// decides neither way: the read answers [`AskError::Waiting`] naming the
/// lacking row, so a not-yet-presentable row retires nothing.
async fn ended<D>(dir: &D, r: &PRow) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    match withdrawn_held(dir, r).await? {
        Ok(None) => Ok(false),
        Ok(Some(_)) => Ok(true),
        Err(wait) => Err(AskError::Waiting {
            lacks: vec![wait.0],
            not_presentable: Vec::new(),
        }),
    }
}

fn ms_instant(ms: u64) -> Option<chrono::DateTime<chrono::Utc>> {
    i64::try_from(ms)
        .ok()
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
}

// ---------------------------------------------------------------- sessions

/// The first row of `r`'s supersedes chain (the row with no `refs.target`),
/// or the row the chain names and the set does not hold.
fn chain_first<'a>(set: &'a RowSet, r: &'a PRow) -> Result<&'a PRow, RowId> {
    let mut cur = r;
    for _ in 0..=set.rows.len() {
        match target_of(cur) {
            None => return Ok(cur),
            Some(t) => match set.rows.get(&t) {
                Some(n) => cur = n,
                None => return Err(t),
            },
        }
    }
    Ok(cur)
}

/// **THE CLAIM IN FORCE FOR A SESSION** among `occurrences`: each occurrence's
/// own live claim rows of `(community, session)` (a self-report: author and
/// `sub` the occurrence), a renewal replacing the claim it names, a withdrawn
/// claim gone, a claim whose `valid_until` is at or before `now_ms` lapsed;
/// then the earliest place wins, ties on the lowest key
/// (`session_claim::resolve_claim`). PROVISIONAL pending the Kernel's fold
/// (the Constitution's ruling, to be written once the Kernel confirms): each
/// row's lease (at most a day) runs from its OWN `claimed_at`, and a claim's
/// place in the fold is the `claimed_at` of the FIRST row of its supersedes
/// chain, so a renewal extends the lease and keeps the session's place. A
/// reader that does not hold the chain's first row waits on it
/// ([`AskError::Waiting`]). `None`: nobody holds the session, and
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
            // The session's place in the fold is the `claimed_at` of the
            // FIRST row of this row's supersedes chain; a reader not holding
            // that row waits on it.
            let first = match chain_first(&set, r) {
                Ok(f) => f,
                Err(lacks) => {
                    return Err(AskError::Waiting {
                        lacks: vec![lacks],
                        not_presentable: Vec::new(),
                    })
                }
            };
            let Some(placed) = uint(first, "claimed_at").and_then(ms_instant) else {
                continue;
            };
            claims.push(SessionClaim {
                occurrence_key_id: occ.to_owned(),
                claimed_at: placed,
            });
        }
    }
    Ok(resolve_claim(&claims))
}

/// [`session_holder`] over the live device keys of `identity` (its own
/// occurrences, `seats::devices_of`; for an agent, its live further keys,
/// [`super::agent_keys::keys_of_agent`]) and the identity's own key: what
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
    let devices = seats::devices_of(
        dir,
        &identity.to_owned(),
        false,
        crate::ask::seats::Reader::Everyone,
    )
    .await?;
    let mut keys: Vec<String> = devices.into_iter().map(|d| d.key).collect();
    keys.extend(
        super::agent_keys::keys_of_agent(dir, &identity.to_owned(), now_ms)
            .await?
            .into_iter()
            .filter(|k| k.live)
            .map(|k| k.key),
    );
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
/// duty seat, [`duty_holders`]), voiced by the OWNER and by the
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

/// One grant an owner made, as [`device_grants_by`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerGrant {
    /// The client key the grant is to (the row's `sub`).
    pub client: String,
    /// The grant, in force by the owner's side.
    pub grant: GrantInForce,
    /// The client has voiced the row too: only then is it in force TO the
    /// client ([`device_grants_to`] lists exactly these). A grant not yet
    /// voiced is listed with `false`, so the owner can see the offer pending.
    pub voiced_by_client: bool,
}

/// **THE DEVICE GRANTS AN OWNER HAS MADE** at `now_ms`, the mirror of
/// [`device_grants_to`]: the authored `delegates_to` rows whose proven author
/// is `owner` (voiced by the owner), not replaced by a later row of the owner,
/// none withdrawn, whose stated term holds, with the same exclusions (an owner
/// binding and an `infra:*` scope are no device grant). Unlike
/// [`device_grants_to`], a row the client has not voiced is listed, with
/// [`OwnerGrant::voiced_by_client`] false. Ordered by row id.
///
/// # Errors
/// [`AskError`] for a failed read.
pub async fn device_grants_by<D>(
    dir: &D,
    owner: &str,
    now_ms: u64,
) -> Result<Vec<OwnerGrant>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = dir
        .edition2_rows_authored_in_family(DELEGATES_TO_FAMILY, owner)
        .await
        .map_err(|e| AskError::Directory(Box::new(e)))?;
    let set = RowSet::gather(dir, &ids).await?;
    let mut out = Vec::new();
    for r in set.rows.values() {
        let scope = scope_of(r);
        let purpose = text(r, "delegation_purpose");
        if r.author.as_deref() != Some(owner)
            || r.family != DELEGATES_TO_FAMILY
            || r.row_type != attestation_type::DELEGATES_TO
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
        if !voiced_by(owner)
            || superseded_authored(&set, r)
            || now_ms < from
            || until.is_some_and(|u| now_ms >= u)
            || ended(dir, r).await?
        {
            continue;
        }
        out.push(OwnerGrant {
            client: r.sub.clone(),
            voiced_by_client: voiced_by(&r.sub),
            grant: GrantInForce {
                row: r.id,
                owner: owner.to_owned(),
                scope,
                purpose,
                valid_from_ms: from,
                valid_until_ms: until,
            },
        });
    }
    Ok(out)
}

// ------------------------------------------------------------ duty seats

/// The scopes of a community's duty seat (CC 2.7.5: "one seat with four
/// scopes"), the duties a conferral names.
pub const DUTY_SCOPES: [&str; 4] = ["moderate", "review", "slash", "takedown"];

/// **THE DUTY HOLDERS IN FORCE OVER A COMMUNITY** (CC 2.7.5, CC 4.5.4): for
/// each of [`DUTY_SCOPES`], the keys that hold it over the community `room`
/// (its group id), as the crate's seat law reads the room's concluded rows
/// (`seat::Seats::holders`): the founding record's `duty_holders`, each seat
/// a holder conferred by a strict majority of the duty holders (or by the
/// lone holder, with the new holder's own statement), each seat withdrawn by
/// a strict majority of the others, the holder concerned not counted, and a
/// seat ended with its holder's stay on the roster. Persist counts nothing
/// here.
///
/// # Errors
/// [`AskError`]: the room is not held ([`AskError::NoRoom`]), its set is
/// incomplete ([`AskError::Waiting`]), or a read failed.
pub async fn duty_holders<D>(
    dir: &D,
    room: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let gid = seats::group_id32(room).ok_or(AskError::NoRoom)?;
    let cr = seats::concluded_room(dir, &gid).await?;
    let obj: Obj<RowId, String> = Obj::Row(cr.room());
    Ok(cr.read(|st, _| {
        DUTY_SCOPES
            .iter()
            .map(|d| ((*d).to_owned(), st.holders(d, &obj, None)))
            .collect()
    }))
}

/// Does `key` hold `duty` over the community `room`? ([`duty_holders`].)
///
/// # Errors
/// As [`duty_holders`].
pub async fn holds_duty<D>(dir: &D, room: &str, key: &str, duty: &str) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(duty_holders(dir, room)
        .await?
        .get(duty)
        .is_some_and(|h| h.contains(key)))
}
