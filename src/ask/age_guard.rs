//! v63.5.0 (CIRISPersist#1368; CC 5.4.6, CC 3.4.13 Q5) -- **a minor's node is not
//! announced.**
//!
//! A node's owner binding placed at the commons makes its owner contactable by
//! people they do not know. A node that HOLDS a row placing the owner in a minor
//! band therefore drafts and voices no such binding, and serves one it holds to
//! no stranger. A node that holds no such row counts the binding as any other:
//! the age stays at `self`, and no other node is told it.
//!
//! Read here: the person's own `age_self_declared` rows. ANY standing minor
//! statement counts, whatever was stated later: whether a statement can be
//! corrected is not settled, and an announcement is not needed meanwhile. A
//! witness's `age_assurance` row is not read yet.
//!
//! What a refusal says is about a person's age: it is for the owner's own
//! session ([`TOKEN`]).

use std::collections::BTreeSet;

use ciris_verify_core::cde::Value;

use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError, Reader};
use crate::federation::edition2::emit::family_of_dimension;
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::RowId;
use crate::federation::{malformed_row, Error, FederationDirectory};
use crate::present::k5::audience::Placement;
use crate::present::{Key, PRow};

/// The refusal's token.
pub const TOKEN: &str = malformed_row::MINOR_OWNER_BINDING_AT_FEDERATION;

const SELF_DECLARED: &str = "age_self_declared:band:minor:v1";

/// Is `scope` the commons (`federation`, `species`, `biosphere`), as the
/// Kernel's placement reads the word?
fn at_the_commons(scope: Option<&str>) -> bool {
    scope
        .and_then(Placement::of_scope)
        .is_some_and(|p| p == Placement::Commons)
}

/// The owner (`author`) of a PUBLIC owner binding's payload; `None` for every
/// other row.
fn public_owner(payload: &Value) -> Option<String> {
    let text = |m: &str| payload.get_text(m).and_then(Value::as_text);
    let ours = family_of_dimension(crate::federation::types::owner_binding::DIMENSION);
    let family = text("dimension").and_then(family_of_dimension);
    (family.is_some() && family == ours && at_the_commons(text("cohort_scope")))
        .then(|| text("author").map(str::to_owned))
        .flatten()
}

/// Is `statement` a voice over an owner binding placed at the commons?
#[must_use]
pub fn is_public_binding_statement(statement: &[u8]) -> bool {
    statement_parts(statement).is_some_and(|(_, p)| public_owner(&p).is_some())
}

/// Is `row` an owner binding placed at the commons?
#[must_use]
pub fn is_public_binding(row: &PRow) -> bool {
    row.payload.as_ref().and_then(public_owner).is_some()
}

/// **The persons this node holds a standing minor statement of**: every key a
/// held, proven `age_self_declared` row with a minor band is about, where the
/// row is by that person, not withdrawn and not expired. One dated ahead of this
/// node's clock counts at once: the door takes a small lead, and a binding made
/// in that gap would stay announced. A row whose voice or withdrawal cannot be read yet places nobody: a stranger could
/// write one. The rows of the one family are read, never the store.
///
/// # Errors
/// Directory reads.
pub async fn minors_on_record<D>(dir: &D) -> Result<BTreeSet<Key>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    let Some(family) = family_of_dimension(SELF_DECLARED) else {
        return Ok(out);
    };
    let bad = |e: rows::Error| Error::Backend(format!("age_guard: {e}"));
    let now = crate::host::clock::now().timestamp_millis();
    for id in rows::rows_by_family(dir, &family).await.map_err(bad)? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await.map_err(bad)? else {
            continue;
        };
        if out.contains(&r.sub) {
            continue;
        }
        let Some(p) = r.payload.as_ref() else {
            continue;
        };
        let minor = p
            .get_text("dimension")
            .and_then(Value::as_text)
            .and_then(crate::federation::age::parse_age_band_fine_token)
            .is_some_and(crate::federation::age::AgeBandFine::is_minor);
        let expired = p
            .get_text("expires_at")
            .and_then(Value::as_u64)
            .is_some_and(|e| i64::try_from(e).is_ok_and(|e| e <= now));
        if !minor || expired {
            continue;
        }
        let theirs =
            crate::federation::age::signer_speaks_for(dir.as_dyn_directory(), &r, &r.sub).await;
        match theirs {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) if e.is_wait() => continue,
            Err(e) => return Err(e),
        }
        if matches!(
            crate::ask::withdrawals::withdrawn_held(dir, &r)
                .await
                .map_err(bad)?,
            Ok(None)
        ) {
            out.insert(r.sub.clone());
        }
    }
    Ok(out)
}

/// Is `owner` (a key, or the person it stands for) among `minors`?
async fn among<D>(dir: &D, minors: &BTreeSet<Key>, owner: &Key) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    if minors.is_empty() {
        return Ok(false);
    }
    if minors.contains(owner) {
        return Ok(true);
    }
    match seats::person_of_key(dir, owner, Reader::Everyone).await {
        Ok(Some(p)) if minors.contains(&p) => return Ok(true),
        Ok(Some(p)) => match seats::person_keys(dir, &p).await {
            Ok(keys) => return Ok(keys.iter().any(|k| minors.contains(k))),
            Err(AskError::Waiting { .. }) => {}
            Err(e) => return Err(Error::Backend(format!("age_guard: {e}"))),
        },
        Ok(None) | Err(AskError::Waiting { .. }) => {}
        Err(e) => return Err(Error::Backend(format!("age_guard: {e}"))),
    }
    Ok(false)
}

/// **Refuse to draft or voice a public owner binding of a minor**: `payload` is
/// the row's payload. `Ok(())` for every other row, with no read.
///
/// # Errors
/// [`TOKEN`] (`MalformedRow`); directory reads.
pub async fn refuse_payload<D>(dir: &D, payload: &Value) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some(owner) = public_owner(payload) else {
        return Ok(());
    };
    if among(dir, &minors_on_record(dir).await?, &owner).await? {
        return Err(Error::malformed_row(
            "owner_binding",
            TOKEN,
            "an owner binding at federation is not made for a person whose age statement on this \
             node is under 18 (CC 5.4.6)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// [`refuse_payload`] over an assembled statement.
///
/// # Errors
/// As [`refuse_payload`].
pub async fn refuse_statement<D>(dir: &D, statement: &[u8]) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    match statement_parts(statement) {
        Some((_, payload)) => refuse_payload(dir, &payload).await,
        None => Ok(()),
    }
}

/// Is the held row `row` a public owner binding of one of `minors`? It is kept
/// and served to no stranger.
///
/// # Errors
/// Directory reads.
pub async fn withheld<D>(dir: &D, minors: &BTreeSet<Key>, row: &RowId) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    if minors.is_empty() {
        return Ok(false);
    }
    let Loaded::Row(r) = rows::load_row_as_stored(dir, row)
        .await
        .map_err(|e| Error::Backend(format!("age_guard: {e}")))?
    else {
        return Ok(false);
    };
    match r.payload.as_ref().and_then(public_owner) {
        Some(owner) => among(dir, minors, &owner).await,
        None => Ok(false),
    }
}

/// One public owner binding of a node whose owner is placed in a minor band
/// there ([`crate::Engine::minor_announcements`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinorAnnouncement {
    /// The owner withdraws it now: another binding of theirs keeps the node.
    ToWithdraw {
        /// The public binding.
        binding: RowId,
    },
    /// It is the only binding its owner has with the node, so withdrawing it
    /// would leave the node without an owner. The owner signs one at `self`
    /// first.
    NeedsPrivateBinding {
        /// The public binding.
        binding: RowId,
    },
}

/// The public owner bindings of `node` to take back, in row order. Empty means
/// there is nothing to do; what could not be read is an error.
///
/// # Errors
/// Directory reads; a wait where the node's owner cannot be read yet.
pub async fn announcements_of<D>(dir: &D, node: &Key) -> Result<Vec<MinorAnnouncement>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let minors = minors_on_record(dir).await?;
    if minors.is_empty() {
        return Ok(Vec::new());
    }
    let live = live_bindings_of(dir, node).await?;
    let private = live.iter().any(is_private_binding);
    let mut out = Vec::new();
    for r in &live {
        if withheld(dir, &minors, &r.id).await? {
            out.push(if private {
                MinorAnnouncement::ToWithdraw { binding: r.id }
            } else {
                MinorAnnouncement::NeedsPrivateBinding { binding: r.id }
            });
        }
    }
    Ok(out)
}

/// Does `row`, a live owner binding, keep its owner the node's owner by itself:
/// not at the commons, and not addressed to one contact?
fn is_private_binding(row: &PRow) -> bool {
    row.payload.as_ref().is_some_and(|p| {
        let text = |m: &str| p.get_text(m).and_then(Value::as_text);
        text("cohort_scope").is_some()
            && !at_the_commons(text("cohort_scope"))
            && text("for_key_id").is_none()
    })
}

/// The live owner bindings of `node`, as the Kernel reads them.
///
/// # Errors
/// Directory reads; a wait ([`Error::is_wait`]) where the owner cannot be read
/// yet: never an empty answer.
async fn live_bindings_of<D>(dir: &D, node: &Key) -> Result<Vec<PRow>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let bad = |e: &dyn std::fmt::Display| Error::Backend(format!("age_guard: {e}"));
    let ids = rows::rows_about_in_family(
        dir,
        &ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX),
        node,
    )
    .await
    .map_err(|e| bad(&e))?;
    let live = match seats::owner_reading(dir, node, &ids, Reader::Everyone).await {
        Ok(r) => r.live,
        Err(e) => {
            return Err(crate::ask::wait_error::federation_error(
                e,
                "ask:minor_announcements",
                "minor_announcements: the node's owner",
            ))
        }
    };
    let mut out = Vec::new();
    for id in live {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await.map_err(|e| bad(&e))? {
            out.push(*r);
        }
    }
    Ok(out)
}
