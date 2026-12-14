//! v62.0.0 (VD-step1; CC 2.7.3, CC 2.7.5) — **one row-state verdict.**
//!
//! "Is this row concluded?" is answered HERE and nowhere else. Three defects
//! came from code answering it for itself:
//!
//! - a device's lone `identity:occurrence` bind voice was served to an
//!   anonymous reader because "no fold hold recorded" was read as
//!   "concluded" (I2415, RL-fix23);
//! - a `supersedes` landed over a target whose statement was KEPT but had
//!   not concluded (PIN-fix9d);
//! - a withdrawal verb answered `Ok(row id)` for a held statement as for a
//!   landed one (KR-fix21).
//!
//! Neither "no hold is recorded" nor "a statement is kept" says a row is
//! concluded: a lone voice is kept with no hold (`StatementOutcome::Voice`),
//! a voice whose re-run answers `Voice` has its earlier hold CLEARED
//! (`ingest::put_admitted_row`, fix3), and a row never folded here has no
//! fold state at all. A row is concluded when its plane's typed projection
//! holds it, read per plane below ([`row_state`]).
//!
//! The hold's REASON stays the fold's ([`super::fold::why_held`]); that API
//! answers "why does it conclude nothing", never "is it concluded".
//! `P/tools/no_inferred_conclusion.sh` keeps a `fold_held(..)` read, or a
//! `None` hold read as a conclusion, out of every other file.

use super::fold::{plane, HeldReason};
use super::names::RowId;
use crate::federation::{Error, FederationDirectory};

/// The state of a row on this node, as one verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowState {
    /// Concluded: its plane's typed projection holds it (an attestation row,
    /// the key plane's statement, an occurrence bind in the occurrence read
    /// model, a counted re-bind, a group / typed-final row whose door
    /// recorded its conclusion).
    Concluded,
    /// The fold holds it: kept, concluding nothing, for this reason.
    Held(HeldReason),
    /// A statement is kept under the id, but nothing concluded and no hold
    /// is recorded: a lone voice (a device's bind voice before its
    /// identity's), a cosign voice, a row this node has not folded.
    /// NOT concluded, NOT in force.
    KeptUnconcluded,
    /// No statement under the id here.
    Absent,
}

impl RowState {
    /// Is the row concluded here? The ONLY "concluded / in force / landed"
    /// answer persist reads off a row's state.
    #[must_use]
    pub fn is_concluded(&self) -> bool {
        matches!(self, Self::Concluded)
    }

    /// Is a statement kept under the id (concluded, held or neither)?
    #[must_use]
    pub fn is_kept(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// The hold, when the fold holds it.
    #[must_use]
    pub fn held(&self) -> Option<&HeldReason> {
        match self {
            Self::Held(h) => Some(h),
            _ => None,
        }
    }
}

/// **The state of `row_id` here** ([`RowState`]).
///
/// In order:
///
/// 1. a seat re-bind (`transport:canonical_rebind`): concluded when it
///    reaches its count NOW ([`super::transport_rebind::rebind_counted`]),
///    never by the fold's stored state (KR-fix2 rev 5); else the listed
///    hold ([`super::fold::why_held_listed`]);
/// 2. a recorded fold hold: [`RowState::Held`];
/// 3. an attestation row: concluded (the attestation, trust and typed
///    attestation planes' projection);
/// 4. no statement kept: a byte executor's row (plane `bytes`, no statement
///    of its own) with a fold state is concluded; anything else is
///    [`RowState::Absent`] (a purged row's statements are deleted with it);
/// 5. by the kept statement's family: a key-plane statement
///    (`key:record`, `key:revocation`) not held back is concluded (the key
///    plane's read model is exactly those); an `identity:occurrence` bind is
///    concluded when the occurrence it states is held in the occurrence read
///    model (its typed row; a lone voice is not; a retraction of the family
///    is not a bind and takes the next rule); any other family is
///    concluded when its door recorded the conclusion (a fold state with no
///    hold), else [`RowState::KeptUnconcluded`].
///
/// A genesis bundle OBJECT is not a row: its conclusion is Verify's
/// lineage reader's (`genesis::held_voices` hands it the voices).
///
/// # Errors
/// Directory reads.
pub async fn row_state<F>(dir: &F, row_id: &RowId) -> Result<RowState, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62.0.0: the kernel decides. Nothing derived is stored at admission, so
    // the state is read from the held rows: a key record or revocation the
    // door kept is in force on the key plane; any other row is the seat
    // lane's conclusion (`ask::seats::row_concluded`, the crate's
    // `concluded_id`). A row that does not conclude is held for what it
    // lacks (`ask::admit::lacks`), named in `detail`.
    let mut voices = dir.edition2_voices(row_id).await?;
    // One order on every backend: the voices of a row are read in the order
    // of their statement ids, not of the store's own (a row's voices all
    // share its row id, so which one is `own` must not depend on storage).
    voices.sort_by_key(|st| super::receipts::statement_id_of(st));
    let own = voices
        .iter()
        .find(|st| RowId::of_statement(st) == Some(*row_id))
        .or_else(|| voices.first());
    let Some(own) = own else {
        return Ok(RowState::Absent);
    };
    let family = super::emit::family_of_statement(own.as_slice())
        .map(|(f, _)| f)
        .unwrap_or_default();
    let is = |f: &str| {
        family == f || family == ciris_verify_core::namespace_match::family_id(f).as_str()
    };
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    // The door first: a statement it still holds on a key (no key record
    // of the signer covers its instant, or the key is not yet proven of its
    // issuer) is held whatever the seat lane concludes over its rows.
    let held_row = |reason: String, detail: String| {
        RowState::Held(super::fold::HeldReason {
            row_id: *row_id,
            family: family.clone(),
            tier: String::new(),
            replicated: false,
            plane: String::new(),
            reason,
            detail,
            since_us: 0,
        })
    };
    if let Some((reason, detail)) = key_wait_of(dir, own, now_ms).await {
        return Ok(held_row(reason, detail));
    }
    if is(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY)
        || is(super::liveness::KEY_REVOCATION_FAMILY)
    {
        return Ok(RowState::Concluded);
    }
    match crate::ask::seats::row_reading(dir, row_id).await {
        Ok(crate::ask::seats::RowReading::Concluded) => return Ok(RowState::Concluded),
        // CC 3.2 (K39): the Kernel's `location::admits_member` says the
        // version concludes nothing; held, by name.
        Ok(crate::ask::seats::RowReading::GeographicMemberUnlocated) => {
            return Ok(RowState::Held(super::fold::HeldReason {
                row_id: *row_id,
                family,
                tier: String::new(),
                replicated: false,
                plane: String::new(),
                reason: super::fold::reason::gc5::GEOGRAPHIC_MEMBER_UNLOCATED.to_owned(),
                detail: "a geographic room's version adds a member the Kernel's \
                         `location::admits_member` does not admit: no in-force location \
                         proof inside the constraint cell is cited for it"
                    .to_owned(),
                since_us: 0,
            }))
        }
        Ok(crate::ask::seats::RowReading::NotConcluded)
        | Err(crate::ask::seats::AskError::Waiting { .. }) => {}
        Err(_) => return Ok(RowState::KeptUnconcluded),
    }
    // Not concluded: a voice other than `own` may be the one waiting on a key
    // (the pipeline's voice on an owner's binding). Every voice answers, so
    // the row's wait does not depend on which voice a store lists first.
    for other in voices.iter().filter(|st| !std::ptr::eq(*st, own)) {
        if let Some((reason, detail)) = key_wait_of(dir, other, now_ms).await {
            return Ok(held_row(reason, detail));
        }
    }
    let lacks = crate::ask::admit::lacks(dir, row_id).await?;
    if lacks.is_empty() {
        return Ok(RowState::KeptUnconcluded);
    }
    Ok(RowState::Held(super::fold::HeldReason {
        row_id: *row_id,
        family,
        tier: String::new(),
        replicated: false,
        plane: String::new(),
        reason: "waits_on_rows".to_owned(),
        detail: lacks.iter().map(RowId::hex).collect::<Vec<_>>().join(","),
        since_us: 0,
    }))
}

/// v62.0.0 (RL-fix23, moved here by VD-step1) — **is the occurrence this
/// `identity:occurrence` bind states held in the occurrence read model?**
/// The bind's typed row is the occurrence row `(identity_key_id,
/// occurrence_key_id)` at the bind's own `asserted_at`; a lone device voice
/// never writes it. `false` for a statement that does not read as a bind.
///
/// # Errors
/// Directory reads.
async fn occurrence_bind_held<F>(dir: &F, statement: &[u8]) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    use ciris_verify_core::cde::Value;
    let Some((_, payload)) = super::liveness::statement_parts(statement) else {
        return Ok(false);
    };
    let text = |k: &str| payload.get_text(k).and_then(Value::as_text);
    let (Some(identity), Some(occurrence), Some(at)) = (
        text("identity_key_id"),
        text("occurrence_key_id"),
        payload.get_text("asserted_at").and_then(Value::as_u64),
    ) else {
        return Ok(false);
    };
    Ok(dir
        .list_identity_occurrences_by_occurrence_key(occurrence)
        .await?
        .iter()
        .any(|o| {
            o.identity_key_id == identity
                && u64::try_from(o.asserted_at.timestamp_millis()).ok() == Some(at)
        }))
}

/// The key a held statement waits on, by the door's own recheck: a covering
/// record (`waits_on_key`) or a key not yet of its issuer
/// (`key_not_yet_of_iss`), with the detail; `None` when it waits on neither.
async fn key_wait_of<F>(dir: &F, statement: &[u8], now_ms: u64) -> Option<(String, String)>
where
    F: FederationDirectory + ?Sized,
{
    let sid = super::receipts::statement_id_of(statement)?;
    let concluded = crate::ask::concluded::SeatsConcluded::new(dir.as_dyn_directory());
    let Ok(crate::ask::admit::Admitted::Held {
        waits_on_key,
        key_not_yet_of_iss,
        ..
    }) = crate::ask::admit::recheck(dir, &sid, &concluded, now_ms).await
    else {
        return None;
    };
    if let Some(w) = waits_on_key {
        Some(("waits_on_key".to_owned(), format!("{w:?}")))
    } else {
        key_not_yet_of_iss.map(|k| ("key_not_yet_of_iss".to_owned(), format!("{k:?}")))
    }
}
