//! v62.0.0 (wave V1, CC 2.6.1.9) — **counting edition-2 voices**.
//!
//! In edition 2 a co-signature is not a member of the row's envelope: it is
//! a separate VOICE, an edition-2 statement over the same payload, so the
//! same row id, held in `ceg_statements`. A gate that counted the earlier
//! form's `additional_scrubs` (re-verified over the JSON envelope) counts 0
//! for an edition-2 row, and every quorum fails. The gates count here
//! instead.
//!
//! Every held voice was verified at its door before it was kept
//! ([`ingest::put_statement`](super::ingest::put_statement),
//! [`ingest::apply_replicated_statement`](super::ingest::apply_replicated_statement),
//! T1's group door), so nothing here re-verifies a signature: it reads the
//! signer's `iss`, `kid` and the payload's `asserted_at` from the held bytes.

use std::collections::BTreeSet;

use super::door::AdmittedRow;
use super::liveness::statement_parts;
use super::names::RowId;
use super::Digest32;
use crate::federation::types::Attestation;
use crate::federation::{Error, FederationDirectory};

/// One held voice of a row: one signer's edition-2 statement over the row's
/// payload, as `ceg_statements` holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voice {
    /// The CWT `iss`: the signer's identity-ref (a person; a second device
    /// of the same person shares it).
    pub iss: String,
    /// The signing key's thumbprint (protected header label 4).
    pub kid: Digest32,
    /// The payload's `asserted_at`, POSIX ms (the same for every voice of
    /// one row id, since the payload is).
    pub asserted_at_ms: u64,
}

/// The voice a held statement states, if it is a row statement of exactly
/// `row_id`. Anything else held under the id (an object voice, bytes that do
/// not decode) is not a voice of the row and is skipped.
fn voice_of(statement: &[u8], row_id: &RowId) -> Option<Voice> {
    if RowId::of_statement(statement)? != *row_id {
        return None;
    }
    let (protected, payload) = statement_parts(statement)?;
    let iss = protected.get_int(15)?.get_int(1)?.as_text()?.to_owned();
    let kid = <[u8; 32]>::try_from(protected.get_int(4)?.as_bytes()?).ok()?;
    let asserted_at_ms = payload.get_text("asserted_at")?.as_u64()?;
    Some(Voice {
        iss,
        kid,
        asserted_at_ms,
    })
}

/// **Every held voice of `row_id`**, one per held statement, in
/// statement-id order (the backends' `ORDER BY statement_id`). A held
/// statement that is not a row statement of exactly `row_id` is skipped,
/// never counted.
///
/// # Errors
/// Directory read failures.
pub async fn voices_of_row<F>(dir: &F, row_id: &RowId) -> Result<Vec<Voice>, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62.0.0 (wave G0) — a fold that counts these voices read this row:
    // a later voice of it re-folds that fold (`edition2::fold`).
    super::fold::reads(super::fold::Dep::Row(*row_id));
    let mut out: Vec<Voice> = dir
        .edition2_voices(row_id)
        .await?
        .iter()
        .filter_map(|st| voice_of(st, row_id))
        .collect();
    // v62.0.0 (wave V1b) — the voice the door is offering now, while it
    // re-runs a counted row's gates ([`put_counted_row`]): verified at the
    // door, counted with the held ones, kept only if the row lands or waits.
    // v62.0.0 (wave G0) — the attempt is the fold's (`fold::attempt`).
    if let Some(v) = super::fold::offered_voice(row_id) {
        out.push(v);
    }
    Ok(out)
}

/// The edition-2 row id of a row that carries its statement (it is stored
/// under its row id, as lowercase hex). `None` for an earlier-form row.
#[must_use]
pub fn carried_row_id(row: &Attestation) -> Option<RowId> {
    row.attestation_envelope
        .get(super::ingest::STATEMENT_MEMBER)?;
    let b = hex::decode(&row.attestation_id).ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok().map(RowId)
}

/// The voice of the statement `row` carries (its first voice, the one the
/// row was admitted on; the attestation door re-verified it through
/// [`ingest::verify_carried`](super::ingest::verify_carried)). `None` for an
/// earlier-form row.
///
/// The row's admission gates run BEFORE its first statement is kept in
/// `ceg_statements` (`ingest::put_admitted_row`), so a gate that counts a row
/// it is admitting reads this voice from the row, not from the store.
#[must_use]
pub fn carried_voice(row: &Attestation) -> Option<Voice> {
    let row_id = carried_row_id(row)?;
    let h = row
        .attestation_envelope
        .get(super::ingest::STATEMENT_MEMBER)?
        .as_str()?;
    voice_of(&hex::decode(h).ok()?, &row_id)
}

/// v62.0.0 (SL-fix3a) — does `row` carry a COUNTED statement (one whose
/// payload states no `author`: each signer is one voice over it, CC 2.6.1.3 /
/// 2.6.1.9)? `false` for an authored statement and for a row carrying none.
#[must_use]
pub fn carried_is_counted(row: &Attestation) -> bool {
    super::emit::carried_statement(row)
        .and_then(|st| {
            super::liveness::statement_parts(&st).map(|(_, p)| p.get_text("author").is_none())
        })
        .unwrap_or(false)
}

/// The DISTINCT signers (`iss`) among `row_id`'s voices that are members of
/// `roster` (identity-refs, as the typed group rows hold them).
///
/// # Errors
/// Directory read failures.
pub async fn roster_voices<F>(
    dir: &F,
    row_id: &RowId,
    roster: &[String],
) -> Result<BTreeSet<String>, Error>
where
    F: FederationDirectory + ?Sized,
{
    Ok(voices_of_row(dir, row_id)
        .await?
        .into_iter()
        .map(|v| v.iss)
        .filter(|iss| roster.iter().any(|m| m == iss))
        .collect())
}

/// Every distinct signer (`iss`) of a statement-carrying `row`: its held
/// voices and its own carried voice, with no roster filter (the kernel's
/// owner seat reads the full voice set). Empty for an earlier-form row.
///
/// # Errors
/// Directory read failures.
pub async fn row_voice_issuers<F>(dir: &F, row: &Attestation) -> Result<BTreeSet<String>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let Some(row_id) = carried_row_id(row) else {
        return Ok(BTreeSet::new());
    };
    let mut out: BTreeSet<String> = voices_of_row(dir, &row_id)
        .await?
        .into_iter()
        .map(|v| v.iss)
        .collect();
    if let Some(v) = carried_voice(row) {
        out.insert(v.iss);
    }
    Ok(out)
}

/// v62.0.0 (KR-fix2 rev 3) — every voice of a statement-carrying `row` with
/// its signed instant: its held voices and its own carried voice (the one at
/// the door now), no roster filter. Empty for an earlier-form row. The
/// reader of a count that judges each voice by its own `asserted_at`
/// (`trust_root_group::voices_before_successor`).
///
/// # Errors
/// Directory read failures.
pub async fn row_voices<F>(dir: &F, row: &Attestation) -> Result<Vec<Voice>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let Some(row_id) = carried_row_id(row) else {
        return Ok(Vec::new());
    };
    let mut out = voices_of_row(dir, &row_id).await?;
    if let Some(v) = carried_voice(row) {
        if !out.iter().any(|h| h.iss == v.iss && h.kid == v.kid) {
            out.push(v);
        }
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────
//  The counted-row hold (wave V1b)
// ─────────────────────────────────────────────────────────────────────────

/// **A gate found the row's voices short of its quorum.** Called by a gate,
/// structurally, right before it returns its shortfall refusal, so the door
/// keeps the voice and answers `Pending` instead of refusing it
/// ([`put_counted_row`]). A no-op outside the door's attempt (the earlier
/// form, a read, a replayed check): there the refusal stands.
///
/// v62.0.0 (wave G0) — one fold condition among others: the attempt is
/// held with reason [`count_short`](super::fold::reason::COUNT_SHORT).
pub(crate) fn note_short() {
    super::fold::note(super::fold::reason::COUNT_SHORT);
}
