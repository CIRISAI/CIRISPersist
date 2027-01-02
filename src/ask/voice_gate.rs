//! v62.8.0 — **a row is presented from its proven statements** (CC 2.6.1.7,
//! CC 2.6.1.8 step 8).
//!
//! A held statement is a voice of its `iss` only when it is PROVEN: its
//! signature verifies under the key of its `kid`, and `kid` is a key of its
//! `iss`. The door keeps a statement before judging its signer (held, never
//! refused); this gate is the one place a reader asks whether a kept statement
//! is a voice yet ([`crate::ask::rows::load_row`] calls [`is_proven`] for each
//! held statement of a row). An unproven statement stays stored and counts
//! from the first read after its proof is held.
//!
//! The proof is [`crate::ask::admit::voice_is_proven`]: Verify's statement
//! reading over the door's key directory. It reads raw statements only.
//!
//! # Memo
//!
//! Answers are remembered in the kept state of ONE store
//! ([`crate::ask::rows::Kept`]), never process-wide: two stores in one
//! process hold different proofs of the same statement.
//!
//! - A PROVEN statement id is carried from one generation of the store to the
//!   next: a proof reads key records and occurrences, and holding more of
//!   them never takes a proof away.
//! - An UNPROVEN answer is kept for the generation it was read at only: any
//!   statement stored (here or by another process) is a new generation, and
//!   the proof is asked again.
//! - So is, since v63.11.0, the proof of a statement that a second device signed
//!   for its person in a room, as long as a row that comes can still say that
//!   the key speaks there for itself ([`Proof::HoldsForNow`]). The row is kept
//!   in no memory until then, and no reading that read it is.
//!
//! A read outside a read door's kept state uses the store's own at its
//! generation now (one generation read); a directory that keeps no generation
//! runs the proof each time.

use crate::ask::admit::Proof;
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::FederationDirectory;

tokio::task_local! {
    /// Fixture seam: statements read as stored in one task.
    static AS_STORED: ();
}

/// Fixture seam (`#[doc(hidden)]`): run `f` with every held statement read
/// as a voice, the loader of 62.7.0 ([`crate::ask::rows::load_row_as_stored`]
/// for every read of the task). For test fixtures that write rows at the
/// store, below the door, under identities no key record can prove; a host
/// has no use for it. It reaches nothing outside the task that calls it.
#[doc(hidden)]
pub async fn fixture_voices_as_stored<F: std::future::Future>(f: F) -> F::Output {
    AS_STORED.scope((), f).await
}

/// Whether this task reads every statement as stored ([`fixture_voices_as_stored`]).
pub(crate) fn as_stored() -> bool {
    AS_STORED.try_with(|()| ()).is_ok()
}

/// v63.4.0 — the rules a kept proof was run under (`local_voice_proofs`): the
/// CIRISVerify release whose reader proved it, and the revision of this
/// module's own reading ([`crate::ask::admit::voice_reading`]). Change it with
/// either, and every proof is run once more.
pub const PROOF_RULES: &str = "verify-27.6.0/2";

/// **Is this held statement a voice?** `kept` is where the answer is
/// remembered ([`crate::ask::rows::proof_state`]).
///
/// # Errors
/// A directory read failure of the proof.
pub async fn is_proven<D>(
    dir: &D,
    kept: Option<&crate::ask::rows::Kept>,
    voice: &AdmittedRow,
) -> Result<bool, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(proof_of(dir, kept, voice).await? != Proof::No)
}

/// [`is_proven`], and whether the answer is good beyond this state of the store.
pub(crate) async fn proof_of<D>(
    dir: &D,
    kept: Option<&crate::ask::rows::Kept>,
    voice: &AdmittedRow,
) -> Result<Proof, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    if as_stored() {
        return Ok(Proof::Holds);
    }
    if let Some(known) = kept.and_then(|k| k.proof_known(&voice.statement_id)) {
        crate::ask::counters::bump(&crate::ask::counters::PROOF_MEMO_HITS);
        return Ok(known);
    }
    crate::ask::counters::bump(&crate::ask::counters::PROOFS_RUN);
    // A proof that holds holds for good, and the row says so where one does not yet
    // ([`crate::ask::rows::Reads`]).
    let proof = crate::ask::rows::apart(|| crate::ask::admit::voice_proof(dir, &voice.bytes));
    let proof = crate::ask::rows::unnoted(proof).await?;
    if proof == Proof::No {
        crate::ask::counters::bump(&crate::ask::counters::PROOFS_UNPROVEN);
    }
    if let Some(k) = kept {
        match proof {
            Proof::Holds => k.proof_note(voice.statement_id, true),
            Proof::HoldsForNow => k.proof_note_for_now(voice.statement_id),
            Proof::No => k.proof_note(voice.statement_id, false),
        }
        k.proofs_write(dir, crate::ask::rows::PROOFS_BATCH).await;
    }
    Ok(proof)
}

/// **Why a row reads or does not**: each held statement of `row_id` with
/// its [`VoiceReading`](crate::ask::admit::VoiceReading), computed now (no
/// memo). Empty where the row is not held. For a host that expected a row
/// to read: a statement that is not `Proven` is stored and is no part of any
/// reading until what it names is held.
///
/// # Errors
/// A directory read failure.
pub async fn why<D>(
    dir: &D,
    row_id: &crate::federation::edition2::names::RowId,
) -> Result<Vec<([u8; 32], crate::ask::admit::VoiceReading)>, crate::federation::Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for bytes in dir.edition2_voices(row_id).await? {
        let Ok((statement_id, _)) = crate::ask::admit::ids_of(&bytes) else {
            continue;
        };
        out.push((
            statement_id,
            crate::ask::admit::voice_reading(dir, &bytes).await?,
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod proof_rules_tests {
    /// The rules a proof is kept under name the CIRISVerify release pinned: a
    /// new pin proves every row once more.
    #[test]
    fn the_proof_rules_name_the_pinned_verify() {
        let manifest = include_str!("../../Cargo.toml");
        let line = manifest
            .lines()
            .find(|l| l.starts_with("ciris-verify-core") && l.contains("tag = \"v"))
            .expect("the pin");
        let tag = line.split("tag = \"v").nth(1).expect("tag");
        let tag = tag.split('"').next().expect("tag");
        assert!(
            super::PROOF_RULES.starts_with(&format!("verify-{tag}/")),
            "PROOF_RULES is {} and Cargo.toml pins v{tag}",
            super::PROOF_RULES
        );
    }
}
