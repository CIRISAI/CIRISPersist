//! v62.0.0 (slice J0, CIRISPersist#1274) — **the edition-2 key plane's read
//! models in the earlier store.**
//!
//! An edition-2 key lives in `ceg_statements` (its `key:record`s and
//! `key:revocation`s), and every edition-2 gate reads it from there through
//! [`HeldKeys`]. The earlier store still has readers of its own: the
//! attestation signer FKs (`federation_attestations.attesting_key_id` and
//! `scrub_key_id` → `federation_keys`), `lookup_public_key`, and the ~30
//! `revocations_for` / `revocations_for_subject` readers. This module keeps
//! one projection of each edition-2 key for them:
//!
//! - **the key** → `federation_keys`, `edition = 2`, keyed by its
//!   identity-ref ([`KeyProjection`]);
//! - **its honoured revocations** → `federation_revocations`
//!   ([`RevocationProjection`]): exactly the ones [`HeldKeys::liveness`]
//!   honours ([`HeldKeys::honoured_revocations`]).
//!
//! **One fold.** The projection is DERIVED from the held key plane every
//! time ([`project_key`]), through the same [`HeldKeys`] the gates read
//! ([`HeldKeys::valid_records`], [`HeldKeys::honoured_revocations`]). No
//! edition-2 gate reads the projection back: a corrupted projected row
//! changes no edition-2 verdict (I2006).
//!
//! **Cross-form standing is refused by name** ([`refuse_edition2_signer`],
//! [`refuse_edition2_projection`]): an earlier-form verification (a JSON row,
//! a JSON key registration, a plane object signed over its JCS image) whose
//! signer is an edition-2 key is `earlier_form_signer_is_edition2`. The
//! projected row is a read model, never a key an earlier-form signature can
//! be checked against (CC 2.6.1.12).

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{is_identity_ref, Digest32};
use sha2::Digest as _;

use super::door::PLANE;
use super::ingest::STATEMENT_MEMBER;
use super::liveness::ValidRecord;
use crate::federation::{malformed_row, Error, FederationDirectory};

/// The `federation_keys.edition` of an edition-2 projection.
pub const EDITION_TWO: i16 = 2;

/// The `federation_keys.edition` of an earlier-form key.
pub const EDITION_ONE: i16 = 1;

/// v63.0.0 (V313) — the envelope member a slim edition-2 key row carries
/// in place of the statement: the record statement's row id, 64 lowercase
/// hex. The statement itself is the `ceg_statements` row of that id. A
/// Samsung SM-G998U measured the fat form at about 16 KB per key (the
/// payload hex JSON, the whole statement hex, and the composite signature in
/// base64, each a copy of bytes the statement row already holds).
pub const STATEMENT_ROW_MEMBER: &str = "ceg_statement_row";

/// The slim `registration_envelope` of an edition-2 key row (v63.0.0):
/// `{"ceg_statement_row": "<record row id, hex>"}`. Serialized compact it is
/// byte-identical to what the V313 migration writes, so a re-projection of an
/// already-slim row changes nothing.
#[must_use]
pub fn slim_key_envelope(record_row_id: &[u8; 32]) -> serde_json::Value {
    serde_json::json!({ STATEMENT_ROW_MEMBER: hex::encode(record_row_id) })
}

/// The projection of an edition-2 key into `federation_keys`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyProjection {
    /// The key's identity-ref (`key_id` and `identity_ref`).
    pub key_id: String,
    /// The composite's Ed25519 half (32 bytes), standard base64.
    pub pubkey_ed25519_base64: String,
    /// The composite's ML-DSA-65 half (1952 bytes), standard base64.
    pub pubkey_ml_dsa_65_base64: String,
    /// The record's identity set, comma-joined (the earlier store's form).
    pub identity_type: String,
    /// The earliest `asserted_at` among the key's valid records.
    pub valid_from: DateTime<Utc>,
    /// The greatest end among them; `None` when one states no end.
    pub valid_until: Option<DateTime<Utc>>,
    /// The projected record's payload projection plus its statement (the
    /// mapping [`attestation_of`] gives a row). **Not what is stored:** the
    /// row is written slim ([`slim_key_envelope`]), so this derived envelope
    /// is the in-memory form only.
    pub registration_envelope: serde_json::Value,
    /// SHA-256 of the DERIVED envelope's JCS image, hex. Stored as is, so on
    /// the row it is not the hash of the stored (slim) envelope and is not
    /// recomputable from it.
    pub original_content_hash: String,
    /// The record statement's composite signature, standard base64. Not
    /// stored: the row's column is `''` (the statement row holds it).
    pub scrub_signature_classical: String,
    /// The record's signer (its `iss`).
    pub scrub_key_id: String,
    /// The record's `asserted_at`. Also the row's `pqc_completed_at`: the
    /// composite carries its ML-DSA-65 half, so nothing is pending, and the
    /// earlier store's PQC sweep (`list_hybrid_pending_keys`) never offers
    /// a projection.
    pub scrub_timestamp: DateTime<Utc>,
    /// The record row's id, hex.
    pub persist_row_hash: String,
    /// `{hardware_class, pq_custody, chain}` from the record's payload, the
    /// chain as hex DER, leaf first.
    pub attestation_evidence: serde_json::Value,
    /// The projected record row's id.
    pub record_row_id: Digest32,
    /// The key's kid (thumbprint).
    pub kid: Digest32,
}

/// The projection of an honoured edition-2 `key:revocation` into
/// `federation_revocations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationProjection {
    /// The revocation row's id, hex.
    pub revocation_id: String,
    /// The revoked key's identity-ref.
    pub revoked_key_id: String,
    /// The revoker's identity-ref.
    pub revoking_key_id: String,
    /// The payload's `reason`, if any.
    pub reason: Option<String>,
    /// The revocation's `asserted_at`.
    pub revoked_at: DateTime<Utc>,
    /// `revoked_after`, or `asserted_at` when it states none.
    pub effective_at: DateTime<Utc>,
    /// The payload's `revoked_after`, if any.
    pub revoked_after: Option<DateTime<Utc>>,
    /// The payload projection plus the statement.
    pub revocation_envelope: serde_json::Value,
    /// SHA-256 of the envelope's JCS image, hex.
    pub original_content_hash: String,
    /// The statement's composite signature, standard base64.
    pub scrub_signature_classical: String,
    /// The revoker's identity-ref.
    pub scrub_key_id: String,
    /// The revocation's `asserted_at`.
    pub scrub_timestamp: DateTime<Utc>,
    /// The revocation row's id, hex.
    pub persist_row_hash: String,
    /// SHA-256 of the revoked key's raw Ed25519 half, lowercase hex: the
    /// subject `revocations_for` resolves.
    pub revoked_key_sha256_ed25519_raw: String,
}

/// What one projection writes, in order: the keys (the subject, then any
/// revoker it names), then the revocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectionSet {
    /// Upserted into `federation_keys`.
    pub keys: Vec<KeyProjection>,
    /// Inserted into `federation_revocations`, once each.
    pub revocations: Vec<RevocationProjection>,
}

fn instant(ms: u64) -> Result<DateTime<Utc>, Error> {
    i64::try_from(ms)
        .ok()
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .ok_or_else(|| {
            Error::malformed_row(
                PLANE,
                malformed_row::EDITION2_STATEMENT_INVALID,
                "malformed:instant (out of range)",
            )
        })
}

/// v62.0.0 (wave W1b; CC 4.2.2.1) — the key record's custody evidence as the
/// read model carries it: an object with only the members the record states
/// (`hardware_class` and `pq_custody` as text; `chain` as hex DER, leaf
/// first, only when non-empty), in the shape the deleted hardware policy parsed. An absent
/// member is ABSENT, never `null`; a record with no `attestation_evidence`
/// projects `null` (no evidence).
#[must_use]
pub fn attestation_evidence_of(payload: &Value) -> serde_json::Value {
    let Some(ev) = payload.get_text("attestation_evidence") else {
        return serde_json::Value::Null;
    };
    let mut out = serde_json::Map::new();
    for member in ["hardware_class", "pq_custody"] {
        if let Some(t) = ev.get_text(member).and_then(Value::as_text) {
            out.insert(member.to_owned(), serde_json::Value::String(t.to_owned()));
        }
    }
    let chain: Vec<serde_json::Value> = ev
        .get_text("chain")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_bytes)
                .map(|b| serde_json::Value::String(hex::encode(b)))
                .collect()
        })
        .unwrap_or_default();
    if !chain.is_empty() {
        out.insert("chain".to_owned(), serde_json::Value::Array(chain));
    }
    serde_json::Value::Object(out)
}

/// The record a key's projection names: the one with the greatest end (no
/// end is greatest), then the latest `asserted_at`, then the greatest row id.
fn projected_record(valid: &[ValidRecord]) -> Option<&ValidRecord> {
    valid.iter().max_by(|a, b| {
        let end = |v: &ValidRecord| v.record.valid_until.unwrap_or(u64::MAX);
        end(a)
            .cmp(&end(b))
            .then(a.record.asserted_at.cmp(&b.record.asserted_at))
            .then(a.row_id.cmp(&b.row_id))
    })
}

/// v62.0.3 (CIRISServer#915; restored from v62.0.0 slice J0's `project_key`,
/// deleted with its caller by the v62 delete lane, 763fc718) — **project the
/// key `kid` into `federation_keys`** from its held `key:record` statements:
/// the records signed by `kid` itself that keep the end rule (Verify's
/// `check_key_record`), the one with the greatest end (then the latest
/// `asserted_at`, then the greatest row id) mapped as a row is
/// ([`super::ingest::attestation_of`]), its window the union of theirs.
///
/// Storage only: the earlier store's readers (the attestation signer FKs,
/// `lookup_public_key`, the hard_case door's attester) read the row; no
/// edition-2 gate reads it back. The door ([`super::ingest::put_statement`])
/// runs it for every `key:record` it keeps. Honoured revocations
/// (`federation_revocations`) are NOT projected: which revocations are
/// honoured is a reading over several rows, now the kernel's key lane.
///
/// `Ok(None)` (nothing written) when no held record of `kid` qualifies.
///
/// # Errors
/// Directory failures; a held record whose mapping does not build;
/// [`Error::Conflict`] when `key_id` is held by an earlier-form row.
pub async fn project_recorded_key<F>(
    dir: &F,
    kid: &Digest32,
) -> Result<Option<KeyProjection>, Error>
where
    F: FederationDirectory + ?Sized,
{
    use ciris_verify_core::edition2::identity_ref;
    use ciris_verify_core::edition2::keys::{check_key_record, KEY_RECORD_FAMILY};
    let iref = identity_ref(kid);
    let mut valid: Vec<ValidRecord> = Vec::new();
    for st in dir
        .edition2_statements_about(KEY_RECORD_FAMILY, &iref)
        .await?
    {
        if super::ingest::statement_kid(&st) != Some(*kid) {
            continue;
        }
        let Some((_, payload)) = super::liveness::statement_parts(&st) else {
            continue;
        };
        let Ok(record) = check_key_record(&payload) else {
            continue;
        };
        let Some(row) = super::names::RowId::of_statement(&st) else {
            continue;
        };
        if record.kid != *kid {
            continue;
        }
        valid.push(ValidRecord {
            record,
            row_id: row.0,
            signer: *kid,
            statement: st,
        });
    }
    // A record the key made itself is chosen whenever there is one: its
    // `scrub_key_id` is the key itself, so the foreign key holds. A key with
    // only records issued by another identity is projected once that issuer's
    // key is in the table; until then nothing is written and nothing fails,
    // so a complete row is never refused for a waiting one.
    let made_by = |v: &ValidRecord| {
        crate::ask::rows::decode_statement(&v.statement)
            .ok()
            .map(|a| a.iss)
    };
    let own: Vec<ValidRecord> = valid
        .iter()
        .filter(|v| made_by(v).as_deref() == Some(iref.as_str()))
        .cloned()
        .collect();
    let candidates: Vec<ValidRecord> = if own.is_empty() {
        let mut held = Vec::new();
        for v in &valid {
            if let Some(iss) = made_by(v) {
                if dir.lookup_public_key(&iss).await?.is_some() {
                    held.push(v.clone());
                }
            }
        }
        held
    } else {
        own
    };
    let Some(chosen) = projected_record(&candidates) else {
        return Ok(None);
    };
    let admitted = crate::ask::rows::decode_statement(&chosen.statement).map_err(|why| {
        Error::Backend(format!(
            "key projection: a held record does not decode: {why}"
        ))
    })?;
    let mapped = super::ingest::attestation_of(
        &admitted,
        crate::federation::types::attestation_tier::FEDERATION,
    )?;
    let valid_from = valid
        .iter()
        .map(|v| v.record.asserted_at)
        .min()
        .unwrap_or(chosen.record.asserted_at);
    let valid_until = if valid.iter().any(|v| v.record.valid_until.is_none()) {
        None
    } else {
        valid.iter().filter_map(|v| v.record.valid_until).max()
    };
    let (mldsa, ed) = super::composite::key_halves(&chosen.record.key).ok_or_else(|| {
        Error::Backend(format!(
            "key {iref} is not a {}-byte composite",
            ciris_crypto::composite::PUBLIC_KEY_LEN
        ))
    })?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let key = KeyProjection {
        key_id: iref,
        pubkey_ed25519_base64: b64.encode(ed),
        pubkey_ml_dsa_65_base64: b64.encode(mldsa),
        identity_type: chosen.record.identity_type.join(","),
        valid_from: instant(valid_from)?,
        valid_until: valid_until.map(instant).transpose()?,
        registration_envelope: mapped.attestation_envelope,
        original_content_hash: mapped.original_content_hash,
        scrub_signature_classical: mapped.scrub_signature_classical,
        scrub_key_id: admitted.iss.clone(),
        scrub_timestamp: instant(admitted.asserted_at_ms)?,
        persist_row_hash: admitted.row_id.hex(),
        attestation_evidence: attestation_evidence_of(&admitted.payload),
        record_row_id: chosen.row_id,
        kid: *kid,
    };
    dir.upsert_edition2_key_projection(&ProjectionSet {
        keys: vec![key.clone()],
        revocations: Vec::new(),
    })
    .await?;
    Ok(Some(key))
}

/// v62.0.3 (CIRISServer#915; the Kernel's answers K36, K45) — **project
/// `kid`'s revocations into `federation_revocations`**: the revocation
/// entries of the crate's `key_end::key_ends(c, kid, roster)`
/// ([`crate::ask::seats::key_ends_of`]: the key lane and the person's self
/// roster under the one key view every seat answer reads; `roster` is
/// `seat::self_roster_ends`, the set `KeyReading::roster` takes): each a
/// `key:revocation` signed by the key itself that no unvoided rotation stands
/// in the way of, with its bound: `revoked_after` as stated, `None` for a
/// revoke-all (carried as an `Option`, as kernel 0.6.10 states it).
/// `revoked_at` is the revocation's `asserted_at`; `effective_at` its bound,
/// or `revoked_at` for a revoke-all. The key's own row is projected first
/// ([`project_recorded_key`]: the revocations' FK target). "Revoked at t" is
/// [`crate::ask::seats::key_revoked_at`] over the same set.
///
/// Empty (nothing written) when the key has no projectable record, or the
/// crate is not asked (the lane is not all held, or a row of it is not
/// presentable or undecided).
///
/// # Errors
/// Directory failures; a held revocation whose mapping does not build.
pub async fn project_key_revocations<F>(
    dir: &F,
    kid: &Digest32,
) -> Result<Vec<RevocationProjection>, Error>
where
    F: FederationDirectory + ?Sized,
{
    use crate::ask::seats::{key_ends_of, AskError};
    let Some(key) = project_recorded_key(dir, kid).await? else {
        return Ok(Vec::new());
    };
    let ends = match key_ends_of(dir, &key.key_id).await {
        Ok(ends) => ends,
        Err(AskError::Directory(e)) => return Err(*e),
        Err(e @ (AskError::Gather(_) | AskError::Law(_))) => {
            return Err(Error::Backend(format!("key ends of {}: {e}", key.key_id)));
        }
        // Not asked: the lane is not all held, or a row of it is not
        // presentable or undecided. The next kept row of the lane projects.
        Err(_) => return Ok(Vec::new()),
    };
    let ed = base64::engine::general_purpose::STANDARD
        .decode(&key.pubkey_ed25519_base64)
        .map_err(|e| Error::Backend(format!("projected Ed25519 half: {e}")))?;
    let subject_digest = hex::encode(sha2::Sha256::digest(&ed));
    let mut out = Vec::new();
    for end in ends.into_iter().filter(|e| e.revocation) {
        let bound = end.bound;
        let Some(statement) = dir.edition2_voices(&end.row).await?.into_iter().next() else {
            continue;
        };
        let admitted = crate::ask::rows::decode_statement(&statement).map_err(|why| {
            Error::Backend(format!(
                "revocation projection: a held revocation does not decode: {why}"
            ))
        })?;
        // A revocation whose signer is not in the table waits (its foreign
        // key would refuse it); the next kept row of the lane projects it.
        if admitted.iss != key.key_id && dir.lookup_public_key(&admitted.iss).await?.is_none() {
            continue;
        }
        let mapped = super::ingest::attestation_of(
            &admitted,
            crate::federation::types::attestation_tier::FEDERATION,
        )?;
        let revoked_at = instant(admitted.asserted_at_ms)?;
        let revoked_after = bound
            .map(|b| {
                u64::try_from(b).map_err(|_| Error::Backend("revoked_after before 1970".into()))
            })
            .transpose()?
            .map(instant)
            .transpose()?;
        out.push(RevocationProjection {
            revocation_id: admitted.row_id.hex(),
            revoked_key_id: key.key_id.clone(),
            revoking_key_id: admitted.iss.clone(),
            reason: admitted
                .payload
                .get_text("reason")
                .and_then(Value::as_text)
                .map(str::to_owned),
            revoked_at,
            effective_at: revoked_after.unwrap_or(revoked_at),
            revoked_after,
            revocation_envelope: mapped.attestation_envelope,
            original_content_hash: mapped.original_content_hash,
            scrub_signature_classical: mapped.scrub_signature_classical,
            scrub_key_id: admitted.iss,
            scrub_timestamp: revoked_at,
            persist_row_hash: admitted.row_id.hex(),
            revoked_key_sha256_ed25519_raw: subject_digest.clone(),
        });
    }
    if !out.is_empty() {
        dir.upsert_edition2_key_projection(&ProjectionSet {
            keys: vec![key],
            revocations: out.clone(),
        })
        .await?;
    }
    Ok(out)
}

/// The edition a held `federation_keys` row records, read off the row itself:
/// 2 for an edition-2 projection (its id an identity-ref, its envelope
/// naming the record statement's row, [`STATEMENT_ROW_MEMBER`], or, on a
/// row not yet slimmed, carrying the statement itself), 1 otherwise. What
/// [`FederationDirectory::key_edition`] answers on a directory with no
/// `edition` column; the backends read the column, and I2001 witnesses the two
/// agree.
#[must_use]
pub fn edition_of_key_record(record: &crate::federation::KeyRecord) -> i16 {
    let names_statement = |member: &str| {
        record
            .registration_envelope
            .get(member)
            .is_some_and(serde_json::Value::is_string)
    };
    if is_identity_ref(&record.key_id)
        && (names_statement(STATEMENT_ROW_MEMBER) || names_statement(STATEMENT_MEMBER))
    {
        EDITION_TWO
    } else {
        EDITION_ONE
    }
}

fn earlier_form_refusal(plane: &'static str, key_id: &str) -> Error {
    Error::malformed_row(
        plane,
        malformed_row::EARLIER_FORM_SIGNER_IS_EDITION2,
        format!(
            "{key_id} is an edition-2 key: an earlier-form signature gives it no standing, and \
             its projected row is a read model, never a key an earlier-form object verifies \
             under (CC 2.6.1.12)"
        ),
    )
}

/// **The cross-form refusal** at an earlier-form choke point: refused
/// `earlier_form_signer_is_edition2` when any of `signers` is an edition-2
/// key ([`FederationDirectory::key_edition`] = 2). Text that is not an
/// identity-ref is never an edition-2 key, so an earlier-form signer costs no
/// read.
///
/// # Errors
/// The refusal; directory read failures.
pub async fn refuse_edition2_signer<F>(
    dir: &F,
    plane: &'static str,
    signers: &[&str],
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    for signer in signers {
        if !is_identity_ref(signer) {
            continue;
        }
        if dir.key_edition(signer).await? == Some(EDITION_TWO) {
            return Err(earlier_form_refusal(plane, signer));
        }
    }
    Ok(())
}

/// [`refuse_edition2_signer`] for a row at an earlier-form verifier: a row
/// that carries an edition-2 statement is not an earlier-form verification
/// (its own door re-verifies it), so it passes; any other row is refused when
/// its attester or base scrubber is an edition-2 key.
///
/// # Errors
/// As [`refuse_edition2_signer`].
pub async fn refuse_edition2_row_signer<F>(
    dir: &F,
    plane: &'static str,
    row: &crate::federation::types::Attestation,
) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    if row.attestation_envelope.get(STATEMENT_MEMBER).is_some() {
        return Ok(());
    }
    refuse_edition2_signer(
        dir,
        plane,
        &[row.attesting_key_id.as_str(), row.scrub_key_id.as_str()],
    )
    .await
}

/// The pure cross-form refusal: an earlier-form signature checked against a
/// key record that IS an edition-2 projection ([`edition_of_key_record`]).
///
/// # Errors
/// The refusal.
pub fn refuse_edition2_projection(
    plane: &'static str,
    record: &crate::federation::KeyRecord,
) -> Result<(), Error> {
    if edition_of_key_record(record) == EDITION_TWO {
        return Err(earlier_form_refusal(plane, &record.key_id));
    }
    Ok(())
}
