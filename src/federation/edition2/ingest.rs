//! The edition-2 statement at persist's doors: **one rule set, two codecs**
//! (slice E2a, CIRISPersist#1274, the coordinator's Q1 ruling).
//!
//! An edition-2 row statement is judged by the edition-2 door
//! ([`super::door::admit_row`]): its form, its edition-2 names, Verify's
//! verdict, the node-computed row id and the key record's end rule. It is
//! then MAPPED onto persist's typed [`Attestation`] ([`attestation_of`]), and
//! that row meets exactly the admission gates the JSON door runs
//! (`plan_put_attestation`). No gate is copied. The mapped row carries its
//! statement in the envelope member [`STATEMENT_MEMBER`]. Wherever the gates
//! would read the earlier form's proof, they read the carried statement's
//! instead:
//! - **tier 2** reads the signer's `identity_type` from its live edition-2
//!   `key:record` ([`carried_identity_type`]), never from `federation_keys`.
//!   An edition-2 key has no row there: the earlier store gives it no
//!   standing (CC 2.6.1.12).
//! - **tier 3** re-verifies the carried statement and checks that the mapped
//!   row is exactly its projection ([`verify_carried`]). An envelope that
//!   names a statement it is not the projection of is refused
//!   `typed_diverges_from_envelope`.
//! - **the stored id**: `attestation_id` and `persist_row_hash` are both the
//!   row id this node computed. A row is never stored under a given id.
//!
//! A key's own rows (`key:record`, `key:revocation`) are the edition-2 key
//! plane. They are kept in `ceg_statements`, and every edition-2 gate reads
//! them from there ([`held_keys_for`]). v62.0.0 (slice J0): each is then
//! PROJECTED into the earlier store as a read model
//! ([`super::projection`]): the key into `federation_keys` (`edition = 2`),
//! its honoured revocations into `federation_revocations`. The projection is
//! what the attestation signer FKs and the earlier-form readers
//! (`revocations_for`, `lookup_public_key`) see; no edition-2 gate reads it.
//!
//! [`put_statement`] is the one entry for a statement, local or replicated:
//! the Engine's `put_edition2_statement`, replication and tier ingest all
//! call it.

use std::collections::{BTreeSet, VecDeque};

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
use ciris_verify_core::edition2::{identity_ref, Digest32};
use sha2::Digest as _;

use super::door::{AdmittedRow, PLANE};
use super::liveness::{statement_parts, HeldKeys, KEY_REVOCATION_FAMILY};
use crate::federation::types::{attestation_tier, Attestation};
use crate::federation::{malformed_row, Error, FederationDirectory};

/// The envelope member a mapped row carries its statement under: the
/// statement's bytes as received, lowercase hex (CC 2.6.3).
pub const STATEMENT_MEMBER: &str = "ceg_statement";

/// The envelope member the earlier gates read a composer's target from.
pub const REFERENCES_MEMBER: &str = "references_attestation_id";

/// v62.0.0 (JSON-cut slice A, I2105) — **a composer's target.** A
/// `withdraws` / `recants` / `supersedes` row names its target by
/// `refs.target`. The target must be held (else the retryable
/// `WithdrawsTargetUnheld`: an ordering gap), and the composer must carry
/// the target's family (else `composer_family_mismatch`;
/// CC-READING(next-edition)). The target's family is read from its own
/// held statement.
///
/// v62.0.0 (PIN-fix9d; the lead's ruling of 2026-11-21 on I1846) — a
/// `supersedes` replaces a row that has LANDED: its target must be
/// CONCLUDED here ([`super::verdict::row_state`]; VD-step1: not merely
/// "no fold hold recorded"), else it WAITS on the target (`link_unheld`, `Dep::Row(target)`)
/// and is re-judged when the target concludes. Its family is then checked
/// against that concluded row. A retraction (`withdraws` / `recants`) of a
/// held row that has not concluded is not changed here: a signer may take
/// back a statement before it concludes.
///
/// # Errors
/// As above; directory failures.
pub async fn check_composer_target<F>(dir: &F, row: &AdmittedRow) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    if !super::emit::names_a_target(&row.row_type) {
        return Ok(());
    }
    let Some(target) = super::names::single(&row.names, "target") else {
        // Verify's reader requires the composer's target; nothing to bind.
        return Ok(());
    };
    // v62.0.0 (wave G0 v5.1; GC1's door gap) — the target is another row:
    // an unheld one is WAITED for, never refused (CC 2.7.3); its arrival
    // re-folds this composer.
    super::fold::reads(super::fold::Dep::Row(target));
    let held = dir.edition2_voices(&target).await?;
    let family = held.iter().find_map(|st| {
        statement_parts(st).and_then(|(h, _)| {
            h.get_int(-70002)
                .and_then(Value::as_text)
                .map(str::to_owned)
        })
    });
    let unheld = || {
        super::fold::hold(
            super::fold::reason::LINK_UNHELD,
            Error::WithdrawsTargetUnheld {
                attestation_id: row.row_id.hex(),
                target_attestation_id: target.hex(),
            },
        )
    };
    let Some(family) = family else {
        return Err(unheld());
    };
    // PIN-fix9d — a replacement of a row that has not concluded has nothing
    // to replace yet: it waits on the target, as for an unheld one.
    // VD-step1 — "concluded" is the one verdict's (`verdict::row_state`),
    // never "no fold hold": a target kept as a lone voice, or with its hold
    // cleared by a `Voice` re-run, has no hold and has not concluded.
    if !super::emit::carries_no_dimension(&row.row_type)
        && !super::verdict::row_state(dir, &target)
            .await?
            .is_concluded()
    {
        return Err(unheld());
    }
    if family != row.family {
        // Held too: read from another row, so the verdict must not depend
        // on whether the target arrived first.
        return Err(super::fold::hold(
            super::fold::reason::COMPOSER_FAMILY_MISMATCH,
            Error::malformed_row(
                PLANE,
                malformed_row::COMPOSER_FAMILY_MISMATCH,
                format!(
                    "the {} row {} carries family `{}`, but its target {} is of `{family}`: a \
                 composer carries its target's family",
                    row.row_type,
                    row.row_id.hex(),
                    row.family,
                    target.hex()
                ),
            ),
        ));
    }
    Ok(())
}

/// The payload's instant members (CC 2.6.2), projected as RFC 3339 text.
///
/// v62.0.0 (BIND-1; CC rc22 rule `owner-binding`: `delegation_valid_from` /
/// `delegation_valid_until` are ms-time) — a delegation's term members are
/// instants too: the payload states them as POSIX ms, the projection as the
/// RFC 3339 text the term readers parse. APPENDED.
///
/// v62.10.0 (CC 3.1.3.1) — `claimed_at`, the instant a session claim is keyed
/// by, is an instant of CC 2.6.2: stated as POSIX ms, projected as text, which
/// is the form `session_claim::claim_from_envelope` reads. APPENDED.
pub const INSTANT_MEMBERS: &[&str] = &[
    "asserted_at",
    "valid_from",
    "valid_until",
    "expires_at",
    "revoked_after",
    "delegation_valid_from",
    "delegation_valid_until",
    "claimed_at",
];

/// The payload's fixed-scale members (CC 2.6.1.5), projected as reals.
pub const SCALED_MEMBERS: &[&str] = &["score", "confidence", "weight"];

/// v62.0.0 (JSON-cut slice B; wave P1) — the payload's hash-digest members
/// (CC 2.6.1: `[-16, bstr .size 32]`, SHA-256), projected as the
/// 64-lowercase-hex text the earlier gates read: `evidence_refs` is a
/// sequence of them, the others one. The list is
/// [`super::payloads::HASH_DIGEST_MEMBERS`] (slice A owns member typing); it
/// carries `amendment_digest` (`deferral:response:approved`,
/// `identity_amendment`), whose hex the identity-amendment gate compares.
pub use super::payloads::HASH_DIGEST_MEMBERS;

/// How far a chain of key records is followed when loading a signer's keys.
const MAX_KEY_HOPS: usize = 8;

/// The `kid` a statement names in its protected header (label 4).
#[must_use]
pub fn statement_kid(bytes: &[u8]) -> Option<Digest32> {
    let (protected, _) = statement_parts(bytes)?;
    <[u8; 32]>::try_from(protected.get_int(4)?.as_bytes()?).ok()
}

/// v62.0.0 (HEAD-4.rev3) — a key's roles (`identity_type`) as its key
/// record states them ([`machine_kind_at`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRoles(pub Vec<String>);

impl KeyRoles {
    /// Does the record hold `role`?
    #[must_use]
    pub fn holds(&self, role: &str) -> bool {
        self.0.iter().any(|r| r == role)
    }

    /// Is it a machine's key (`node` or `agent`)?
    #[must_use]
    pub fn is_machine(&self) -> bool {
        self.holds(crate::federation::types::identity_type::NODE)
            || self.holds(crate::federation::types::identity_type::AGENT)
    }
}

/// The edition-2 key plane of one key: every held `key:record` and
/// `key:revocation` about `kid`, and about the kid of each key that signed
/// one of those (a revoker's own records, so its revocation can be read), to
/// [`MAX_KEY_HOPS`].
///
/// # Errors
/// Directory read failures.
pub async fn held_keys_for_kid<F>(dir: &F, first: &Digest32) -> Result<HeldKeys, Error>
where
    F: FederationDirectory + ?Sized,
{
    let mut held = HeldKeys::new();
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([*first]);
    while let Some(kid) = queue.pop_front() {
        if !seen.insert(kid) || seen.len() > MAX_KEY_HOPS {
            continue;
        }
        let subject = identity_ref(&kid);
        for st in dir
            .edition2_statements_about(KEY_RECORD_FAMILY, &subject)
            .await?
        {
            // v62.0.0 (wave G0 fix2) — a `key:record` is the signer's own
            // key plane: a DOOR input, never held by the fold, so none is
            // skipped here (only a held-back revocation is, below).
            if let Some(signer) = statement_kid(&st) {
                if signer != kid {
                    queue.push_back(signer);
                }
            }
            // v62.0.0 (JSON-cut slice A, I2101) — a record naming a
            // predecessor's record: the other records naming it are loaded
            // too, so a rival rotation of the same predecessor is seen
            // (`HeldKeys::key_of`, rule 5).
            if let Some(target) = record_target(&st) {
                for rival in dir.edition2_rows_naming(&target, "target").await? {
                    for v in dir.edition2_voices(&rival).await? {
                        if is_key_record(&v) && !held.holds(&v) {
                            held.insert_record(v);
                        }
                    }
                }
            }
            held.insert_record(st);
        }
        for st in dir
            .edition2_statements_about(KEY_REVOCATION_FAMILY, &subject)
            .await?
        {
            // v62.0.0 (wave G0 v4) — a held-back revocation does not count
            // in liveness until it concludes.
            if super::fold::is_held_back(dir, &st).await? {
                continue;
            }
            if let Some(signer) = statement_kid(&st) {
                if signer != kid {
                    queue.push_back(signer);
                }
            }
            held.insert_revocation(st);
        }
    }
    Ok(held)
}

/// The record a `key:record` statement names by `refs.target`, if any.
fn record_target(statement: &[u8]) -> Option<super::names::RowId> {
    let (_, payload) = statement_parts(statement)?;
    super::names::single(&super::names::names_of(&payload).ok()?, "target")
}

/// Is this statement of the family `key:record`?
pub(crate) fn is_key_record(statement: &[u8]) -> bool {
    statement_parts(statement)
        .is_some_and(|(p, _)| p.get_int(-70002).and_then(Value::as_text) == Some(KEY_RECORD_FAMILY))
}

/// The kid an identity-ref names (RFC 9679 §5.7: the base64url thumbprint
/// after the prefix). `None` for text that is not an identity-ref.
#[must_use]
pub fn kid_of_identity_ref(s: &str) -> Option<Digest32> {
    use base64::Engine as _;
    if !ciris_verify_core::edition2::is_identity_ref(s) {
        return None;
    }
    let t = s.strip_prefix(ciris_verify_core::edition2::IDENTITY_REF_PREFIX)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

/// A CBOR payload value as the JSON the earlier-form gates read: text as a
/// string, integers as numbers, bytes as lowercase hex (CC 2.6.3), arrays
/// and text-keyed maps as themselves.
#[must_use]
pub fn json_of(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Uint(n) => J::from(*n),
        Value::Nint(n) => i64::try_from(*n)
            .ok()
            .and_then(|n| n.checked_add(1))
            .map_or_else(|| J::String(format!("-1-{n}")), |n| J::from(-n)),
        Value::Bytes(b) => J::String(hex::encode(b)),
        Value::Text(t) => J::String(t.clone()),
        Value::Array(a) => J::Array(a.iter().map(json_of).collect()),
        Value::Map(m) => J::Object(
            m.iter()
                .map(|(k, v)| {
                    let key = match k {
                        Value::Text(t) => t.clone(),
                        other => format!("{other:?}"),
                    };
                    (key, json_of(v))
                })
                .collect(),
        ),
        Value::Bool(b) => J::Bool(*b),
        Value::Null => J::Null,
        // v62.0.0 (wave P1e; lead's ruling; P1-fix6) — a normalised tag-4
        // decimal (a body number: a ledger balance, a free-form body's real)
        // reads back as its EXACT JSON number
        // (`payloads::json_number_of_decimal`), so the earlier readers (the
        // ledger projection's `as_f64`) see a number; any other tag keeps the
        // tagged form.
        Value::Tag(4, _) if super::payloads::json_number_of_decimal(v).is_some() => {
            super::payloads::json_number_of_decimal(v).map_or(J::Null, J::Number)
        }
        Value::Tag(t, inner) => serde_json::json!({ "tag": t, "value": json_of(inner) }),
        Value::Simple(s) => serde_json::json!({ "simple": s }),
    }
}

/// A fixed6 payload member (CC 2.6.1.5: the value times 10^6, an integer)
/// as the real the earlier form's gates and the typed columns read.
fn fixed6_real(payload: &Value, member: &str) -> Option<f64> {
    let n = payload.get_text(member).and_then(Value::as_i64)?;
    #[allow(clippy::cast_precision_loss)]
    let real = n as f64 / 1_000_000.0;
    Some(real)
}

fn ms_instant(ms: u64) -> Result<chrono::DateTime<chrono::Utc>, Error> {
    i64::try_from(ms)
        .ok()
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .ok_or_else(|| {
            Error::malformed_row(
                PLANE,
                malformed_row::EDITION2_STATEMENT_INVALID,
                "malformed:asserted_at (out of range)",
            )
        })
}

/// **The mapping**: an admitted edition-2 row as persist's typed row, the
/// one the JSON door's gates read.
///
/// - `attestation_id` and `persist_row_hash` are the node-computed row id
///   (hex).
/// - `attesting_key_id` / `scrub_key_id` are `iss`; `attested_key_id` is
///   `sub`; `attestation_type` is the row type.
/// - `asserted_at` / `scrub_timestamp` come from `asserted_at` (ms), and
///   `expires_at` from `expires_at`; `weight` from the fixed6 `weight`
///   (`None` when absent).
/// - the envelope is the payload's projection ([`json_of`]) plus the
///   statement under [`STATEMENT_MEMBER`]. `original_content_hash` is the
///   SHA-256 of the envelope's JCS image, as every row's is.
/// - `scrub_signature_classical` holds the statement's composite signature
///   (base64), for the earlier store's `federation ⟹ signed` check. The
///   proof is the carried statement.
///
/// # Errors
/// An instant out of range; an envelope that does not canonicalize.
pub fn attestation_of(row: &AdmittedRow, tier: &str) -> Result<Attestation, Error> {
    let mut envelope = json_of(&row.payload);
    if let Some(o) = envelope.as_object_mut() {
        // Instants are POSIX ms in the payload (CC 2.6.2); the gates read the
        // text form CC 2.6.3 gives an instant outside a payload:
        // `YYYY-MM-DDTHH:MM:SS.sssZ`.
        for member in INSTANT_MEMBERS {
            if let Some(ms) = row.payload.get_text(member).and_then(Value::as_u64) {
                o.insert(
                    (*member).to_owned(),
                    serde_json::Value::String(
                        ms_instant(ms)?.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    ),
                );
            }
        }
        // v62.0.0 (wave P1e, E10's finding) — hash digests (`[-16, h'..']`)
        // read back as the 64-lowercase-hex text every earlier-form reader
        // reads (`steward_purge`'s `evidence_refs`, the blob bindings, ...):
        // one digest as its hex, a sequence of them as an array of hex. The
        // members are every family's `HASH_DIGEST_MEMBERS` and the family's
        // own digest members (`payloads::is_digest_member`), so the mapping
        // has one list, the door's.
        if let Some(members) = row.payload.as_map() {
            for (k, v) in members {
                let Some(k) = k.as_text() else { continue };
                if super::payloads::is_digest_member(&row.family, k) {
                    if let Some(j) = super::payloads::digest_json(v) {
                        o.insert(k.to_owned(), j);
                    }
                }
            }
        }
        // Scores, confidences and weights are integers at the fixed scale of
        // 10^6 (CC 2.6.1.5); the earlier form's gates read the real value.
        for member in SCALED_MEMBERS {
            if let Some(real) = fixed6_real(&row.payload, member) {
                o.insert((*member).to_owned(), serde_json::json!(real));
            }
        }
        // v62.0.0 (JSON-cut slice A) — the row a composer (or any row)
        // names by `refs.target` is the earlier gates'
        // `references_attestation_id`: the node-computed row id, never a
        // peer's string.
        if let Some(target) = super::names::single(&row.names, "target") {
            o.insert(
                REFERENCES_MEMBER.to_owned(),
                serde_json::Value::String(target.hex()),
            );
        }
        // v62.0.0 (wave P1e; CC rc21) — the members that name a row live under
        // a `refs` role (`payloads::REF_MEMBERS`): the earlier gates read
        // each back as its earlier member, the node-computed row id(s) as
        // lowercase hex (an amendment's `authorized_by` / `evidence_refs`
        // from `refs.also.cites`; a deferral response's
        // `references_attestation_id` from `refs.answers`).
        for (role, member, shape) in super::payloads::ref_members(&row.family) {
            let ids: Vec<String> = row
                .names
                .iter()
                .filter(|n| n.role == role)
                .map(|n| n.row.hex())
                .collect();
            if ids.is_empty() {
                continue;
            }
            let v = match shape {
                super::payloads::RefShape::One if ids.len() == 1 => {
                    serde_json::Value::String(ids[0].clone())
                }
                // A set where one row is expected is left unprojected: the
                // door refuses it (the family's prose rule), and nothing
                // reads a guessed one.
                super::payloads::RefShape::One => continue,
                super::payloads::RefShape::Many => serde_json::json!(ids),
            };
            o.insert(member.to_owned(), v);
        }
        // v62.0.0 (wave T2) — a typed plane's row reads back under the
        // earlier envelope's member names its JSON door's gates read
        // (`edition2::typed::project_envelope`); every other row is untouched.
        super::typed::project_envelope(row, o);
        o.insert(
            STATEMENT_MEMBER.to_owned(),
            serde_json::Value::String(hex::encode(&row.bytes)),
        );
    }
    let canonical = crate::verify::canonical::ceg_produce_canonicalize(&envelope)
        .map_err(|e| Error::InvalidArgument(format!("edition-2 envelope canonicalize: {e}")))?;
    let asserted_at = ms_instant(row.asserted_at_ms)?;
    let expires_at = row
        .payload
        .get_text("expires_at")
        .and_then(Value::as_u64)
        .map(ms_instant)
        .transpose()?;
    let subject_key_ids: Vec<String> = row
        .payload
        .get_text("subject_key_ids")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut v = serde_json::json!({
        "attestation_id": row.row_id.hex(),
        "attesting_key_id": row.iss,
        "attested_key_id": row.sub,
        "attestation_type": row.row_type,
        "asserted_at": asserted_at,
        "attestation_envelope": envelope,
        "original_content_hash": hex::encode(sha2::Sha256::digest(&canonical)),
        "scrub_signature_classical": composite_signature_b64(&row.bytes),
        "scrub_key_id": row.iss,
        "scrub_timestamp": asserted_at,
        "persist_row_hash": row.row_id.hex(),
        "tier": tier,
    });
    if let Some(e) = expires_at {
        v["expires_at"] = serde_json::json!(e);
    }
    if !subject_key_ids.is_empty() {
        v["subject_key_ids"] = serde_json::json!(subject_key_ids);
    }
    if let Some(c) = row
        .payload
        .get_text("cohort_scope")
        .and_then(Value::as_text)
    {
        v["cohort_scope"] = serde_json::json!(c);
    }
    let mut a: Attestation = serde_json::from_value(v)
        .map_err(|e| Error::InvalidArgument(format!("edition-2 mapping: {e}")))?;
    // v62.0.0 (wave P1c, E1's finding) — the typed `weight` column is the
    // payload's fixed6 `weight` (CC 2.6.1.5), as the envelope's real; `None`
    // when the payload carries none. Before this every edition-2 row stored
    // NULL, and the weighted folds (`topology`, `trust_scoring`:
    // `weight.unwrap_or(1.0)`) read every edge at 1.0.
    a.weight = fixed6_real(&row.payload, "weight");
    // The earlier form's `row` mirror (CIRISPersist#643) is what its gates
    // read to bind the columns. An edition-2 statement binds them itself: its
    // protected header and payload ARE the row (CC 2.6.1.1, "no mirror of the
    // row inside the bytes"). So the projection writes the mirror from the
    // verified statement, and `verify_carried` checks it equals.
    let mut mirror = serde_json::json!({
        "attestation_id": a.attestation_id,
        "attesting_key_id": a.attesting_key_id,
        "attestation_type": a.attestation_type,
        "attested_key_id": a.attested_key_id,
        "cohort_scope": a.cohort_scope,
    });
    if !a.subject_key_ids.is_empty() {
        mirror["subject_key_ids"] = serde_json::json!(a.subject_key_ids);
    }
    // The mirror binds `weight` both ways (absent ⇔ column `None`,
    // `admission`'s mirror gate, compared numerically).
    if let Some(w) = a.weight {
        mirror["weight"] = serde_json::json!(w);
    }
    if let Some(o) = a.attestation_envelope.as_object_mut() {
        o.insert("row".to_owned(), mirror);
    }
    let canonical = crate::verify::canonical::ceg_produce_canonicalize(&a.attestation_envelope)
        .map_err(|e| Error::InvalidArgument(format!("edition-2 envelope canonicalize: {e}")))?;
    a.original_content_hash = hex::encode(sha2::Sha256::digest(&canonical));
    Ok(a)
}

/// The statement's composite signature (its fourth member), standard
/// base64: what the earlier store's signature column holds for a mapped row
/// (its `federation ⟹ signed` check). The row's proof stays the carried
/// statement; no gate verifies this column for an edition-2 row.
fn composite_signature_b64(statement: &[u8]) -> String {
    use base64::Engine as _;
    let sig = match ciris_verify_core::cde::decode(statement) {
        Ok(Value::Tag(18, inner)) => inner
            .as_array()
            .and_then(|a| a.get(3))
            .and_then(Value::as_bytes)
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    base64::engine::general_purpose::STANDARD.encode(sig)
}

/// The statement a mapped row carries, if any.
fn carried_bytes(row: &Attestation) -> Option<Result<Vec<u8>, Error>> {
    let h = row.attestation_envelope.get(STATEMENT_MEMBER)?;
    Some(h.as_str().and_then(|s| hex::decode(s).ok()).ok_or_else(|| {
        Error::malformed_row(
            PLANE,
            malformed_row::ENVELOPE_MEMBER_INVALID,
            format!("`{STATEMENT_MEMBER}` is not lowercase hex"),
        )
    }))
}

/// The row id a carrying row is stored under: 32 bytes of lowercase hex.
fn offered_row_id(row: &Attestation) -> Result<Digest32, Error> {
    hex::decode(&row.attestation_id)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| {
            Error::malformed_row(
                PLANE,
                malformed_row::EDITION2_ROW_ID_MISMATCH,
                format!(
                    "a row carrying an edition-2 statement is stored under its row id, not `{}`",
                    row.attestation_id
                ),
            )
        })
}

/// `row` is exactly `expected`, the projection of the statement it carries:
/// every typed column the mapping writes, and the envelope.
fn require_projection(expected: &Attestation, row: &Attestation) -> Result<(), Error> {
    let same = expected.attestation_id == row.attestation_id
        && expected.attesting_key_id == row.attesting_key_id
        && expected.attested_key_id == row.attested_key_id
        && expected.attestation_type == row.attestation_type
        && expected.asserted_at == row.asserted_at
        && expected.subject_key_ids == row.subject_key_ids
        // v62.0.0 (wave P1c) — the weight column is the statement's too.
        && expected.weight == row.weight
        // Last: the one comparison whose cost scales with the envelope.
        && same_envelope(&expected.attestation_envelope, &row.attestation_envelope);
    if same {
        return Ok(());
    }
    Err(Error::malformed_row(
        PLANE,
        malformed_row::TYPED_DIVERGES_FROM_ENVELOPE,
        format!(
            "row {} is not the projection of the edition-2 statement it carries",
            row.attestation_id
        ),
    ))
}

/// The statement's row as its header and payload state it, UNVERIFIED: the
/// inputs [`attestation_of`] reads, for [`check_carried_projection`]'s
/// equality check only (never stored, never a verdict). `statement_id` and
/// `role` are not read by the mapping and are left empty.
fn unverified_row(bytes: &[u8]) -> Option<AdmittedRow> {
    let (protected, payload) = statement_parts(bytes)?;
    let text = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned);
    let row_type = text(protected.get_int(-70001))?;
    let family = text(protected.get_int(-70002))?;
    let claims = protected.get_int(15)?;
    let iss = text(claims.get_int(1))?;
    let sub = text(claims.get_int(2))?;
    let kid = <[u8; 32]>::try_from(protected.get_int(4)?.as_bytes()?).ok()?;
    let author = text(payload.get_text("author"));
    let asserted_at_ms = payload.get_text("asserted_at").and_then(Value::as_u64)?;
    let names = super::names::names_of(&payload).ok()?;
    let row_id = super::names::RowId::of_statement(bytes)?;
    Some(AdmittedRow {
        row_id,
        statement_id: [0; 32],
        kid,
        iss,
        sub,
        row_type,
        family,
        author,
        asserted_at_ms,
        payload,
        names,
        role: None,
        bytes: bytes.to_vec(),
    })
}

/// cut-B: two envelopes are the same projection when their canonical (JCS)
/// images are equal. A stored envelope reads back through its at-rest JCS
/// form, where an integral real (`score: 1.0`) is the integer `1`, so a
/// `serde_json::Value` comparison would call one row two.
fn same_envelope(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    use crate::verify::canonical::ceg_produce_canonicalize as jcs;
    a == b || matches!((jcs(a), jcs(b)), (Ok(x), Ok(y)) if x == y)
}

/// What [`put_statement`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatementOutcome {
    /// A key-plane row (`key:record`, `key:revocation`), kept in
    /// `ceg_statements`. `new` is false for a statement already held.
    KeyPlane {
        /// The row id.
        row_id: super::names::RowId,
        /// Was it new.
        new: bool,
    },
    /// A further voice of a row already held: kept beside its row, counted
    /// by the row's fold.
    Voice {
        /// The row id (the event's `event_row_id`).
        row_id: super::names::RowId,
        /// Was the statement new.
        new: bool,
    },
    /// A row admitted through the attestation gates and kept under its row id.
    Row {
        /// The row id.
        row_id: super::names::RowId,
        /// Was the statement new.
        new: bool,
    },
    /// v62.0.0 (wave T1, CC 2.6.1.9) — a voice of a COUNTED group row
    /// (`group:roster`, `membership:{stage}` at `widening` / `removal`),
    /// kept: the row's voices so far are short of its group's
    /// `consensus_protocol`, or a founding roster lists a member who has not
    /// voiced it yet. Nothing is in the typed table yet; a later voice
    /// re-runs the door over all of them ([`super::group`]). APPENDED.
    Pending {
        /// The row id.
        row_id: super::names::RowId,
        /// Was the statement new.
        new: bool,
    },
    /// v62.0.3 (CC 3.1.3.4) — not kept: the statement's row was erased (a
    /// file row carrying its `bytes`, dropped whole on its withdrawal or
    /// purge) and this node holds the record that erased it. A deletion
    /// duty, not a verdict on the row: nothing is refused and nothing is
    /// stored. `new` is always false. APPENDED.
    Dropped {
        /// The row id.
        row_id: super::names::RowId,
        /// Always false: nothing was stored.
        new: bool,
    },
}

/// G0-fix8 — the planes whose door is `voices::put_counted_row`, which
/// records its own fold state (reason and inner reads): the attestation tail
/// and, since W1-fix2, the trust plane. `put_admitted_row`'s bookkeeping
/// never writes over them.
fn records_itself(plane_name: &str) -> bool {
    plane_name == super::fold::plane::ATTESTATION || plane_name == super::fold::plane::TRUST
}

/// The key a key-plane statement is about: a record's own key, a
/// revocation's subject.
fn key_statement_about(admitted: &AdmittedRow) -> Option<Digest32> {
    if admitted.family == KEY_RECORD_FAMILY {
        super::liveness::recorded_kid(&admitted.bytes)
    } else {
        kid_of_identity_ref(&admitted.sub)
    }
}

/// v62.0.0 (wave G0 v4) — **the fold plane and projection slot of a row**,
/// in the same order [`put_admitted_row`] routes it (keep the two in step).
#[must_use]
pub fn fold_plane_of(admitted: &AdmittedRow) -> (&'static str, String) {
    use super::fold::plane;
    use super::typed::TypedPlane;
    let own = || format!("row:{}", admitted.row_id.hex());
    // No wildcard: a new `Route` or `TypedPlane` fails to compile here.
    match route_of(admitted) {
        Route::Group(_) => (plane::GROUP, format!("group:{}", admitted.sub)),
        Route::Occurrence => match super::fold::occurrence_pair(admitted) {
            Some((identity, occurrence)) => (
                plane::OCCURRENCE,
                format!("occurrence:{identity}|{occurrence}"),
            ),
            None => (plane::OCCURRENCE, own()),
        },
        Route::Trust => (plane::TRUST, own()),
        // v4 — a holding claim folds into its blob's slot, so its bytes are
        // kept-but-not-served while it is held (`fold::bytes_servable`).
        Route::Typed(TypedPlane::Custody) => {
            match super::typed::holding_claim_of(&admitted.bytes) {
                Ok(claim) => (
                    plane::TYPED_ATTESTATION,
                    super::fold::blob_slot(&claim.sha256),
                ),
                Err(_) => (plane::TYPED_ATTESTATION, own()),
            }
        }
        Route::Typed(TypedPlane::Takedown) if super::typed::is_steward_purge(admitted) => {
            (plane::TYPED_FINAL, own())
        }
        Route::Typed(TypedPlane::Takedown | TypedPlane::KeyGrant) => {
            (plane::TYPED_ATTESTATION, own())
        }
        Route::Typed(
            TypedPlane::OccurrenceRevocation
            | TypedPlane::Cosign
            | TypedPlane::Revocation
            | TypedPlane::DeliveryReceipt,
        ) => (plane::TYPED_FINAL, own()),
        Route::Rebind => (plane::REBIND, format!("rebind:{}", admitted.sub)),
        Route::Key => match key_statement_about(admitted) {
            Some(kid) => (plane::KEY, format!("key:{}", hex::encode(kid))),
            None => (plane::KEY, own()),
        },
        Route::Attestation => (plane::ATTESTATION, own()),
    }
}

/// v62.0.0 (wave G0 v5) — **the one routing** of an admitted row, in the
/// order `put_admitted_row` has always applied it. Both the door
/// (`put_admitted_row_doors`) and the fold's plane map ([`fold_plane_of`])
/// match it exhaustively, with no wildcard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// T1's group planes.
    Group(super::group::GroupPlane),
    /// O1's occurrence bind.
    Occurrence,
    /// T2's trust edges.
    Trust,
    /// T2's typed families.
    Typed(super::typed::TypedPlane),
    /// W1's counted re-bind.
    Rebind,
    /// The key plane.
    Key,
    /// Everything else: the attestation gates (`voices::put_counted_row`).
    Attestation,
}

/// The [`Route`] of an admitted row.
#[must_use]
pub fn route_of(admitted: &AdmittedRow) -> Route {
    if let Some(plane) =
        super::group::group_plane_of(&admitted.row_type, &admitted.family, &admitted.payload)
    {
        return Route::Group(plane);
    }
    if admitted.family == super::occurrence::OCCURRENCE_FAMILY {
        return Route::Occurrence;
    }
    // v62.0.0 (KR-fix20b; CC 3.3.6.4, as ruled 2026-11-22) — a retraction of
    // an eviction is judged by the self-roster proposal door
    // (`occurrence::withdraw_proposal`): it names an open eviction PROPOSAL
    // (its proposer's to withdraw) or a landed revocation (never withdrawn).
    if admitted.family == super::occurrence::OCCURRENCE_REVOCATION_FAMILY
        && super::emit::carries_no_dimension(&admitted.row_type)
    {
        return Route::Occurrence;
    }
    if super::typed::is_trust_family(&admitted.family) {
        return Route::Trust;
    }
    // v62.0.0 (SL-fix4) — a counted takedown notice stays a takedown row
    // (its envelope projection keys on `typed::typed_plane_of`) and is
    // stored by the counted attestation tail (CC 2.6.1.9). SL-fix3a hid it
    // from the typed-plane routing instead, which also dropped the projection:
    // the door then read no `claimant_key_id` and held it `count_short`
    // forever.
    if super::typed::is_counted_takedown(admitted) {
        return Route::Attestation;
    }
    if let Some(plane) = super::typed::typed_plane_of(&admitted.row_type, &admitted.family) {
        return Route::Typed(plane);
    }
    if admitted.family == super::transport_rebind::REBIND_FAMILY {
        return Route::Rebind;
    }
    if admitted.family == KEY_RECORD_FAMILY || admitted.family == KEY_REVOCATION_FAMILY {
        return Route::Key;
    }
    Route::Attestation
}

/// The tier replication and tier ingest deliver at.
pub const INGEST_TIER: &str = attestation_tier::FEDERATION;

/// v62.0.0 (JSON-cut slice A) — what [`apply_replicated_statement`] did with
/// one statement a peer offered. A `Refused` is a policy outcome that
/// ADVANCES the replication cursor (the lost-race `StoreConflict`, fail
/// closed, safe to re-offer); a waiting statement is never an outcome: it is
/// the retryable `federation_attester_key_unknown` error, and the cursor
/// stays where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicatedStatementOutcome {
    /// The statement was new here and is kept ([`StatementOutcome`] says
    /// where).
    Admitted(StatementOutcome),
    /// This node already held the statement byte for byte: nothing changed.
    Unchanged(StatementOutcome),
    /// The statement was not kept and the store is untouched.
    Refused {
        /// Which branch refused.
        reason: crate::federation::attestation_apply::AttestationRefusalReason,
    },
}

impl ReplicatedStatementOutcome {
    /// Does this outcome advance the sender's cursor? Every outcome does;
    /// only an `Err` (a statement waiting on a key, a backend failure) holds
    /// it. Spelled out for the replication loop.
    #[must_use]
    pub const fn advances_cursor(&self) -> bool {
        true
    }
}

/// v62.0.0 (JSON-cut slice A) — **the replicated statement door**: one
/// edition-2 statement as a peer delivered it, under the id the peer offered
/// it as (`offered_id`), at tier `federation` ([`INGEST_TIER`]), through
/// [`put_statement`] and so through every gate the local door runs.
///
/// - an id the bytes do not name is `row_id_mismatch` (terminal);
/// - a statement whose signer's key record is not held waits:
///   `federation_attester_key_unknown`, retryable, and the cursor must NOT
///   advance past it;
/// - a key conflict the plan did not see (a duplicate key in the store, a
///   key-record conflict) is `Refused { StoreConflict }`: fail closed, the
///   held rows untouched, safe to re-offer;
/// - every other gate refusal keeps its typed [`Error`].
///
/// v62.0.0 (LF-fix2, T5) — runs as ONE directory call,
/// [`FederationDirectory::replicated_statement_door`]: over a backend, this
/// door at `WriteOrigin::Wire`; over the capsule proxy (`OpsDirectory`), the
/// `ApplyReplicatedStatement` op, so the whole door runs on the host's store
/// and nothing composes it over the proxy's reads.
///
/// # Errors
/// As above.
pub async fn apply_replicated_statement<F>(
    dir: &F,
    bytes: &[u8],
    offered_id: &Digest32,
) -> Result<ReplicatedStatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62: the replicated door is the statement door (`ask::admit`).
    apply_replicated_statement_with_origin(
        dir,
        bytes,
        offered_id,
        crate::federation::replication::admission::WriteOrigin::Wire,
    )
    .await
}

/// v62.0.0 (LF-fix1; CIRISPersist#916, `FSD/SECOND_DEVICE.md` §3) — **the
/// receive door's re-wrap, on the edition-2 wire.** An owner-binding
/// `delegates_to(owner → device)` arriving from a peer is the moment a minter
/// learns a member has a device: this node re-wraps its OWN epochs to it
/// ([`FederationDirectory::rewrap_own_epochs_for_device`], through
/// [`rewrap_after_admission`](crate::federation::rewrap_after_admission)).
///
/// The hook ran in the typed replicated attestation door
/// (`attestation_apply::apply_planned`, on an inserted row). An edition-2
/// binding never reaches that plan: it is offered here as its statements and
/// concludes when the bound node's voice completes it
/// ([`StatementOutcome::Row`]: the typed row was written by THIS call; a
/// further voice of a landed row is `Voice`, a row still short is `Pending`).
/// So the receive door that is open asks, once the row has concluded and
/// every voice is stored (the owner seat counts the bound node's voice). The
/// plain statement door ([`put_statement`]) does not: as before, a host's
/// local write re-wraps through its own door.
///
/// The row stands whatever happens here: a failed read or re-wrap is logged
/// and left to the pending-`KeyGrant` sweep, as on the typed door. The row is
/// read back only for a `delegates_to` statement, so no other row pays a read.
async fn rewrap_for_a_received_owner_binding<F>(dir: &F, bytes: &[u8], out: &StatementOutcome)
where
    F: FederationDirectory + ?Sized,
{
    let StatementOutcome::Row { row_id, .. } = out else {
        return;
    };
    let is_delegation = super::emit::family_of_statement(bytes).is_some_and(|(_, row_type)| {
        row_type == crate::federation::types::attestation_type::DELEGATES_TO
    });
    if !is_delegation {
        return;
    }
    match dir.get_attestation(&row_id.hex()).await {
        Ok(Some(row)) => {
            if let Some((owner, device)) = crate::federation::owner_binding_of(&row) {
                crate::federation::rewrap_after_admission(dir, &owner, &device).await;
            }
        }
        Ok(None) => {}
        Err(e) => tracing::warn!(
            error = %e,
            row_id = %row_id.hex(),
            "a received delegation concluded; reading it back for the owner-binding re-wrap \
             failed, and the re-wrap is left to the pending-KeyGrant sweep (#916)"
        ),
    }
}

/// v62.0.0 (RL-fix1, lead ruling (B)) — [`apply_replicated_statement`] with
/// the host's FEED POSITION of the offered statement: an accord row this node
/// cannot judge (no genesis bundle held) answers
/// `Refused { AccordRootNotHeld }` as it does there, the cursor advances, and
/// the first such skip on `(feed.plane, feed.peer)` is recorded as a
/// watermark ([`super::accord_rescan::note_skip`]); the host re-pulls from it
/// once [`super::accord_rescan::rescan_needed`] names it. Every other
/// outcome is [`apply_replicated_statement`]'s.
///
/// # Errors
/// As [`apply_replicated_statement`]; a feed field empty or too long; the
/// watermark store.
pub async fn apply_replicated_statement_at_feed<F>(
    dir: &F,
    bytes: &[u8],
    offered_id: &Digest32,
    feed: &super::accord_rescan::FeedPosition,
) -> Result<ReplicatedStatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    use crate::federation::attestation_apply::AttestationRefusalReason;
    let out = Box::pin(apply_replicated_statement(dir, bytes, offered_id)).await?;
    if matches!(
        out,
        ReplicatedStatementOutcome::Refused {
            reason: AttestationRefusalReason::AccordRootNotHeld
        }
    ) {
        Box::pin(super::accord_rescan::note_skip(dir, feed)).await?;
    }
    Ok(out)
}

/// v62.0.0 — **the statement door.** One statement through `ask::admit`
/// (Verify judges it; persist stores the bytes and indexes the names).
///
/// # Errors
/// The door's refusals; storage failures.
pub async fn put_statement<F>(
    dir: &F,
    bytes: &[u8],
    offered_id: Option<&Digest32>,
    tier: &str,
) -> Result<StatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    put_statement_with_origin(
        dir,
        bytes,
        offered_id,
        tier,
        crate::federation::replication::admission::WriteOrigin::Wire,
    )
    .await
}

/// v62.0.0 (JSON-cut slice B) — [`put_statement`] with the mapped row's
/// write origin: `Authored` for a statement THIS node produced and signed
/// in-process (`edition2::emit`), so its own producers are metered as local
/// authorship (CIRISPersist#804), never as a stranger's wire write.
///
/// # Errors
/// As [`put_statement`].
pub async fn put_statement_with_origin<F>(
    dir: &F,
    bytes: &[u8],
    offered_id: Option<&Digest32>,
    tier: &str,
    origin: crate::federation::replication::admission::WriteOrigin,
) -> Result<StatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62 switch: the statement door is `ask::admit` (Verify judges one
    // statement; persist's own one-row checks; store the bytes, index the
    // names). No fold, plane door, projection or descent runs after it. The
    // clock is read ONCE here and handed to the door. `tier` and `origin`
    // are unused until the next step removes them.
    let _ = tier;
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    // A device's add counts only when the kernel concludes it
    // (`ask::seats::occurrence_concluded`); any error reads "not concluded".
    let concluded = crate::ask::concluded::SeatsConcluded::new(dir.as_dyn_directory());
    // v62.0.3 (CC 4.5.3) — a small file a standing takedown tombstone names
    // is refused at every arrival (`purge_tombstoned`).
    crate::ask::takedown::refuse_tombstoned_statement(dir, bytes).await?;
    // v62.0.3 (CC 5.4.6, 6.1.9) — an addressed row (`self` plus a signed
    // `for_key_id`) is held by the signer's self and that contact alone.
    if !matches!(
        origin,
        crate::federation::replication::admission::WriteOrigin::Authored
    ) {
        crate::ask::addressed::refuse_not_recipient(dir, bytes).await?;
    }
    let admitted = crate::ask::admit::admit(dir, bytes, offered_id, &concluded, now_ms).await?;
    let family = super::emit::family_of_statement(bytes)
        .map(|(f, _)| f)
        .unwrap_or_default();
    // v62.0.3 (CIRISServer#915; restored, v62.0.0 slice J0) — a kept
    // `key:record` or `key:revocation` refreshes its key's read models:
    // `federation_keys` (`projection::project_recorded_key`) and
    // `federation_revocations` (`projection::project_key_revocations`, the
    // crate's `key_end::key_ends`). Storage the earlier store's readers need
    // (the signer FKs, the hard_case door's attester, `revocations_for`),
    // never read back by an edition-2 gate.
    if matches!(admitted, crate::ask::admit::Admitted::Kept { .. }) {
        let kid = if family == KEY_RECORD_FAMILY {
            super::liveness::recorded_kid(bytes)
        } else if family == super::liveness::KEY_REVOCATION_FAMILY {
            crate::ask::rows::decode_statement(bytes)
                .ok()
                .and_then(|a| kid_of_identity_ref(&a.sub))
        } else {
            None
        };
        if let Some(kid) = kid {
            super::projection::project_key_revocations(dir, &kid).await?;
        }
    }
    Ok(crate::ask::admit::statement_outcome(&admitted, &family))
}

/// v62.0.0 — the replicated statement door with a stated write origin.
///
/// # Errors
/// As [`put_statement`].
pub async fn apply_replicated_statement_with_origin<F>(
    dir: &F,
    bytes: &[u8],
    offered_id: &Digest32,
    origin: crate::federation::replication::admission::WriteOrigin,
) -> Result<ReplicatedStatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    use crate::federation::attestation_apply::AttestationRefusalReason;
    // v62 switch: dropped here: the accord-root pre-check
    // (`accord_rescan::accord_root_not_held`, refusal `AccordRootNotHeld`) and
    // the owner-binding re-wrap after a received delegation
    // (`rewrap_for_a_received_owner_binding`, #916): both read derived tables.
    match put_statement_with_origin(dir, bytes, Some(offered_id), INGEST_TIER, origin).await {
        Ok(out) => {
            let new = match &out {
                StatementOutcome::KeyPlane { new, .. }
                | StatementOutcome::Voice { new, .. }
                | StatementOutcome::Row { new, .. }
                | StatementOutcome::Pending { new, .. }
                | StatementOutcome::Dropped { new, .. } => *new,
            };
            Ok(if new {
                ReplicatedStatementOutcome::Admitted(out)
            } else {
                ReplicatedStatementOutcome::Unchanged(out)
            })
        }
        Err(Error::Conflict(_) | Error::KeyRecordConflict { .. }) => {
            Ok(ReplicatedStatementOutcome::Refused {
                reason: AttestationRefusalReason::StoreConflict,
            })
        }
        Err(e) => Err(e),
    }
}
