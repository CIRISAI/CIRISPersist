//! Keys and what is worked out about them, people, families and rooms, attestations, consent.
#![allow(unused_variables)] // until the last "not yet" here has gone
use std::cmp::Reverse;
use std::collections::BTreeMap;

use ceg_store::log::Change;
use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::fold::{before, decode, encode, just_after};
use super::{not_yet, spaces, CegBackend, CegStore, Failed};
use crate::federation::edition2::projection::{
    slim_key_envelope, KeyProjection, RevocationProjection,
};
use crate::federation::types::monotonic_admission_instant;
use crate::federation::{Error, KeyRecord, Revocation};

/// The read model of an edition-2 key, as SQLite's line in `federation_keys` has it. Worked out from held records, and
/// written after them by the door. An open does **not** do the rest: `design/ceg-store/step2/KEYS.md`, section 3.
///
/// Instants are kept as SQLite's text. A year of more than four digits cannot be read back from it, and the answer is
/// then the time of the read, as SQLite's is.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Key {
    key_id: String,
    ed25519: String,
    ml_dsa_65: String,
    identity_type: String,
    valid_from: String,
    valid_until: Option<String>,
    content_hash: String,
    signer: String,
    signed_at: String,
    row_hash: String,
    evidence: serde_json::Value,
    record_row: String,
    kid: String,
    /// Its place in the order of serving, when it was first written and when it was last changed. No function that is
    /// written asks for them.
    admitted_at: String,
    mutated_at: Option<String>,
}

/// The read model of an honoured revocation, as SQLite's line in `federation_revocations` has it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Revoked {
    id: String,
    key_id: String,
    by: String,
    reason: Option<String>,
    revoked_at: String,
    effective_at: String,
    revoked_after: Option<String>,
    envelope: serde_json::Value,
    content_hash: String,
    signature: String,
    signer: String,
    signed_at: String,
    row_hash: String,
    subject: String,
    /// How many of this subject came before it: the order among those with one `effective_at`.
    place: u64,
    /// Its place in the order of serving. No function that is written asks for it.
    admitted_at: String,
}

/// Where a space of the two has the last place in the order of serving it gave: its text. No other key is so short.
pub(super) const LAST_PLACE: &[u8] = &[0];

pub(super) fn hash(id: &str) -> [u8; 32] {
    Sha256::digest(id).into()
}

fn key_of(store: &CegStore, key_id: &str) -> Result<Option<Key>, StoreError> {
    let fact = store.fact(spaces::KEYS, &hash(key_id))?;
    fact.map(|f| decode(&f)).transpose()
}

/// The keys of the facts about this subject.
fn revocations_of(store: &CegStore, subject: &[u8; 32]) -> Result<Vec<Vec<u8>>, StoreError> {
    let (mut all, mut from) = (vec![], subject.to_vec());
    loop {
        let page = store.facts(spaces::REVOCATIONS, &from, 256)?;
        let Some(last) = page.last() else {
            return Ok(all);
        };
        from = just_after(last);
        let more = last.starts_with(subject);
        all.extend(page.into_iter().filter(|k| k.starts_with(subject)));
        if !more {
            return Ok(all);
        }
    }
}

/// SQLite's rule for `revoked_key_sha256_ed25519_raw`: 64 lowercase hex digits.
fn subject_of(digest: &str) -> Option<[u8; 32]> {
    let mut subject = [0; 32];
    let lower = !digest.bytes().any(|b| b.is_ascii_uppercase());
    (lower && hex::decode_to_slice(digest, &mut subject).is_ok()).then_some(subject)
}

pub(super) fn text(t: DateTime<Utc>) -> String {
    t.to_rfc3339()
}

/// As SQLite's backend reads its text (`parse_rfc3339`).
pub(super) fn instant(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).map_or_else(|_| crate::host::clock::now(), |t| t.to_utc())
}

fn backend(why: impl Into<String>) -> Error {
    Error::Backend(why.into())
}

fn content_hash(said: &str) -> Result<String, Error> {
    let bytes =
        hex::decode(said).map_err(|e| backend(format!("original_content_hash hex: {e}")))?;
    Ok(hex::encode(bytes))
}

impl Key {
    /// As it is first written, with this place.
    fn new(key: &KeyProjection, place: String) -> Result<Self, Error> {
        Ok(Self {
            key_id: key.key_id.clone(),
            ed25519: key.pubkey_ed25519_base64.clone(),
            ml_dsa_65: key.pubkey_ml_dsa_65_base64.clone(),
            identity_type: key.identity_type.clone(),
            valid_from: text(key.valid_from),
            valid_until: key.valid_until.map(text),
            content_hash: content_hash(&key.original_content_hash)?,
            signer: key.scrub_key_id.clone(),
            signed_at: text(key.scrub_timestamp),
            row_hash: key.persist_row_hash.clone(),
            evidence: key.attestation_evidence.clone(),
            record_row: hex::encode(key.record_row_id),
            kid: hex::encode(key.kid),
            admitted_at: place,
            mutated_at: None,
        })
    }

    fn record(self) -> Result<KeyRecord, StoreError> {
        let mut row = [0; 32];
        hex::decode_to_slice(&self.record_row, &mut row)
            .map_err(|_| StoreError::Invalid("a key whose record has no row"))?;
        Ok(KeyRecord {
            identity_ref: self.key_id.clone(),
            key_id: self.key_id,
            pubkey_ed25519_base64: self.ed25519,
            pubkey_ml_dsa_65_base64: Some(self.ml_dsa_65),
            algorithm: "hybrid".into(),
            identity_type: self.identity_type,
            valid_from: instant(&self.valid_from),
            valid_until: self.valid_until.as_deref().map(instant),
            registration_envelope: slim_key_envelope(&row),
            original_content_hash: self.content_hash,
            // the record's statement has it
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: self.signer,
            scrub_timestamp: instant(&self.signed_at),
            pqc_completed_at: Some(instant(&self.signed_at)),
            persist_row_hash: self.row_hash,
            capability_roles: vec![],
            attestation_evidence: Some(self.evidence).filter(|e| !e.is_null()),
            consent_role: None,
            additional_scrubs: vec![],
        })
    }
}

impl Revoked {
    fn new(rev: &RevocationProjection, place: u64, admitted_at: String) -> Result<Self, Error> {
        Ok(Self {
            id: rev.revocation_id.clone(),
            key_id: rev.revoked_key_id.clone(),
            by: rev.revoking_key_id.clone(),
            reason: rev.reason.clone(),
            revoked_at: text(rev.revoked_at),
            effective_at: text(rev.effective_at),
            revoked_after: rev.revoked_after.map(text),
            envelope: rev.revocation_envelope.clone(),
            content_hash: content_hash(&rev.original_content_hash)?,
            signature: rev.scrub_signature_classical.clone(),
            signer: rev.scrub_key_id.clone(),
            signed_at: text(rev.scrub_timestamp),
            row_hash: rev.persist_row_hash.clone(),
            subject: rev.revoked_key_sha256_ed25519_raw.clone(),
            place,
            admitted_at,
        })
    }

    fn revocation(self) -> Revocation {
        Revocation {
            revocation_id: self.id,
            revoked_key_id: Some(self.key_id),
            revoked_key_sha256_ed25519_raw: self.subject,
            revoking_key_id: self.by,
            reason: self.reason,
            revoked_at: instant(&self.revoked_at),
            effective_at: instant(&self.effective_at),
            revocation_envelope: self.envelope,
            original_content_hash: self.content_hash,
            scrub_signature_classical: self.signature,
            scrub_signature_pqc: None,
            scrub_key_id: self.signer,
            scrub_timestamp: instant(&self.signed_at),
            pqc_completed_at: None,
            observed_region: "us".into(),
            revoked_after: self.revoked_after.as_deref().map(instant),
            persist_row_hash: self.row_hash,
        }
    }
}

/// The places in one order of serving: each later than all before it, also where the clock goes back.
pub(super) struct Places(pub(super) Option<DateTime<Utc>>);

impl Places {
    pub(super) fn of(store: &CegStore, space: ceg_store::types::Space) -> Result<Self, StoreError> {
        let last = before(store.fact(space, LAST_PLACE))?;
        Ok(Self(
            last.map(|l| decode::<String>(&l))
                .transpose()?
                .as_deref()
                .map(instant),
        ))
    }

    pub(super) fn next(&mut self) -> String {
        let next = monotonic_admission_instant(crate::host::clock::now(), self.0);
        self.0 = Some(next);
        text(next)
    }
}

/// The subject of the revocation with this id, if one is held. SQLite takes an id once in the whole table, whatever
/// subject it comes with, so each revocation has a second fact, under the hash of its id alone.
fn subject_of_id(store: &CegStore, id: &[u8; 32]) -> Result<Option<[u8; 32]>, StoreError> {
    let fact = before(store.fact(spaces::REVOCATIONS, id))?;
    Ok(fact.and_then(|f| f.try_into().ok()))
}

/// Delete the lines of the keys that ended before this instant, and only those: their records are statements. How many. One that is
/// damaged stays, for nobody knows when it ended.
pub(super) fn delete_expired(
    s: &super::held::Statements,
    end: DateTime<Utc>,
) -> Result<usize, StoreError> {
    let expired = |key: &[u8]| -> Result<bool, StoreError> {
        let Some(fact) = before(s.store.fact(spaces::KEYS, key))? else {
            return Ok(false);
        };
        let until = decode::<Key>(&fact)?.valid_until;
        Ok(until.is_some_and(|u| instant(&u) < end))
    };
    let (mut gone, mut from) = (0, vec![]);
    loop {
        let page = s.store.facts(spaces::KEYS, &from, 256)?;
        let Some(last) = page.last() else {
            return Ok(gone);
        };
        from = just_after(last);
        let mut old = vec![];
        for key in page.into_iter().filter(|k| k != LAST_PLACE) {
            if expired(&key)? {
                old.push(key);
            }
        }
        if old.is_empty() {
            continue;
        }
        let _alone = s.lock();
        let mut changes = vec![];
        for key in &old {
            // it can have been written anew meanwhile
            if expired(key)? {
                changes.push(Change {
                    space: spaces::KEYS,
                    key,
                    value: None,
                });
            }
        }
        s.store.change(&changes)?;
        gone += changes.len();
    }
}

/// What one call writes: keys and revocations by the hash of their id.
#[derive(Default)]
struct Written {
    keys: BTreeMap<[u8; 32], Key>,
    revocations: BTreeMap<[u8; 32], ([u8; 32], Revoked)>,
}

impl Written {
    fn key(&self, store: &CegStore, key_id: &str) -> Result<Option<Key>, StoreError> {
        match self.keys.get(&hash(key_id)) {
            Some(key) => Ok(Some(key.clone())),
            None => key_of(store, key_id),
        }
    }

    fn put_key(
        &mut self,
        store: &CegStore,
        key: &KeyProjection,
        places: &mut Places,
    ) -> Result<(), Failed<Error>> {
        let mut now = Key::new(key, String::new())?;
        match before(self.key(store, &key.key_id))? {
            None => now.admitted_at = places.next(),
            Some(old) => {
                (now.admitted_at, now.mutated_at) =
                    (old.admitted_at.clone(), old.mutated_at.clone());
                if now == old {
                    return Ok(());
                }
                now.mutated_at = Some(places.next());
            }
        }
        self.keys.insert(hash(&key.key_id), now);
        Ok(())
    }

    fn put_revocation(
        &mut self,
        store: &CegStore,
        rev: &RevocationProjection,
        places: &mut Places,
    ) -> Result<(), Failed<Error>> {
        let mut now = Revoked::new(rev, 0, String::new())?;
        let Some(subject) = subject_of(&now.subject) else {
            return Err(backend(
                "edition-2 revocation projection: CHECK constraint failed: the revoked key's digest",
            )
            .into());
        };
        let id = hash(&rev.revocation_id);
        let elsewhere = subject_of_id(store, &id)?.is_some_and(|s| s != subject);
        let there = before(store.fact(spaces::REVOCATIONS, &[subject, id].concat()))?.is_some();
        if elsewhere || there || self.revocations.contains_key(&id) {
            return Ok(());
        }
        let held = revocations_of(store, &subject)?;
        for signer in [&rev.revoking_key_id, &rev.scrub_key_id] {
            if self.key(store, signer)?.is_none() {
                return Err(backend(
                    "edition-2 revocation projection: FOREIGN KEY constraint failed",
                )
                .into());
            }
        }
        let here = self.revocations.values().filter(|(s, _)| *s == subject);
        now.place = (held.len() + here.count()) as u64;
        now.admitted_at = places.next();
        self.revocations.insert(id, (subject, now));
        Ok(())
    }
}

impl CegBackend {
    // Backend

    pub(crate) async fn resolve_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<String>, crate::store::Error> {
        not_yet("resolve_identity_for_occurrence")
    }

    pub(crate) async fn admission_family_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        not_yet("admission_family_key_ids")
    }

    pub(crate) async fn admission_community_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        not_yet("admission_community_key_ids")
    }

    // FederationDirectory

    pub(crate) async fn clear_occurrence_projection(
        &self,
        identity_key_id: &str,
        occurrence_key_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("clear_occurrence_projection")
    }

    pub(crate) async fn upsert_edition2_key_projection(
        &self,
        set: &crate::federation::edition2::projection::ProjectionSet,
    ) -> Result<(), crate::federation::Error> {
        let set = set.clone();
        self.statements("upsert_edition2_key_projection", move |s| {
            let (_lock, store) = (s.lock(), s.store);
            let mut written = Written::default();
            let mut keys_at = Places::of(store, spaces::KEYS)?;
            for key in &set.keys {
                written.put_key(store, key, &mut keys_at)?;
            }
            let mut revoked_at = Places::of(store, spaces::REVOCATIONS)?;
            for rev in &set.revocations {
                written.put_revocation(store, rev, &mut revoked_at)?;
            }
            // SQLite asks for a key's signer at the end of the transaction, so it may come later in the same call
            for key in written.keys.values() {
                if written.key(store, &key.signer)?.is_none() {
                    let why = "edition-2 projection: FOREIGN KEY constraint failed";
                    return Err(backend(why).into());
                }
            }
            let mut facts = vec![];
            for (key, value) in &written.keys {
                facts.push((spaces::KEYS, key.to_vec(), encode(value)?));
            }
            for (id, (subject, value)) in &written.revocations {
                let key = [*subject, *id].concat();
                facts.push((spaces::REVOCATIONS, key, encode(value)?));
                facts.push((spaces::REVOCATIONS, id.to_vec(), subject.to_vec()));
            }
            for (space, some, places) in [
                (spaces::KEYS, !written.keys.is_empty(), keys_at),
                (
                    spaces::REVOCATIONS,
                    !written.revocations.is_empty(),
                    revoked_at,
                ),
            ] {
                if some {
                    facts.push((space, LAST_PLACE.to_vec(), encode(&places.0.map(text))?));
                }
            }
            let changes: Vec<_> = facts
                .iter()
                .map(|(space, key, value)| Change {
                    space: *space,
                    key,
                    value: Some(value),
                })
                .collect();
            // nothing new: nothing is written, and it costs no sync
            Ok(store.change(&changes)?)
        })
        .await
    }

    pub(crate) async fn key_edition(
        &self,
        key_id: &str,
    ) -> Result<Option<i16>, crate::federation::Error> {
        not_yet("key_edition")
    }

    pub(crate) async fn withdraws_admission_depth(
        &self,
        attestation_id: &str,
    ) -> Result<Option<usize>, crate::federation::Error> {
        not_yet("withdraws_admission_depth")
    }

    pub(crate) async fn trust_direction_held_among(
        &self,
        attestation_ids: &[String],
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("trust_direction_held_among")
    }

    pub(crate) async fn list_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<Vec<crate::federation::types::KeyRegistrationHistoryRow>, crate::federation::Error>
    {
        not_yet("list_key_registration_history")
    }

    pub(crate) async fn apply_replicated_key_record(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        not_yet("apply_replicated_key_record")
    }

    pub(crate) async fn put_public_key(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_public_key")
    }

    pub(crate) async fn lookup_public_key(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::KeyRecord>, crate::federation::Error> {
        let (key_id, absence) = (key_id.to_owned(), self.absence());
        self.store("lookup_public_key", move |store| {
            let key = key_of(store, &key_id)?;
            if key.is_none() {
                absence.may_lack("lookup_public_key");
            }
            Ok(key.map(Key::record).transpose()?)
        })
        .await
    }

    pub(crate) async fn lookup_keys_for_identity(
        &self,
        identity_ref: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        not_yet("lookup_keys_for_identity")
    }

    pub(crate) async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        not_yet("list_keys_by_identity_type")
    }

    pub(crate) async fn record_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
        superseded_by: Option<&str>,
        authority_decision_digest: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("record_role_withdrawal")
    }

    pub(crate) async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, crate::federation::Error>
    {
        not_yet("lookup_role_withdrawal")
    }

    pub(crate) async fn key_grant_held_owner(
        &self,
        axis: &crate::federation::key_grant::KeyGrantAxis,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("key_grant_held_owner")
    }

    pub(crate) async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_referencing")
    }

    pub(crate) async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_composers_referencing_any")
    }

    pub(crate) async fn list_attestations_citing_by_dimension(
        &self,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_citing_by_dimension")
    }

    pub(crate) async fn list_attestations_by_dimension_citing(
        &self,
        attesting_key_id: &str,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_by_dimension_citing")
    }

    pub(crate) async fn list_consent_peers_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_consent_peers_for")
    }

    pub(crate) async fn list_consent_peers(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_consent_peers")
    }

    pub(crate) async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_live_consent_grants_by")
    }

    pub(crate) async fn list_live_consent_grants_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_live_consent_grants_for")
    }

    pub(crate) async fn list_local_tier_attestations(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_local_tier_attestations")
    }

    pub(crate) async fn list_attestations_for_migration(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_for_migration")
    }

    pub(crate) async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_key_plane_wire_hashes_since")
    }

    pub(crate) async fn known_wire_hash_contains(
        &self,
        kind: &str,
        content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("known_wire_hash_contains")
    }

    pub(crate) async fn list_known_wire_hashes_since(
        &self,
        kind: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::KnownWireHash>, crate::federation::Error> {
        not_yet("list_known_wire_hashes_since")
    }

    pub(crate) async fn evict_known_wire_hashes(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        bound: u64,
    ) -> Result<crate::federation::KnownHashEviction, crate::federation::Error> {
        not_yet("evict_known_wire_hashes")
    }

    pub(crate) async fn list_expired_attestation_ids(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_expired_attestation_ids")
    }

    pub(crate) async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("attestations_binding_content")
    }

    pub(crate) async fn attestations_binding_content_with_placements(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("attestations_binding_content_with_placements")
    }

    pub(crate) async fn put_revocation(
        &self,
        revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_revocation")
    }

    pub(crate) async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<crate::federation::Revocation>, crate::federation::Error> {
        let Some(subject) = subject_of(revoked_key_sha256_ed25519_raw) else {
            return Ok(vec![]);
        };
        let absence = self.absence();
        self.store("revocations_for_subject", move |store| {
            // a list with revocations in it can lack one too
            absence.may_lack("revocations_for_subject");
            let mut all: Vec<Revoked> = vec![];
            for key in revocations_of(store, &subject)? {
                all.extend(
                    store
                        .fact(spaces::REVOCATIONS, &key)?
                        .map(|f| decode(&f))
                        .transpose()?,
                );
            }
            // by the text, as SQLite does
            all.sort_by(|a, b| {
                (Reverse(&a.effective_at), a.place).cmp(&(Reverse(&b.effective_at), b.place))
            });
            Ok(all.into_iter().map(Revoked::revocation).collect())
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn test_seam_put_identity_occurrence(
        &self,
        occurrence: crate::federation::IdentityOccurrence,
    ) -> Result<(), crate::federation::Error> {
        not_yet("test_seam_put_identity_occurrence")
    }

    pub(crate) async fn put_identity_occurrence_edition2(
        &self,
        bind: crate::federation::edition2::occurrence::OccurrenceBind,
        door: crate::federation::DoorToken,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("put_identity_occurrence_edition2")
    }

    pub(crate) async fn store_projected_trust(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_projected_trust")
    }

    pub(crate) async fn retract_projected_trust(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("retract_projected_trust")
    }

    pub(crate) async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        not_yet("list_identity_occurrences_for")
    }

    pub(crate) async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, crate::federation::Error> {
        not_yet("list_signed_identity_occurrences_for")
    }

    pub(crate) async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        // Nobody can write an occurrence here: `store_edition2_occurrence` and the two `store_planned_` functions beside it
        // are not written, and no door of Persist comes to one of them. Who writes one of them writes this read with
        // it, and so does the mover of step 4, for an older store can have occurrences (`ROOM-TRACES.md`).
        Ok(vec![])
    }

    pub(crate) async fn list_identity_occurrence_history_by_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::OccurrenceAssertion>, crate::federation::Error> {
        not_yet("list_identity_occurrence_history_by_occurrence")
    }

    pub(crate) async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        not_yet("lookup_identity_for_occurrence")
    }

    pub(crate) async fn lookup_family(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::Family>, crate::federation::Error> {
        not_yet("lookup_family")
    }

    pub(crate) async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Family>, crate::federation::Error> {
        not_yet("list_families_for_member")
    }

    pub(crate) async fn list_lineage_head_cosigns_for(
        &self,
        lineage_key_id: &str,
    ) -> Result<Vec<crate::federation::lineage_witness::LineageHeadCosign>, crate::federation::Error>
    {
        not_yet("list_lineage_head_cosigns_for")
    }

    pub(crate) async fn lookup_signed_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::SignedCommunity>, crate::federation::Error> {
        not_yet("lookup_signed_community")
    }

    pub(crate) async fn lookup_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::Community>, crate::federation::Error> {
        not_yet("lookup_community")
    }

    pub(crate) async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        not_yet("list_communities_for_member")
    }

    pub(crate) async fn put_identity_occurrence_revocation_edition2(
        &self,
        revocation: crate::federation::IdentityOccurrenceRevocation,
        door: crate::federation::DoorToken,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_identity_occurrence_revocation_edition2")
    }

    pub(crate) async fn read_group_plane_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<
        Option<(crate::federation::group_plane::GroupSigned, Option<String>)>,
        crate::federation::Error,
    > {
        not_yet("read_group_plane_object")
    }

    pub(crate) async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrenceRevocation>, crate::federation::Error>
    {
        not_yet("list_identity_occurrence_revocations_for")
    }

    pub(crate) async fn list_family_membership_revocations_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipRevocation>, crate::federation::Error> {
        not_yet("list_family_membership_revocations_for")
    }

    pub(crate) async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_community_membership_revocations_for")
    }

    pub(crate) async fn list_family_membership_widenings_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipWidening>, crate::federation::Error> {
        not_yet("list_family_membership_widenings_for")
    }

    pub(crate) async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, crate::federation::Error> {
        not_yet("list_community_membership_widenings_for")
    }

    pub(crate) async fn community_roster_signers(
        &self,
        community_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        not_yet("community_roster_signers")
    }

    pub(crate) async fn family_roster_signers(
        &self,
        family_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        not_yet("family_roster_signers")
    }

    pub(crate) async fn withdraw_location_proof(
        &self,
        proof: crate::federation::SignedLocationProof,
    ) -> Result<(), crate::federation::Error> {
        not_yet("withdraw_location_proof")
    }

    pub(crate) async fn list_location_proofs_for(
        &self,
        subject_key_id: &str,
    ) -> Result<Vec<crate::federation::LocationProof>, crate::federation::Error> {
        not_yet("list_location_proofs_for")
    }

    pub(crate) async fn list_consent_revocations(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_consent_revocations")
    }

    pub(crate) async fn communities_containing(
        &self,
        cell_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        not_yet("communities_containing")
    }

    pub(crate) async fn list_signed_families_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamily>, crate::federation::Error> {
        not_yet("list_signed_families_since")
    }

    pub(crate) async fn list_signed_communities_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunity>, crate::federation::Error> {
        not_yet("list_signed_communities_since")
    }

    pub(crate) async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, crate::federation::Error> {
        not_yet("list_signed_location_proofs_since")
    }

    pub(crate) async fn list_signed_family_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_signed_family_membership_revocations_since")
    }

    pub(crate) async fn list_signed_community_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_signed_community_membership_revocations_since")
    }

    pub(crate) async fn list_signed_community_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipWidening>, crate::federation::Error>
    {
        not_yet("list_signed_community_membership_widenings_since")
    }

    pub(crate) async fn list_signed_family_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipWidening>, crate::federation::Error>
    {
        not_yet("list_signed_family_membership_widenings_since")
    }

    pub(crate) async fn attestation_type_census(
        &self,
    ) -> Result<Vec<crate::federation::row_type::AttestationTypeCount>, crate::federation::Error>
    {
        not_yet("attestation_type_census")
    }

    pub(crate) async fn list_attestations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        not_yet("list_attestations_since")
    }

    pub(crate) async fn get_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("get_attestation")
    }

    pub(crate) async fn lookup_trust(
        &self,
        key: &str,
    ) -> Result<Option<crate::federation::TrustRow>, crate::federation::Error> {
        not_yet("lookup_trust")
    }

    pub(crate) async fn list_trusted_keys(
        &self,
        filter: crate::federation::TrustFilter,
    ) -> Result<Vec<crate::federation::TrustRow>, crate::federation::Error> {
        not_yet("list_trusted_keys")
    }

    pub(crate) async fn update_peer_trust(
        &self,
        key_id: &str,
        trust: crate::federation::TrustClass,
    ) -> Result<(), crate::federation::Error> {
        not_yet("update_peer_trust")
    }

    // AttestationStore

    pub(crate) async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("composer_replay_held")
    }

    pub(crate) async fn repair_withdraws_depth(
        &self,
        attestation_id: &str,
        depth: usize,
    ) -> Result<(), crate::federation::Error> {
        not_yet("repair_withdraws_depth")
    }

    pub(crate) async fn store_planned_local_attestation(
        &self,
        planned: crate::federation::attestation_admit::PlannedLocalAttestation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_local_attestation")
    }

    pub(crate) async fn trace_agent_id_hash(
        &self,
        trace_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("trace_agent_id_hash")
    }

    pub(crate) async fn delete_attestation(
        &self,
        attestation_id: &str,
        only_if_hash: Option<&str>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("delete_attestation")
    }

    pub(crate) async fn set_aside_form_refused(
        &self,
        row: &crate::federation::Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("set_aside_form_refused")
    }

    // GroupPlaneStore

    pub(crate) async fn group_plane_present(&self) -> Result<bool, crate::federation::Error> {
        not_yet("group_plane_present")
    }

    pub(crate) async fn read_group_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<Option<crate::federation::group_plane::GroupSigned>, crate::federation::Error> {
        not_yet("read_group_object")
    }

    pub(crate) async fn read_group_plane(
        &self,
        table: crate::federation::group_plane::GroupPlaneTable,
    ) -> Result<crate::federation::group_plane::GroupPlaneRead, crate::federation::Error> {
        not_yet("read_group_plane")
    }

    // SweepStore

    pub(crate) async fn read_expired_attestation_ids(
        &self,
        selection: crate::federation::sweep_plan::ExpiredSelection,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("read_expired_attestation_ids")
    }

    pub(crate) async fn evict_known_wire_hashes_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<(u64, u64), crate::federation::Error> {
        not_yet("evict_known_wire_hashes_before")
    }

    // ReadPlanStore

    pub(crate) async fn read_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<
        Vec<crate::federation::read_plan::StoredKeyRegistrationHistory>,
        crate::federation::Error,
    > {
        not_yet("read_key_registration_history")
    }

    pub(crate) async fn read_renditions(
        &self,
        original_sha256: [u8; 32],
    ) -> Result<Vec<crate::federation::renditions::Rendition>, crate::federation::Error> {
        not_yet("read_renditions")
    }

    // OccurrenceStore

    pub(crate) async fn store_planned_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<crate::federation::occurrence_admit::OccurrenceWrite, crate::federation::Error>
    {
        not_yet("store_planned_occurrence")
    }

    pub(crate) async fn store_planned_local_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_local_occurrence")
    }

    pub(crate) async fn store_edition2_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_edition2_occurrence")
    }

    // FamilyStore

    pub(crate) async fn store_planned_family(
        &self,
        row: crate::federation::types::Family,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_family")
    }

    pub(crate) async fn store_family_signature(
        &self,
        planned: crate::federation::family_admit::PlannedFamilySignature,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_family_signature")
    }

    pub(crate) async fn store_planned_family_revocation(
        &self,
        revocation: &crate::federation::SignedFamilyMembershipRevocation,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_family_revocation")
    }

    pub(crate) async fn store_planned_family_widening(
        &self,
        widening: &crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_family_widening")
    }

    // ConsentStore

    pub(crate) async fn trust_granter(
        &self,
        key: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("trust_granter")
    }

    pub(crate) async fn store_trust_revocation(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_trust_revocation")
    }

    pub(crate) async fn store_planned_trust_grant(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_trust_grant")
    }

    pub(crate) async fn read_consent_peer_rows(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<Vec<crate::federation::consent_admit::ConsentPeerRow>, crate::federation::Error>
    {
        not_yet("read_consent_peer_rows")
    }

    pub(crate) async fn read_live_consent_grant_candidates(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        not_yet("read_live_consent_grant_candidates")
    }

    pub(crate) async fn read_consent_revocation_candidates(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("read_consent_revocation_candidates")
    }

    // KeyPlaneStore

    pub(crate) async fn read_key_plane_wire_hashes(
        &self,
        read: crate::federation::key_plane::KeyPlaneHoldingsRead,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("read_key_plane_wire_hashes")
    }

    // CommunityStore

    pub(crate) async fn store_planned_community(
        &self,
        planned: crate::federation::community_admit::CommunityInsert,
    ) -> Result<crate::federation::community_admit::StoredCommunity, crate::federation::Error> {
        not_yet("store_planned_community")
    }

    pub(crate) async fn store_planned_community_revocation(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityRevocation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_community_revocation")
    }

    pub(crate) async fn store_planned_community_widening(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityWidening,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_community_widening")
    }
}
