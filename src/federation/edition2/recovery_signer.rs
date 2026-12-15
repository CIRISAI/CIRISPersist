//! v62.0.0 (wave O1; CC 4.2.6, the RULINGS entry) — **a recovery key is
//! refused as a signing key, by its public key material.**
//!
//! A holder's recovery key signs one thing: a genesis bundle's recovery
//! voice, which the bundle reader (`edition2::genesis`) judges. At the row
//! door ([`super::ingest::put_statement`]) a statement whose signing key is a
//! recovery key committed or spent by any genesis bundle held is refused
//! finally ([`crate::federation::malformed_row::RECOVERY_KEY_IS_NOT_A_SIGNER`]),
//! before the key-of-issuer check and the liveness lookups, and nothing is
//! held. Without this, the key's record (filed under the HOLDER's identity,
//! the recovery bundle names it) left the statement waiting on an unknown
//! signer, a wait that would admit it on a later look.
//!
//! The statement header carries only the signing key's thumbprint. Its
//! public key is read from the key records this node holds that record that
//! thumbprint: the statement itself when it is a `key:record`, the records
//! filed under the key's own identity, and the rows the held bundles name.
//! Each candidate key is matched by its commitment
//! (`recovery_commitment([key])`, Verify's) against the commitments of the
//! holders of the bundles on the reader's genesis line.
//!
//! **A recovery key is a key whose own record is under the holder that the
//! reader's genesis line commits it for.** The line is the bundle the
//! reader's anchor names ([`super::genesis::reader_anchor`]) and every held
//! bundle that descends from it whose holder count is met, whether or not it
//! is in force now (superseded, spent, contested and void readings still
//! count: the reading is monotone). A bundle of another family counts for
//! nothing. A committed key whose record is not held under the committing
//! holder is not refused.
//!
//! **One key per commitment (CC rc20 2.6.1.11 / 4.2.6).** "Each commitment
//! is the CC 3.2 T3 commitment over the holder's one recovery key";
//! `recovery_commitments` is `{ + identity-ref => hash-digest }`, one entry
//! per holder. Verify's reader opens a commitment exactly this way
//! (`recovery_commitment(core::slice::from_ref(rk))`, genesis.rs 1466,
//! 1676, 1747). The single-key match is therefore the reader's own reading,
//! and a commitment over a set of several keys never counts a recovery.
//! The digest is opaque, so a bundle reader cannot see the set's size; the
//! one-key rule is CC's and the reader's, and nothing else opens it.

use std::collections::{BTreeMap, BTreeSet};

use super::genesis::Anchor;
use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::keys::{check_key_record, KEY_RECORD_FAMILY};
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::{identity_ref, thumbprint, Digest32};

use super::ingest::statement_kid;
use super::liveness::statement_parts;
use crate::federation::{malformed_row, Error, FederationDirectory};

/// The public key a `key:record` statement records (its payload `key`),
/// whether or not the record keeps the end rule.
fn recorded_key(statement: &[u8]) -> Option<CompositePublicKey> {
    let (protected, payload) = statement_parts(statement)?;
    if protected.get_int(-70002).and_then(Value::as_text) != Some(KEY_RECORD_FAMILY) {
        return None;
    }
    check_key_record(&payload).ok().map(|r| r.key).or_else(|| {
        let k = payload.get_text("key")?.get_int(-1)?.as_bytes()?;
        CompositePublicKey::from_bytes(k).ok()
    })
}

/// The recovery commitments the reader's genesis line names, by the holder
/// (identity reference) each is the commitment of: every holder of every
/// bundle on the line whose count is met, superseded entries included.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryKeys {
    committed: BTreeMap<String, BTreeSet<Digest32>>,
}

impl RecoveryKeys {
    /// The commitments of the bundles of `placements` on the line the
    /// bundle `anchor` starts: `anchor` itself where it is a first bundle of
    /// `placements`, and every bundle naming a bundle of the line as a
    /// predecessor. Empty where the anchor is not among them.
    #[must_use]
    pub fn of_line(placements: &[super::genesis::GenesisPlacement], anchor: &Digest32) -> Self {
        let mut line: BTreeSet<Digest32> = BTreeSet::new();
        if placements
            .iter()
            .any(|p| p.object_id == *anchor && p.prev.is_none())
        {
            line.insert(*anchor);
        }
        loop {
            let before = line.len();
            for p in placements {
                if p.prev
                    .iter()
                    .chain(p.further_prev.iter())
                    .any(|x| line.contains(x))
                {
                    line.insert(p.object_id);
                }
            }
            if line.len() == before {
                break;
            }
        }
        let mut committed: BTreeMap<String, BTreeSet<Digest32>> = BTreeMap::new();
        for p in placements.iter().filter(|p| line.contains(&p.object_id)) {
            for h in &p.holders {
                committed
                    .entry(h.identity_ref.clone())
                    .or_default()
                    .insert(h.recovery_commitment);
            }
        }
        RecoveryKeys { committed }
    }

    /// No commitment is on the line: nothing to refuse.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.committed.is_empty()
    }

    /// Is `kid` a recovery key of `holder`: does one of `records` (key
    /// records filed under `holder`) carry a key of that thumbprint whose
    /// single-key commitment `holder`'s line names?
    #[must_use]
    pub fn holds<'a>(
        &self,
        kid: &Digest32,
        holder: &str,
        records: impl IntoIterator<Item = &'a [u8]>,
    ) -> bool {
        let Some(commitments) = self.committed.get(holder) else {
            return false;
        };
        records.into_iter().filter_map(recorded_key).any(|k| {
            thumbprint(&k) == *kid
                && commitments.contains(&recovery_commitment(std::slice::from_ref(&k)))
        })
    }
}

const CACHE_LEN: usize = 8;

/// The recovery keys by the held bundle voices they were read from (the
/// reading is a pure function of the voices and the rows they name, which
/// are content-addressed by them). Only a reading with a Valid bundle is
/// kept, so a lineage completed by a later row is re-read.
static RECOVERY_KEYS_CACHE: std::sync::Mutex<Vec<(Digest32, RecoveryKeys)>> =
    std::sync::Mutex::new(Vec::new());

fn voices_key(voices: &[Vec<u8>]) -> Digest32 {
    use sha2::Digest as _;
    let mut sorted: Vec<&Vec<u8>> = voices.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut h = sha2::Sha256::new();
    for v in sorted {
        h.update((v.len() as u64).to_be_bytes());
        h.update(v);
    }
    h.finalize().into()
}

/// **The recovery keys of the reader's line**: one directory read of the held
/// bundle voices; on a cache miss, [`super::genesis::genesis_in_force`]
/// (itself cached by content) and [`RecoveryKeys::of_line`] at the reader's
/// anchor. The cache is keyed by the voices and the anchor.
///
/// # Errors
/// Directory read failures.
pub async fn recovery_keys_in_force<F>(dir: &F) -> Result<RecoveryKeys, Error>
where
    F: FederationDirectory + ?Sized,
{
    let voices = dir
        .edition2_objects(super::genesis::GENESIS_BUNDLE_TYP)
        .await?;
    let Anchor::ObjectId(anchor) = super::genesis::reader_anchor() else {
        return Ok(RecoveryKeys::default());
    };
    if voices.is_empty() {
        return Ok(RecoveryKeys::default());
    }
    let key = {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(voices_key(&voices));
        h.update(anchor);
        let k: Digest32 = h.finalize().into();
        k
    };
    let hit = RECOVERY_KEYS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, r)| r.clone());
    if let Some(r) = hit {
        return Ok(r);
    }
    let held = super::genesis::genesis_in_force(dir).await?;
    let keys = RecoveryKeys::of_line(&held.valid, &anchor);
    if !keys.is_empty() {
        let mut c = RECOVERY_KEYS_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !c.iter().any(|(k, _)| *k == key) {
            if c.len() >= CACHE_LEN {
                c.remove(0);
            }
            c.push((key, keys.clone()));
        }
    }
    Ok(keys)
}

/// **Refuse a statement signed by a recovery key** (module docs). Called
/// after the pure statement gates and before any key lookup:
/// [`super::ingest::put_statement`] and [`super::ingest::verify_carried`].
///
/// # Errors
/// [`malformed_row::RECOVERY_KEY_IS_NOT_A_SIGNER`] (terminal); directory
/// failures.
pub async fn refuse_recovery_key_signer<F>(dir: &F, statement: &[u8]) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    let Some(kid) = statement_kid(statement) else {
        return Ok(());
    };
    let keys = recovery_keys_in_force(dir).await?;
    if keys.is_empty() {
        return Ok(());
    }
    // The statement itself, where it is a key record filed under a holder.
    let filed_under = crate::ask::rows::decode_statement(statement)
        .ok()
        .map(|r| r.sub);
    let mut is_recovery = filed_under
        .as_deref()
        .is_some_and(|h| keys.holds(&kid, h, std::iter::once(statement)));
    // The key records filed under each committing holder.
    if !is_recovery {
        for holder in keys.committed.keys() {
            let records = dir
                .edition2_statements_about(KEY_RECORD_FAMILY, holder)
                .await?;
            if keys.holds(&kid, holder, records.iter().map(Vec::as_slice)) {
                is_recovery = true;
                break;
            }
        }
    }
    if is_recovery {
        return Err(Error::malformed_row(
            super::door::PLANE,
            malformed_row::RECOVERY_KEY_IS_NOT_A_SIGNER,
            format!(
                "the signing key {} is a recovery key the genesis line commits to: a recovery \
                 key signs no row, only its bundle's recovery voice (CC 4.2.6)",
                identity_ref(&kid)
            ),
        ));
    }
    Ok(())
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod holder_tests {
    use super::*;
    use crate::federation::edition2::fixture_genesis::*;

    /// The key's record counts only under the holder whose commitment it is.
    #[test]
    fn a_key_record_under_another_holder_is_not_the_committed_key() {
        let rk = recovery_key(1);
        let pubkey = rk.public_key().clone();
        let kid = thumbprint(&pubkey);
        let holder = identity_ref_of(1);
        let other = identity_ref_of(2);
        let record = recovery_key_record(&holder, &rk, 1_000);
        let keys = RecoveryKeys {
            committed: BTreeMap::from([(
                holder.clone(),
                BTreeSet::from([recovery_commitment(std::slice::from_ref(&pubkey))]),
            )]),
        };
        let records = [record.statement.as_slice()];
        assert!(keys.holds(&kid, &holder, records));
        assert!(
            !keys.holds(&kid, &other, records),
            "a holder the line does not commit it for"
        );
        assert!(
            !keys.holds(&kid, &holder, std::iter::empty()),
            "no record held"
        );
    }
}
