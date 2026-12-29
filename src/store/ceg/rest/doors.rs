//! What a few doors of the engine keep: the rules by which an operator denies a transport identity (`blackhole_rules`),
//! the hard cases this node saw (`hard_case_events`), and how many past epochs of a room's keys to keep
//! (`DOORS-2.md`). And two reads of tables that nobody writes any more.
//!
//! No statement says any of it: it is this device's own.
use std::collections::BTreeMap;

use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::federation::attestation_admit::{record_hard_case_planned, PlannedHardCase};
use crate::federation::attestation_query::{AttestationQuery, QueryRows, QueryTier};
use crate::federation::blackhole::{compute_blackhole_row_hash, validate_identity_hash_len};
use crate::federation::hard_case::{
    held_occupant, project_hard_case_row, projection_outranks, record_foreign_occupant_fallback,
    HeldOccupant,
};
use crate::federation::types::Attestation;
use crate::federation::{
    BlackholeRecord, BlobError, CanonicalWithdrawal, Error, HardCaseEvent, HardCaseFilter,
};
use crate::store::ceg::blobs::facts::{get, is_there, key, under, Batch};
use crate::store::ceg::fold::{before, encode};
use crate::store::ceg::keys::hash;
use crate::store::ceg::{not_yet, spaces, CegBackend, CegStore};

/// How many past epochs one minter's keys of a room are to be kept for. The names are here for whoever lists the rooms.
#[derive(Serialize, Deserialize)]
struct Keep {
    community: String,
    minter: String,
    past_epochs: u64,
}

/// The rule for this identity. The identity itself is the key: it is 16 bytes of a hash, and where the value is damaged
/// the key alone says whose rule it was.
fn rule(store: &CegStore, at: &[u8]) -> Result<Option<BlackholeRecord>, StoreError> {
    get(store, spaces::BLACKHOLE, at)
}

fn put_rule(store: &CegStore, at: Vec<u8>, rule: &BlackholeRecord) -> Result<(), StoreError> {
    let mut batch = Batch::default();
    batch.put(spaces::BLACKHOLE, at, encode(rule)?);
    batch.write(store)
}

fn row(store: &CegStore, id: &str) -> Result<Option<Attestation>, StoreError> {
    get(store, spaces::ATTESTATIONS, id.as_bytes())
}

fn put_row(store: &CegStore, row: &Attestation) -> Result<(), StoreError> {
    let mut batch = Batch::default();
    let at = row.attestation_id.clone().into_bytes();
    batch.put(spaces::ATTESTATIONS, at, encode(row)?);
    batch.write(store)
}

impl CegBackend {
    // BlackholeRules

    /// The first that was denied first. Two of one instant stand by their identity.
    ///
    /// A damaged rule makes the whole list an error: left out, it would let through what an operator denied. The error
    /// names the identity of each, so that its rule can be said again or removed.
    pub(crate) async fn blackhole_list(&self) -> Result<Vec<BlackholeRecord>, Error> {
        let absence = self.absence();
        self.store("blackhole_list", move |store| {
            absence.is_sure::<Error>("blackhole_list")?;
            let (mut all, mut damaged) = (vec![], vec![]);
            for at in under(store, spaces::BLACKHOLE, &[])? {
                match rule(store, &at) {
                    Err(StoreError::Damaged { .. }) => damaged.push(hex::encode(&at)),
                    // one that went since its key was read is left out: reads take no lock
                    rule => all.extend(rule?),
                }
            }
            if !damaged.is_empty() {
                return Err(Error::Backend(format!(
                    "ceg: blackhole_list: damaged rules, to be said again or removed: {}",
                    damaged.join(", ")
                ))
                .into());
            }
            all.sort_by(|a, b| (a.added_at, &a.identity_hash).cmp(&(b.added_at, &b.identity_hash)));
            Ok(all)
        })
        .await
    }

    /// Said again, a rule keeps when it was first said and what it caught. A damaged one begins anew.
    pub(crate) async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<DateTime<Utc>>,
        reason: Option<&str>,
    ) -> Result<(), Error> {
        validate_identity_hash_len(identity_hash)?;
        let now = crate::host::clock::now();
        let (identity_hash, reason) = (identity_hash.to_vec(), reason.map(str::to_owned));
        self.statements("blackhole_upsert", move |s| {
            let _alone = s.lock();
            let at = identity_hash.clone();
            let held = before(rule(s.store, &at))?;
            let (added_at, hits) = held.map_or((now, 0), |r| (r.added_at, r.hits));
            let persist_row_hash =
                compute_blackhole_row_hash(&identity_hash, &until, &reason, &added_at)?;
            let rule = BlackholeRecord {
                identity_hash,
                until,
                reason,
                added_at,
                hits,
                persist_row_hash,
            };
            Ok(put_rule(s.store, at, &rule)?)
        })
        .await
    }

    /// Without a word where there is none. A damaged one goes too.
    pub(crate) async fn blackhole_remove(&self, identity_hash: &[u8]) -> Result<(), Error> {
        validate_identity_hash_len(identity_hash)?;
        let at = identity_hash.to_vec();
        self.statements("blackhole_remove", move |s| {
            let _alone = s.lock();
            if is_there(s.store, spaces::BLACKHOLE, &at)? {
                let mut batch = Batch::default();
                batch.delete(spaces::BLACKHOLE, at);
                batch.write(s.store)?;
            }
            Ok(())
        })
        .await
    }

    /// Without a word where there is none.
    pub(crate) async fn blackhole_record_hit(&self, identity_hash: &[u8]) -> Result<(), Error> {
        validate_identity_hash_len(identity_hash)?;
        let at = identity_hash.to_vec();
        self.statements("blackhole_record_hit", move |s| {
            let _alone = s.lock();
            if let Some(mut rule) = rule(s.store, &at)? {
                rule.hits += 1;
                put_rule(s.store, at, &rule)?;
            }
            Ok(())
        })
        .await
    }

    /// What ended before `now`. A damaged rule stays, since its end is not known, and does not keep the others.
    pub(crate) async fn blackhole_prune_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        self.statements("blackhole_prune_expired", move |s| {
            let _alone = s.lock();
            let (mut batch, mut over) = (Batch::default(), 0);
            for at in under(s.store, spaces::BLACKHOLE, &[])? {
                let until = before(rule(s.store, &at))?.and_then(|r| r.until);
                if until.is_some_and(|u| u < now) {
                    batch.delete(spaces::BLACKHOLE, at);
                    over += 1;
                }
            }
            if over > 0 {
                batch.write(s.store)?;
            }
            Ok(over)
        })
        .await
    }

    // the hard cases

    pub(crate) async fn record_hard_case(&self, event: HardCaseEvent) -> Result<(), Error> {
        record_hard_case_planned(self, event).await
    }

    pub(crate) async fn attesting_identity_type(
        &self,
        key_id: &str,
    ) -> Result<Option<String>, Error> {
        let key = self.lookup_public_key(key_id).await?;
        Ok(key.map(|k| k.identity_type))
    }

    /// The row alone is kept, and the event is read out of it ([`Self::list_hard_case_events`]). One that is held stays.
    /// If another key signed it, this node's goes beside it, under an id that has its key in it. A damaged one is
    /// written over.
    pub(crate) async fn store_planned_hard_case(
        &self,
        planned: PlannedHardCase,
    ) -> Result<(), Error> {
        self.statements("record_hard_case", move |s| {
            let _alone = s.lock();
            let mine = &planned.row;
            let Some(held) = before(row(s.store, &mine.attestation_id))? else {
                return Ok(put_row(s.store, mine)?);
            };
            let by = &held.attesting_key_id;
            if held_occupant(Some(by), &mine.attesting_key_id) == HeldOccupant::AlreadyHeld {
                return Ok(());
            }
            let Some(bound) = planned.emitter_bound.as_deref() else {
                return Ok(());
            };
            if before(row(s.store, &bound.row.attestation_id))?.is_some() {
                return Ok(());
            }
            put_row(s.store, &bound.row)?;
            record_foreign_occupant_fallback(
                &bound.projection.event_id,
                &mine.attestation_id,
                by,
                &bound.row.attesting_key_id,
            );
            Ok(())
        })
        .await
    }

    /// The newest first. Where two rows tell of one event, [`projection_outranks`] says which counts, as in SQLite's
    /// table of events. It reads every row there is.
    pub(crate) async fn list_hard_case_events(
        &self,
        filter: HardCaseFilter,
    ) -> Result<Vec<HardCaseEvent>, Error> {
        let absence = self.absence();
        self.store("list_hard_case_events", move |store| {
            absence.is_sure::<Error>("list_hard_case_events")?;
            let mut events: BTreeMap<String, (String, HardCaseEvent)> = BTreeMap::new();
            for at in under(store, spaces::ATTESTATIONS, &[])? {
                let Some(row) = get::<Attestation>(store, spaces::ATTESTATIONS, &at)? else {
                    continue;
                };
                let Some(event) = project_hard_case_row(&row) else {
                    continue;
                };
                let held = events.get(&event.event_id).map(|(id, _)| id.as_str());
                if projection_outranks(&event.event_id, &row.attestation_id, held) {
                    events.insert(event.event_id.clone(), (row.attestation_id, event));
                }
            }
            let mut all: Vec<_> = events.into_values().map(|(_, event)| event).collect();
            all.retain(|e| {
                filter.kind.as_ref().is_none_or(|k| *k == e.kind)
                    && filter.since.is_none_or(|t| e.emitted_at >= t)
                    && (filter.emitter_key_id.as_ref()).is_none_or(|k| *k == e.emitter_key_id)
            });
            all.sort_by(|a, b| (b.emitted_at, &b.event_id).cmp(&(a.emitted_at, &a.event_id)));
            Ok(all)
        })
        .await
    }

    // the past epochs of a room's keys

    pub(crate) async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, BlobError> {
        let at = key(&[&hash(community_key_id), &hash(minter_key_id)]);
        let absence = self.absence();
        self.store("community_dek_retain_past_epochs", move |store| {
            let keep: Option<Keep> = get(store, spaces::KEEP_EPOCHS, &at)?;
            if keep.is_none() {
                absence.is_sure::<BlobError>("community_dek_retain_past_epochs")?;
            }
            Ok(keep.map(|k| k.past_epochs))
        })
        .await
    }

    /// A number that SQLite's column cannot hold counts as none, there and here.
    pub(crate) async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), BlobError> {
        let at = key(&[&hash(community_key_id), &hash(minter_key_id)]);
        let keep = retain.filter(|n| i64::try_from(*n).is_ok()).map(|n| Keep {
            community: community_key_id.to_owned(),
            minter: minter_key_id.to_owned(),
            past_epochs: n,
        });
        self.statements("community_dek_set_retain_past_epochs", move |s| {
            let _alone = s.lock();
            let mut batch = Batch::default();
            match keep {
                Some(keep) => batch.put(spaces::KEEP_EPOCHS, at, encode(&keep)?),
                None if is_there(s.store, spaces::KEEP_EPOCHS, &at)? => {
                    batch.delete(spaces::KEEP_EPOCHS, at);
                }
                None => return Ok(()),
            }
            Ok(batch.write(s.store)?)
        })
        .await
    }

    // what is always "none"

    /// **None**, as in SQLite: its table `canonical_role_withdrawal` is filled by nothing. A later genesis bundle takes a
    /// seat away.
    #[allow(clippy::unused_async)]
    pub(crate) async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<CanonicalWithdrawal>, Error> {
        Ok(vec![])
    }

    /// **None**, as in SQLite: a row of the tier `federation` is in its table `federation_attestations` only if it was
    /// written before statements were, or for an occurrence by a write that nobody calls. A row that a statement says is
    /// asked for by `edition2_rows_*`. Of the tier `local` there are the hard cases; no one in the crate asks for them
    /// this way.
    #[allow(clippy::unused_async)]
    pub(crate) async fn execute_attestation_query(
        &self,
        q: &AttestationQuery,
    ) -> Result<QueryRows, Error> {
        if q.tier == QueryTier::Local {
            return not_yet("execute_attestation_query");
        }
        Ok(QueryRows {
            rows: vec![],
            bytes: 0,
            backend: crate::observe::StoreBackend::Sqlite,
        })
    }
}

#[cfg(test)]
#[path = "doors_tests.rs"]
mod tests;
