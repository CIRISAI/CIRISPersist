//! Everything else: traces, hints, the halt, receipts, the queue, the reads for a lens.
#![allow(unused_variables)] // until the last "not yet" here has gone
mod doors;
mod peers;

use ceg_store::log::Change;
use ceg_store::Error as StoreError;
use serde::{Deserialize, Serialize};

use super::fold::{before, decode, encode};
use super::halt_record::{self, Found, Halt, How, UNREADABLE_HALTS};
use super::keys::{hash, instant, text};
use super::{not_kept, not_yet, spaces, CegBackend, CegStore};
use crate::federation::types::ActiveHalt;

/// The latch of this accord as its door stored it, for the news.
pub(super) fn latch_of(store: &CegStore, accord: &str) -> Result<Option<String>, StoreError> {
    let Some(found) = halt_record::read(store, accord)? else {
        return Ok(None);
    };
    match found.how {
        How::NotRead(e) => Err(StoreError::Io(e)),
        _ => Ok(found.halt.latch),
    }
}

/// Trace rows go to tables of their own in SQLite, which are not CEG statements. This backend has none.
const NO_TRACES: &str =
    "this store keeps no traces: they are not statements of the CEG (CIRISPersist#1389)";

/// SQLite's bound of a sweep.
fn limit_of(max_rows: usize) -> Result<(), crate::retention::RetentionError> {
    i64::try_from(max_rows).map(|_| ()).map_err(|_| {
        crate::retention::RetentionError::InvalidArgument(format!("max_rows {max_rows} > i64::MAX"))
    })
}

impl CegBackend {
    /// The answer to whoever has trace rows and nothing else.
    pub(crate) fn no_traces() -> crate::store::Error {
        crate::store::Error::Backend(NO_TRACES.into())
    }

    async fn prune<T: peers::Note + 'static>(
        &self,
        function: &'static str,
        cutoff: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        limit_of(max_rows)?;
        if max_rows == 0 {
            return Ok(0);
        }
        self.statements(function, move |s| {
            let _lock = s.lock();
            Ok(peers::prune::<T>(s.store, cutoff, max_rows)?)
        })
        .await
    }
}

fn is_json(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

// What the engine asks and no trait has.
impl CegBackend {
    pub(crate) async fn storage_summary(
        &self,
    ) -> Result<crate::retention::StorageSummary, crate::retention::RetentionError> {
        self.summary("storage_summary").await
    }

    pub(crate) async fn storage_summary_with_table_bytes(
        &self,
    ) -> Result<crate::retention::StorageSummary, crate::retention::RetentionError> {
        self.summary("storage_summary_with_table_bytes").await
    }

    pub(crate) async fn store_space(
        &self,
    ) -> Result<crate::maintenance::StoreFootprint, crate::maintenance::Error> {
        self.footprint("store_space").await
    }

    pub(crate) async fn prune_announced_peers_not_seen_since(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        self.prune::<peers::Peer>("prune_announced_peers_not_seen_since", cutoff, max_rows)
            .await
    }

    pub(crate) async fn prune_transport_destinations_not_seen_since(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        self.prune::<peers::Route>(
            "prune_transport_destinations_not_seen_since",
            cutoff,
            max_rows,
        )
        .await
    }

    pub(crate) async fn delete_traces_older_than(
        &self,
        ts: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        limit_of(max_rows)?;
        // Not 0: a host that frees its disk by age asks until fewer than a batch are deleted, and would take 0 for "all are gone", while
        // the statement and the bytes of each trace that came in a batch are held
        Err(crate::retention::RetentionError::Backend(NO_TRACES.into()))
    }
}

impl CegBackend {
    // Backend

    pub(crate) async fn insert_trace_events_batch(
        &self,
        rows: &[crate::store::types::TraceEventRow],
    ) -> Result<crate::store::InsertReport, crate::store::Error> {
        // Not kept, and no error: the batch door has kept the trace's statement and its bytes before it comes here, and
        // whoever sent it must not hear that it failed. `Engine::keeps_tables` tells a host. The door that has the rows
        // alone (`Engine::keep_trace_local`) does not come here.
        Ok(crate::store::InsertReport::default())
    }

    pub(crate) async fn insert_trace_llm_calls_batch(
        &self,
        rows: &[crate::store::types::TraceLlmCallRow],
    ) -> Result<usize, crate::store::Error> {
        // as `insert_trace_events_batch`
        Ok(0)
    }

    pub(crate) async fn run_migrations(&self) -> Result<(), crate::store::Error> {
        not_yet("run_migrations")
    }

    pub(crate) async fn fetch_trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, crate::store::types::TraceEventRow)>, crate::store::Error> {
        not_kept("fetch_trace_events_page", "trace rows")
    }

    pub(crate) async fn put_fountain_content(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
    ) -> Result<(), crate::store::Error> {
        not_kept("put_fountain_content", "fountain content")
    }

    pub(crate) async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::store::Error> {
        // it takes none in (`put_fountain_content`), so there is none to drop
        Ok(0)
    }

    pub(crate) async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::store::Error> {
        // it takes none in (`put_fountain_content`), so there is none to drop
        Ok(0)
    }

    pub(crate) async fn get_fountain_content(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainContent>, crate::store::Error> {
        not_kept("get_fountain_content", "fountain content")
    }

    pub(crate) async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::store::Error> {
        not_kept("list_held_fountain_content", "fountain content")
    }

    pub(crate) async fn put_installed_storage_budget(
        &self,
        budget: &crate::fountain::storage_contention::InstalledStorageBudget,
    ) -> Result<bool, crate::store::Error> {
        not_kept("put_installed_storage_budget", "storage budgets")
    }

    pub(crate) async fn get_installed_storage_budget(
        &self,
        node_id: &str,
    ) -> Result<
        Option<crate::fountain::storage_contention::InstalledStorageBudget>,
        crate::store::Error,
    > {
        not_kept("get_installed_storage_budget", "storage budgets")
    }

    pub(crate) async fn list_installed_storage_budgets(
        &self,
    ) -> Result<Vec<crate::fountain::storage_contention::InstalledStorageBudget>, crate::store::Error>
    {
        not_kept("list_installed_storage_budgets", "storage budgets")
    }

    pub(crate) async fn list_fountain_decay_candidates(
        &self,
    ) -> Result<Vec<crate::fountain::FountainDecayCandidate>, crate::store::Error> {
        not_kept("list_fountain_decay_candidates", "fountain content")
    }

    pub(crate) async fn put_aggregated_tier(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
        agg: &crate::fountain::AggregationMetaV1,
        aggregated_at_unix_ms: i64,
    ) -> Result<(), crate::store::Error> {
        not_kept("put_aggregated_tier", "aggregation tiers")
    }

    pub(crate) async fn get_aggregation(
        &self,
        aggregate_content_id: &str,
    ) -> Result<Option<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        not_kept("get_aggregation", "aggregation tiers")
    }

    pub(crate) async fn list_aggregations_at_level(
        &self,
        level: i64,
        limit: i64,
    ) -> Result<Vec<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        not_kept("list_aggregations_at_level", "aggregation tiers")
    }

    // FederationDirectory

    pub(crate) async fn put_dial_hints(
        &self,
        hints: &crate::federation::edition2::contact::DialHints,
    ) -> Result<(), crate::federation::Error> {
        let (at, value) = (hash(&hints.node), encode(hints));
        self.statements("put_dial_hints", move |s| {
            let _alone = s.lock();
            Ok(s.store.change(&[Change {
                space: spaces::DIAL_HINTS,
                key: &at,
                value: Some(&value?),
            }])?)
        })
        .await
    }

    pub(crate) async fn dial_hints_for(
        &self,
        node: &str,
    ) -> Result<Option<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        let (at, absence) = (hash(node), self.absence());
        self.store("dial_hints_for", move |store| {
            let Some(hints) = store.fact(spaces::DIAL_HINTS, &at)? else {
                absence.may_lack("dial_hints_for");
                return Ok(None);
            };
            Ok(Some(decode(&hints)?))
        })
        .await
    }

    pub(crate) async fn list_dial_hints(
        &self,
    ) -> Result<Vec<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        let absence = self.absence();
        self.store("list_dial_hints", move |store| {
            absence.may_lack("list_dial_hints");
            let mut all: Vec<crate::federation::edition2::contact::DialHints> = vec![];
            for at in store.facts(spaces::DIAL_HINTS, &[], usize::MAX)? {
                // one that went since its key was read is left out, for reads take no lock, and so is a damaged one
                let hints = store.fact(spaces::DIAL_HINTS, &at);
                if matches!(hints, Err(StoreError::Damaged { .. })) {
                    absence.left_out("list_dial_hints");
                }
                if let Some(hints) = before(hints)? {
                    all.push(decode(&hints)?);
                }
            }
            all.sort_by(|a, b| a.node.cmp(&b.node));
            Ok(all)
        })
        .await
    }

    pub(crate) async fn remove_dial_hints(
        &self,
        node: &str,
    ) -> Result<bool, crate::federation::Error> {
        let (at, absence) = (hash(node), self.absence());
        self.statements("remove_dial_hints", move |s| {
            let _alone = s.lock();
            // a damaged one is there too, and goes
            let there = s.store.facts(spaces::DIAL_HINTS, &at, 1)?;
            if there.first().is_none_or(|k| k[..] != at) {
                absence.may_lack("remove_dial_hints");
                return Ok(false);
            }
            s.store.change(&[Change {
                space: spaces::DIAL_HINTS,
                key: &at,
                value: None,
            }])?;
            Ok(true)
        })
        .await
    }

    pub(crate) async fn list_derived_hex(
        &self,
        original_sha256_hex: &str,
    ) -> Result<Vec<crate::federation::renditions::Rendition>, crate::federation::Error> {
        not_yet("list_derived_hex")
    }

    pub(crate) async fn list_targeted_by_dimension_prefix(
        &self,
        cohort_scopes: &[&str],
        cohort_target: &str,
        dimension_prefix: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_targeted_by_dimension_prefix")
    }

    pub(crate) async fn list_widening_candidates(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_widening_candidates")
    }

    pub(crate) async fn put_delivery_receipt_edition2(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_delivery_receipt_edition2")
    }

    pub(crate) async fn set_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
        latch_json: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        let (accord, halt) = (family_key_id.to_owned(), active_halt_id.to_owned());
        let latch = latch_json.map(str::to_owned);
        if !latch.as_deref().is_none_or(is_json) {
            return Err(crate::federation::Error::Backend(
                "set_active_halt: CHECK constraint failed: the latch is no JSON".into(),
            ));
        }
        let (absence, at_open) = (self.absence(), self.open.newest_at_open);
        self.statements("set_active_halt", move |s| {
            let _lock = s.lock();
            let old = halt_record::read(s.store, &accord)?;
            // over a record that is damaged, or beside one that still says so
            let of_a_damaged_one = halt == UNREADABLE_HALTS;
            // The caller asked for the latch, and an error of the disk stood in the way. What they write now lacks what is in the record.
            let without = absence.take_latch_was_answered_without(&accord);
            match old.as_ref().map(|old| (&old.how, &old.halt.halt)) {
                // The door's own write of the record does nothing and answers Ok while the error lasts. From 63.9.0 on `settle_halts` stands
                // before the put, and an error here would refuse the halt. A halt has to arrive, and it is applied at the first question behind
                // the error. A host that sets or ends a halt itself gets the error, below.
                Some((How::NotRead(e), _)) if of_a_damaged_one => {
                    absence.halt_record_not_read(&accord, e);
                    return Ok(());
                }
                Some((How::NotRead(e), _)) => {
                    absence.halt_record_not_read(&accord, e);
                    let e = std::io::Error::new(e.kind(), e.to_string());
                    return Err(StoreError::Io(e).into());
                }
                // the error has passed since the caller asked
                Some((How::Whole, name)) if of_a_damaged_one && name != UNREADABLE_HALTS => {
                    return Ok(());
                }
                None if of_a_damaged_one => return Ok(()),
                Some((How::Whole, _)) if without => {
                    return Err(crate::federation::Error::Backend(
                        "ceg: set_active_halt: the record could not be read when it was asked for, \
                         and it can be now: ask again"
                            .into(),
                    )
                    .into());
                }
                _ => {}
            }
            let had = s.halts_of_the_latch(&accord)?;
            // the same halt again keeps the time of its receipt
            let old = old.map(|old| old.halt).filter(|old| old.halt == halt);
            let now = Halt {
                set_at: old.map_or_else(|| text(crate::host::clock::now()), |old| old.set_at),
                accord: accord.clone(),
                halt,
                latch,
                written: 0,
            };
            halt_record::write(s.store, now)?;
            if of_a_damaged_one {
                absence.halt_record_damaged(&accord, true);
            } else {
                absence.halt_record_is_answered(&accord);
            }
            // It is told of what is new in the latch and was held before this open. A halt that comes in now is no news here.
            for row in s.halts_of_the_latch(&accord)?.difference(&had) {
                let voices = s.store.voices(row)?;
                if voices.iter().any(|v| !v.erased && v.number <= at_open) {
                    absence.halt_in_force_anew(super::HaltInForceAnew {
                        accord: accord.clone(),
                        row: *row,
                        // one that cannot be read is there
                        judged_before: match s.store.fact(spaces::FOLD, row) {
                            Err(StoreError::Damaged { .. } | StoreError::Io(_)) => true,
                            fact => fact?.is_some(),
                        },
                        since: crate::host::clock::now(),
                    });
                }
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn get_active_halt(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::types::ActiveHalt>, crate::federation::Error> {
        let (accord, absence) = (family_key_id.to_owned(), self.absence());
        self.store("get_active_halt", move |store| {
            let found = halt_record::read(store, &accord)?;
            match found.as_ref().map(|found| (&found.how, &found.halt)) {
                None => absence.may_lack("get_active_halt"),
                Some((How::NotRead(e), _)) => absence.halt_record_not_read(&accord, e),
                Some((How::Damaged, _)) => absence.halt_record_damaged(&accord, false),
                Some((How::Whole, halt)) if halt.halt == UNREADABLE_HALTS => {
                    absence.halt_record_damaged(&accord, true);
                }
                Some(_) => {}
            }
            let halt = found.map(|found| found.halt);
            // without a halt's id it is the latch alone: no halt stands (`get_halt_latch` gives it)
            Ok(halt.filter(|h| !h.halt.is_empty()).map(|h| ActiveHalt {
                family_key_id: h.accord,
                active_halt_id: h.halt,
                set_at: instant(&h.set_at),
                latch_json: h.latch,
            }))
        })
        .await
    }

    pub(crate) async fn clear_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> Result<(), crate::federation::Error> {
        let (accord, halt) = (family_key_id.to_owned(), active_halt_id.to_owned());
        let absence = self.absence();
        self.statements("clear_active_halt", move |s| {
            let _lock = s.lock();
            // a resumption of another halt clears nothing
            let found = halt_record::read(s.store, &accord)?;
            if let Some(Found {
                how: How::NotRead(e),
                ..
            }) = found
            {
                return Err(StoreError::Io(e).into());
            }
            let Some(old) = found.map(|f| f.halt).filter(|h| h.halt == halt) else {
                return Ok(());
            };
            // The host ends the halt that stood for a damaged record. What was written down since stays.
            if halt == UNREADABLE_HALTS && old.latch.is_some() {
                let halt = String::new();
                halt_record::write(s.store, Halt { halt, ..old })?;
            } else {
                halt_record::forget(s.store, &accord)?;
            }
            absence.halt_record_is_answered(&accord);
            Ok(())
        })
        .await
    }

    pub(crate) async fn try_acquire_shared_instance(
        &self,
        instance_name: &str,
        owner_pid: i32,
        owner_hostname: &str,
        stale_after: Option<std::time::Duration>,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        not_yet("try_acquire_shared_instance")
    }

    pub(crate) async fn heartbeat_shared_instance(
        &self,
        lease: &crate::federation::SharedInstanceLease,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        not_yet("heartbeat_shared_instance")
    }

    pub(crate) async fn lookup_shared_instance_lease(
        &self,
        instance_name: &str,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        not_yet("lookup_shared_instance_lease")
    }

    pub(crate) async fn release_shared_instance_lease(
        &self,
        lease: &crate::federation::SharedInstanceLease,
    ) -> Result<(), crate::federation::Error> {
        not_yet("release_shared_instance_lease")
    }

    pub(crate) async fn put_transport_destination(
        &self,
        destination: &crate::federation::TransportDestination,
    ) -> Result<(), crate::federation::Error> {
        crate::federation::transport_admit::put_transport_destination_planned(self, destination)
            .await
    }

    pub(crate) async fn put_signed_transport_destination(
        &self,
        signed: &crate::federation::SignedTransportDestination,
    ) -> Result<crate::federation::TransportDestinationApplyOutcome, crate::federation::Error> {
        // as in SQLite
        Err(crate::federation::Error::Unsupported {
            method: "put_signed_transport_destination",
        })
    }

    pub(crate) async fn list_transport_destinations_for_unfolded(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        let key_id = occurrence_key_id.to_owned();
        let absence = self.absence();
        self.store("list_transport_destinations_for_unfolded", move |store| {
            absence.may_lack("list_transport_destinations_for_unfolded");
            let routes = peers::routes(store, Some(&key_id))?.into_iter();
            routes.map(peers::Route::destination).collect()
        })
        .await
    }

    pub(crate) async fn list_signed_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedTransportDestination>, crate::federation::Error> {
        // there is no signed one (`rest/peers.rs`)
        Ok(vec![])
    }

    pub(crate) async fn list_all_transport_destinations_unfolded(
        &self,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        let absence = self.absence();
        self.store("list_all_transport_destinations_unfolded", move |store| {
            absence.may_lack("list_all_transport_destinations_unfolded");
            let routes = peers::routes(store, None)?.into_iter();
            routes.map(peers::Route::destination).collect()
        })
        .await
    }

    pub(crate) async fn list_transport_destinations_by_destination_unfolded(
        &self,
        destination: &str,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        let destination = destination.to_owned();
        let absence = self.absence();
        self.store(
            "list_transport_destinations_by_destination_unfolded",
            move |store| {
                absence.may_lack("list_transport_destinations_by_destination_unfolded");
                let routes = peers::routes(store, None)?.into_iter();
                let there = routes.filter(|r| r.destination == destination);
                there.map(peers::Route::destination).collect()
            },
        )
        .await
    }

    pub(crate) async fn remove_transport_destination(
        &self,
        occurrence_key_id: &str,
        transport_kind: &str,
        destination: &str,
    ) -> Result<bool, crate::federation::Error> {
        let (key_id, kind) = (occurrence_key_id.to_owned(), transport_kind.to_owned());
        let destination = destination.to_owned();
        self.statements("remove_transport_destination", move |s| {
            let _lock = s.lock();
            Ok(peers::forget_route(s.store, &key_id, &kind, &destination)?)
        })
        .await
    }

    pub(crate) async fn put_touch_claim(
        &self,
        claim: &crate::federation::types::SignedTouchClaim,
    ) -> Result<crate::federation::TouchApplyOutcome, crate::federation::Error> {
        not_yet("put_touch_claim")
    }

    pub(crate) async fn lookup_freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::SignedTouchClaim>, crate::federation::Error> {
        not_yet("lookup_freshness_floor")
    }

    pub(crate) async fn put_touch_claim_local(
        &self,
        target_key_id: &str,
        target_kind: &str,
        fresh_as_of: chrono::DateTime<chrono::Utc>,
        cohort_scope: &str,
    ) -> Result<crate::federation::TouchApplyOutcome, crate::federation::Error> {
        not_yet("put_touch_claim_local")
    }

    pub(crate) async fn freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::FreshnessFloor>, crate::federation::Error> {
        not_yet("freshness_floor")
    }

    pub(crate) async fn put_wholeness_witness(
        &self,
        witness: &ciris_verify_core::substrate::WholenessWitness,
        signature: &crate::verify::sig19::Sig19,
        pqc_key_id: &str,
        ed25519_pubkey_b64: &str,
        ml_dsa_65_pubkey_b64: Option<&str>,
        disclosed_leaves: Option<&[Vec<u8>]>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_wholeness_witness")
    }

    pub(crate) async fn list_wholeness_witnesses_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Vec<crate::witness::StoredWitness>, crate::federation::Error> {
        not_yet("list_wholeness_witnesses_for_peer")
    }

    pub(crate) async fn last_witness_epoch_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<u64>, crate::federation::Error> {
        not_yet("last_witness_epoch_for_peer")
    }

    pub(crate) async fn list_witness_peer_ids(
        &self,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_witness_peer_ids")
    }

    pub(crate) async fn list_signed_transport_destinations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedTransportDestination>, crate::federation::Error> {
        // there is no signed one (`rest/peers.rs`)
        Ok(vec![])
    }

    pub(crate) async fn record_announced_peer(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        pubkey_ml_dsa_65_base64: Option<&str>,
        claimed_identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        if key_id.is_empty() || pubkey_ed25519_base64.is_empty() {
            return Err(crate::federation::Error::InvalidArgument(
                "record_announced_peer: key_id and pubkey_ed25519_base64 must be non-empty".into(),
            ));
        }
        let peer = peers::Peer {
            key_id: key_id.to_owned(),
            ed25519: pubkey_ed25519_base64.to_owned(),
            ml_dsa_65: pubkey_ml_dsa_65_base64.map(str::to_owned),
            claimed_type: claimed_identity_type.map(str::to_owned),
            first_seen: text(last_seen),
            last_seen: text(last_seen),
            announced: 1,
            number: 0,
        };
        self.statements("record_announced_peer", move |s| {
            let _lock = s.lock();
            peers::note_peer(s.store, peer)
        })
        .await
    }

    pub(crate) async fn list_announced_peers(
        &self,
    ) -> Result<Vec<crate::federation::types::AnnouncedPeer>, crate::federation::Error> {
        let absence = self.absence();
        self.store("list_announced_peers", move |store| {
            absence.may_lack("list_announced_peers");
            let peers = peers::peers(store)?.into_iter();
            Ok(peers
                .map(peers::Peer::announced)
                .collect::<Result<_, _>>()?)
        })
        .await
    }

    pub(crate) async fn get_goal(
        &self,
        goal_id: &str,
    ) -> Result<Option<crate::federation::Goal>, crate::federation::Error> {
        not_yet("get_goal")
    }

    pub(crate) async fn list_goals(
        &self,
        filter: crate::federation::GoalsFilter,
    ) -> Result<Vec<crate::federation::Goal>, crate::federation::Error> {
        not_yet("list_goals")
    }

    pub(crate) async fn remove_peer_record(
        &self,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("remove_peer_record")
    }

    pub(crate) async fn update_peer_alias(
        &self,
        key_id: &str,
        alias: Option<String>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("update_peer_alias")
    }

    pub(crate) async fn update_peer_notes(
        &self,
        key_id: &str,
        notes: Option<String>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("update_peer_notes")
    }

    pub(crate) async fn update_peer_policy(
        &self,
        key_id: &str,
        policy: crate::federation::PeerPolicyBlob,
    ) -> Result<(), crate::federation::Error> {
        not_yet("update_peer_policy")
    }

    pub(crate) async fn peer_metadata_for(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::PeerMetadataRow>, crate::federation::Error> {
        not_yet("peer_metadata_for")
    }

    pub(crate) async fn list_held_fountain_content_federation_directory(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::federation::Error> {
        not_kept("list_held_fountain_content", "fountain content")
    }

    pub(crate) async fn evict_fountain_content_to_tier_federation_directory(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::federation::Error> {
        // it takes none in (`put_fountain_content`), so there is none to drop
        Ok(0)
    }

    pub(crate) async fn evict_fountain_content_hard_delete_federation_directory(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::federation::Error> {
        // it takes none in (`put_fountain_content`), so there is none to drop
        Ok(0)
    }

    // BlackholeRules

    // OutboundQueue

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enqueue_outbound(
        &self,
        sender_key_id: &str,
        destination_key_id: &str,
        message_type: &str,
        edge_schema_version: &str,
        envelope_bytes: &[u8],
        body_sha256: &[u8; 32],
        body_size_bytes: i32,
        requires_ack: bool,
        ack_timeout_seconds: Option<i64>,
        max_attempts: i32,
        ttl_seconds: i64,
        initial_next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::QueueId, crate::outbound::Error> {
        not_yet("enqueue_outbound")
    }

    pub(crate) async fn claim_pending_outbound(
        &self,
        batch_size: i64,
        claim_duration_seconds: i64,
        claimed_by: &str,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        not_yet("claim_pending_outbound")
    }

    pub(crate) async fn mark_transport_delivered(
        &self,
        queue_id: &crate::outbound::QueueId,
        transport: &str,
    ) -> Result<(), crate::outbound::Error> {
        not_yet("mark_transport_delivered")
    }

    pub(crate) async fn mark_transport_failed(
        &self,
        queue_id: &crate::outbound::QueueId,
        error_class: &str,
        error_detail: &str,
        transport: &str,
        next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::OutboundFailureOutcome, crate::outbound::Error> {
        not_yet("mark_transport_failed")
    }

    pub(crate) async fn mark_replay_resolved(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        not_yet("mark_replay_resolved")
    }

    pub(crate) async fn match_ack_to_outbound(
        &self,
        in_reply_to_sha256: &[u8; 32],
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        not_yet("match_ack_to_outbound")
    }

    pub(crate) async fn mark_ack_received(
        &self,
        queue_id: &crate::outbound::QueueId,
        ack_envelope_bytes: &[u8],
    ) -> Result<(), crate::outbound::Error> {
        not_yet("mark_ack_received")
    }

    pub(crate) async fn sweep_ack_timeouts(&self) -> Result<i64, crate::outbound::Error> {
        not_yet("sweep_ack_timeouts")
    }

    pub(crate) async fn sweep_ttl_expired(&self) -> Result<i64, crate::outbound::Error> {
        not_yet("sweep_ttl_expired")
    }

    pub(crate) async fn sweep_expired_claims(&self) -> Result<i64, crate::outbound::Error> {
        not_yet("sweep_expired_claims")
    }

    pub(crate) async fn outbound_status(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        not_yet("outbound_status")
    }

    pub(crate) async fn list_outbound(
        &self,
        filter: crate::outbound::OutboundFilter,
        limit: i64,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        not_yet("list_outbound")
    }

    pub(crate) async fn outbound_counts(
        &self,
    ) -> Result<
        std::collections::HashMap<crate::outbound::OutboundStatus, u64>,
        crate::outbound::Error,
    > {
        not_yet("outbound_counts")
    }

    pub(crate) async fn cancel_outbound(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        not_yet("cancel_outbound")
    }

    pub(crate) async fn replay_abandoned(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        not_yet("replay_abandoned")
    }

    // ReadEngine

    pub(crate) async fn list_trace_summaries(
        &self,
        filter: crate::read::TraceFilter,
        cursor: Option<crate::read::TraceCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TraceListPage, crate::read::Error> {
        not_yet("list_trace_summaries")
    }

    pub(crate) async fn trace_agents(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<String>, crate::read::Error> {
        not_kept("trace_agents", "trace rows")
    }

    pub(crate) async fn distinct_requesters(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<u64, crate::read::Error> {
        not_kept("distinct_requesters", "trace rows")
    }

    pub(crate) async fn served_traces(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<Vec<crate::read::ServedTrace>, crate::read::Error> {
        not_kept("served_traces", "trace rows")
    }

    pub(crate) async fn get_trace_summary(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceSummary>, crate::read::Error> {
        not_yet("get_trace_summary")
    }

    pub(crate) async fn get_trace_detail(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceDetail>, crate::read::Error> {
        not_yet("get_trace_detail")
    }

    pub(crate) async fn list_tasks(
        &self,
        filter: crate::read::TaskFilter,
        cursor: Option<crate::read::TaskCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TaskListPage, crate::read::Error> {
        not_yet("list_tasks")
    }

    pub(crate) async fn list_llm_calls(
        &self,
        filter: crate::read::LlmCallFilter,
        cursor: Option<crate::read::LlmCallCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCallListPage, crate::read::Error> {
        not_yet("list_llm_calls")
    }

    pub(crate) async fn aggregate_llm_costs(
        &self,
        filter: crate::read::LlmCallFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCostAggregate, crate::read::Error> {
        not_yet("aggregate_llm_costs")
    }

    pub(crate) async fn get_repository_statistics(
        &self,
        filter: crate::ceg::RepositoryFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::ceg::RepositoryStatistics, crate::read::Error> {
        not_yet("get_repository_statistics")
    }

    pub(crate) async fn corpus_shape(
        &self,
        filter: crate::read::CorpusShapeFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::CorpusShape, crate::read::Error> {
        not_yet("corpus_shape")
    }

    pub(crate) async fn aggregate_scrub_stats(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScrubAggregate, crate::read::Error> {
        not_yet("aggregate_scrub_stats")
    }

    pub(crate) async fn list_federation_keys(
        &self,
        filter: crate::read::FederationKeyFilter,
        cursor: Option<crate::read::FederationKeyCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::FederationKeyListPage, crate::read::Error> {
        not_yet("list_federation_keys")
    }

    pub(crate) async fn list_attestations(
        &self,
        filter: crate::read::AttestationFilter,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        // Nobody writes an attestation here: each function that would is "not yet". So the page is empty whatever is asked.
        // Who writes one of them writes this read with it, and so does the mover of step 4.
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        Ok(crate::read::AttestationListPage {
            items: vec![],
            next_cursor: None,
        })
    }

    pub(crate) async fn list_attestations_for(
        &self,
        target: &str,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        not_yet("list_attestations_for")
    }

    pub(crate) async fn list_revocations(
        &self,
        filter: crate::read::RevocationFilter,
        cursor: Option<crate::read::RevocationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::RevocationListPage, crate::read::Error> {
        not_yet("list_revocations")
    }

    pub(crate) async fn cross_agent_divergence(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        metric: crate::read::DeviationMetric,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::DivergenceRow>, crate::read::Error> {
        not_yet("cross_agent_divergence")
    }

    pub(crate) async fn temporal_drift(
        &self,
        agent_id_hash: &str,
        baseline: crate::read::TimeWindow,
        comparison: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::TemporalDriftRow>, crate::read::Error> {
        not_yet("temporal_drift")
    }

    pub(crate) async fn hash_chain_gaps(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::HashChainGap>, crate::read::Error> {
        not_yet("hash_chain_gaps")
    }

    pub(crate) async fn conscience_override_rates(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::OverrideRateRow>, crate::read::Error> {
        not_yet("conscience_override_rates")
    }

    pub(crate) async fn aggregate_scoring_factors(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        not_yet("aggregate_scoring_factors")
    }

    pub(crate) async fn aggregate_scoring_factors_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::ScoringFactorAggregate>, crate::read::Error> {
        not_yet("aggregate_scoring_factors_batch")
    }

    pub(crate) async fn aggregate_scoring_factors_stream(
        &self,
        agent_id_hashes: Vec<String>,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
        callback: impl FnMut(crate::read::ScoringFactorAggregate) -> bool + Send + 'static,
    ) -> Result<crate::read::StreamSummary, crate::read::Error> {
        not_yet("aggregate_scoring_factors_stream")
    }

    pub(crate) async fn count_traces(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        not_yet("count_traces")
    }

    pub(crate) async fn count_overrides(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        not_yet("count_overrides")
    }

    pub(crate) async fn count_identity_changes(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        not_yet("count_identity_changes")
    }

    pub(crate) async fn aggregate_audit_chain(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AuditChainAggregate, crate::read::Error> {
        not_yet("aggregate_audit_chain")
    }

    // DerivedSchema

    pub(crate) async fn get_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        not_kept("get_detection_events", "table of detection events")
    }

    pub(crate) async fn put_edge_detection_event(
        &self,
        event: crate::derived::EdgeDetectionEvent,
    ) -> Result<(), crate::derived::Error> {
        not_kept("put_edge_detection_event", "table of detection events")
    }

    pub(crate) async fn get_edge_detection_events(
        &self,
        filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        not_kept("get_edge_detection_events", "table of detection events")
    }

    pub(crate) async fn put_calibration_bundle(
        &self,
        bundle: crate::derived::CalibrationBundle,
    ) -> Result<(), crate::derived::Error> {
        not_yet("put_calibration_bundle")
    }

    pub(crate) async fn get_current_calibration_bundle(
        &self,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        not_yet("get_current_calibration_bundle")
    }

    pub(crate) async fn get_calibration_bundle_by_version(
        &self,
        version: i32,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        not_yet("get_calibration_bundle_by_version")
    }

    // BackendStore

    pub(crate) async fn store_planned_fountain_content(
        &self,
        planned: crate::store::backend_plan::PlannedFountainContent<'_>,
    ) -> Result<(), crate::store::Error> {
        not_kept("store_planned_fountain_content", "fountain content")
    }

    // DirectoryStore

    pub(crate) async fn store_planned_peer_record(
        &self,
        planned: crate::federation::directory_admit::PlannedPeerRecord,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_peer_record")
    }

    pub(crate) async fn store_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_known_wire_hash")
    }

    // TransportStore

    pub(crate) async fn store_planned_destination(
        &self,
        planned: crate::federation::transport_admit::PlannedDestination<'_>,
    ) -> Result<(), crate::federation::Error> {
        let (destination, epoch) = (planned.destination.clone(), planned.epoch_i64);
        self.statements("store_planned_destination", move |s| {
            let _lock = s.lock();
            Ok(peers::note_route(s.store, &destination, epoch)?)
        })
        .await
    }

    // EvidenceStore

    pub(crate) async fn store_planned_touch_claim(
        &self,
        planned: crate::federation::evidence_admit::PlannedTouchClaim<'_>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_touch_claim")
    }

    pub(crate) async fn store_planned_touch_claim_local(
        &self,
        planned: crate::federation::evidence_admit::PlannedLocalTouch<'_>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_touch_claim_local")
    }

    pub(crate) async fn store_planned_witness(
        &self,
        planned: crate::federation::evidence_admit::PlannedWitness,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_witness")
    }

    // RemovalAckStore

    pub(crate) async fn removal_ack_put(
        &self,
        request: &crate::federation::edition2::names::RowId,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        let request = *request;
        self.statements("removal_ack_put", move |s| {
            let _lock = s.lock();
            // the first answer stays
            if before(s.store.fact(spaces::REMOVAL_ACKS, &request.0))?.is_none() {
                s.store.change(&[Change {
                    space: spaces::REMOVAL_ACKS,
                    key: &request.0,
                    value: Some(&encode(&at_ms)?),
                }])?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn removal_acks_among(
        &self,
        requests: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        let (requests, absence) = (requests.to_vec(), self.absence());
        self.store("removal_acks_among", move |store| {
            let mut answered = std::collections::BTreeSet::new();
            for request in requests {
                // that there is one is the answer, as in SQLite; the time is not looked at
                // and for an error the caller would take all of them as answered
                if super::blobs::facts::is_there(store, spaces::REMOVAL_ACKS, &request.0)? {
                    answered.insert(request);
                } else {
                    absence.may_lack("removal_acks_among");
                }
            }
            Ok(answered)
        })
        .await
    }

    // MaintenanceService

    pub(crate) async fn vacuum_substrate(
        &self,
    ) -> Result<crate::maintenance::VacuumReport, crate::maintenance::Error> {
        not_yet("vacuum_substrate")
    }

    pub(crate) async fn archive_expired(
        &self,
        window: crate::maintenance::ArchiveWindow,
    ) -> Result<crate::maintenance::ArchiveReport, crate::maintenance::Error> {
        not_yet("archive_expired")
    }

    pub(crate) async fn prune_audit_chain(
        &self,
        tenant: &str,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::maintenance::PruneReport, crate::maintenance::Error> {
        not_yet("prune_audit_chain")
    }

    pub(crate) async fn maintain(
        &self,
    ) -> Result<crate::maintenance::MaintenanceReport, crate::maintenance::Error> {
        not_yet("maintain")
    }

    pub(crate) async fn set_retention(
        &self,
        table_name: String,
        policy: crate::maintenance::RetentionPolicy,
    ) -> Result<(), crate::maintenance::Error> {
        not_yet("set_retention")
    }

    pub(crate) async fn get_retention(
        &self,
        table_name: &str,
    ) -> Result<Option<crate::maintenance::RetentionPolicy>, crate::maintenance::Error> {
        not_yet("get_retention")
    }

    pub(crate) async fn list_retention(
        &self,
    ) -> Result<Vec<crate::maintenance::RetentionPolicyRow>, crate::maintenance::Error> {
        not_yet("list_retention")
    }

    pub(crate) async fn run_retention(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<crate::maintenance::RetentionReport>, crate::maintenance::Error> {
        not_yet("run_retention")
    }
}

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn held_blob_is_a_disclosure(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<bool>, crate::federation::Error> {
        let said = super::blobs::is_a_disclosure(self, *sha256).await?;
        if said.is_none() {
            self.absence().may_lack("held_blob_is_a_disclosure");
        }
        Ok(said)
    }

    pub(crate) async fn get_halt_latch(
        &self,
        family_key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let (accord, absence) = (family_key_id.to_owned(), self.absence());
        self.store("get_halt_latch", move |store| {
            let found = halt_record::read(store, &accord)?;
            let how = found.as_ref().map(|found| &found.how);
            absence.latch_was_answered_without(&accord, matches!(how, Some(How::NotRead(_))));
            match how {
                None => absence.may_lack("get_halt_latch"),
                Some(How::Whole) => {}
                Some(How::Damaged) => {
                    absence.left_out("get_halt_latch");
                    absence.halt_record_damaged(&accord, false);
                }
                Some(How::NotRead(e)) => {
                    absence.left_out("get_halt_latch");
                    absence.halt_record_not_read(&accord, e);
                }
            }
            Ok(found.and_then(|found| found.halt.latch))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ask::removal_ack::RemovalAckStore;
    use crate::federation::edition2::names::RowId;
    use crate::store::{Backend as _, SqliteBackend};

    const ROWS: [RowId; 3] = [RowId([1; 32]), RowId([2; 32]), RowId([3; 32])];

    /// What the store says before and after the answers to two requests, one of them answered twice.
    async fn answers(d: &dyn RemovalAckStore) -> Vec<Vec<u8>> {
        let mut said = vec![];
        for (row, at) in [(None, 0), (Some(3), 30), (Some(1), 10), (Some(3), 31)] {
            if let Some(n) = row {
                d.removal_ack_put(&RowId([n; 32]), at).await.unwrap();
            }
            let answered = d.removal_acks_among(&ROWS).await.unwrap();
            said.push(answered.iter().map(|r| r.0[0]).collect());
        }
        assert!(d.removal_acks_among(&[]).await.unwrap().is_empty());
        said
    }

    #[tokio::test]
    async fn the_answers_to_removal_requests_are_kept_as_sqlite_keeps_them() {
        let sqlite = SqliteBackend::open_in_memory().await.unwrap();
        sqlite.run_migrations().await.unwrap();
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let want: Vec<Vec<u8>> = vec![vec![], vec![3], vec![1, 3], vec![1, 3]];
        assert_eq!(answers(&sqlite).await, want);
        assert_eq!(answers(&ceg).await, want);
        // the first answer stays
        let first = ceg.store("test", |store| {
            Ok::<_, super::super::Failed<crate::store::Error>>(
                store.fact(spaces::REMOVAL_ACKS, &[3; 32])?,
            )
        });
        assert_eq!(first.await.unwrap().as_deref(), Some(&b"30"[..]));
        // and then facts are lost
        drop(ceg);
        super::super::lost::say(folder.path()).unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let there = ceg.removal_acks_among(&[ROWS[0], ROWS[2]]).await.unwrap();
        assert_eq!(there.len(), 2, "these are there, whatever was lost");
        assert_eq!(ceg.absence().given("removal_acks_among"), 0);
        assert_eq!(ceg.removal_acks_among(&ROWS).await.unwrap().len(), 2);
        assert_eq!(ceg.absence().given("removal_acks_among"), 1);
    }

    #[tokio::test]
    async fn a_damaged_answer_is_no_missing_one() {
        let folder = tempfile::tempdir().unwrap();
        let (row, at) = (ROWS[0], 1_234_567_890_123);
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        ceg.removal_ack_put(&row, at).await.unwrap();
        drop(ceg);
        let (mut found, at_text) = (0, at.to_string());
        for file in std::fs::read_dir(folder.path()).unwrap() {
            let file = file.unwrap();
            if !file.file_name().to_string_lossy().starts_with("own-") {
                continue;
            }
            let mut bytes = std::fs::read(file.path()).unwrap();
            let place = bytes.windows(13).position(|w| w == at_text.as_bytes());
            if let Some(place) = place {
                bytes[place] ^= 1;
                std::fs::write(file.path(), bytes).unwrap();
                found += 1;
            }
        }
        assert_eq!(found, 1);
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        // its key says that the person answered, and the others are answered for truly
        let answered = ceg.removal_acks_among(&ROWS).await.unwrap();
        assert_eq!(answered.into_iter().collect::<Vec<_>>(), [row]);
        // the person can answer again
        ceg.removal_ack_put(&row, at).await.unwrap();
        assert_eq!(ceg.removal_acks_among(&[row]).await.unwrap().len(), 1);
    }

    /// The reads of `fold.rs`, `keys.rs` and this file that must not say "none" lightly.
    const READS: [&str; 8] = [
        "fold_held",
        "fold_state",
        "fold_held_page",
        "lookup_public_key",
        "revocations_for_subject",
        "get_active_halt",
        "get_halt_latch",
        "removal_acks_among",
    ];

    /// Whether this read, on a store that has none of it, says "none".
    async fn says_none(ceg: &CegBackend, read: &str) -> Result<bool, crate::federation::Error> {
        let row = &ROWS[0];
        Ok(match read {
            "fold_held" => ceg.fold_held(row).await?.is_none(),
            "fold_state" => ceg.fold_state(row).await?.is_none(),
            "fold_held_page" => ceg.fold_held_page(None, 9).await?.is_empty(),
            "lookup_public_key" => ceg.lookup_public_key("a").await?.is_none(),
            "revocations_for_subject" => {
                let digest = "ab".repeat(32);
                ceg.revocations_for_subject(&digest).await?.is_empty()
            }
            "get_active_halt" => ceg.get_active_halt("a").await?.is_none(),
            "get_halt_latch" => ceg.get_halt_latch("a").await?.is_none(),
            "removal_acks_among" => ceg.removal_acks_among(&[*row]).await?.is_empty(),
            other => panic!("{other}"),
        })
    }

    /// Each says "none" where records were lost, and is counted by its own name; and where nothing was lost nothing is
    /// counted.
    #[tokio::test]
    async fn each_read_goes_on_and_is_counted_where_records_were_lost() {
        let folder = tempfile::tempdir().unwrap();
        for lost in [0, 1] {
            let ceg = CegBackend::open(folder.path()).await.unwrap();
            for read in READS {
                for n in 1..=2 {
                    assert!(says_none(&ceg, read).await.unwrap(), "{read}");
                    assert_eq!(ceg.absence().given(read), n * lost, "{read}");
                }
            }
            let news = ceg.news();
            let all: u64 = news.answers.iter().map(|a| a.given).sum();
            assert_eq!(all, 2 * lost * READS.len() as u64, "under no other name");
            drop(ceg);
            super::super::lost::say(folder.path()).unwrap();
        }
    }
}
