//! **What this store does not keep**, and what each function that asks for it answers.
//!
//! Some rows of SQLite are no statements of the CEG: traces, the audit, detection events, fountain content, storage budgets. Step 5 of
//! CIRISPersist#1389 takes their tables out. The rule for the answer, one for every host:
//!
//! - **what writes or reads such rows is an error with the store's words**, "this store keeps no ...". "None" would be true, but a caller
//!   takes it for "looked, and there is none", and "0 deleted" for "all is cleared";
//! - who says anything else says it here, by name and with its reason ([`SAYS_WITHOUT_LOOKING`]). A test finds each function of this
//!   backend that answers without asking the store, so none is forgotten.
//!
//! `Engine::keeps_tables` says it beforehand.
#[cfg(test)]
use std::collections::BTreeSet;

/// The functions that answer without asking the store and do not refuse, by their reason.
#[cfg(test)]
const SAYS_WITHOUT_LOOKING: &[(&str, &[&str])] = &[
    (
        "a trace that comes in a batch: its statement and its bytes were kept before this, and whoever sent it must not hear that it failed. \
         `ask::scoring::trace_holding` and `ask::blobs` read them. `BatchSummary` says that 0 rows were written",
        &["insert_trace_events_batch", "insert_trace_llm_calls_batch"],
    ),
    (
        "a part of an erasure, which must not end for want of rows: the bytes of the traces are gone before it is asked",
        &["delete_traces_for_agent_id_hash", "purge_delete_tombstoned_trace"],
    ),
    (
        "it only removes, and the write of what it removes is refused, so there never was any",
        &[
            "evict_fountain_content_hard_delete", "evict_fountain_content_hard_delete_federation_directory",
            "evict_fountain_content_to_tier", "evict_fountain_content_to_tier_federation_directory",
        ],
    ),
    (
        "about the CEG, and always none: every function that would write one is \"not yet\", so none can be there. Who writes one of them \
         writes this read with it",
        &[
            "list_attestations", "list_identity_occurrences_by_occurrence_key",
        ],
    ),
    (
        "it is the way to the store: the open behind it answers, or a test's own store",
        &["open_with"],
    ),
    (
        "it looks at a folder that is no store in use, and refuses where that is no copy",
        &["check_store_copy"],
    ),
    (
        "as on SQLite, where nothing writes one either",
        &[
            "execute_attestation_query", "list_canonical_withdrawals", "list_signed_transport_destinations_for",
            "put_signed_transport_destination",
        ],
    ),
    ("it opens the store", &["open", "open_in_memory"]),
];

/// The functions that refuse by name, each with a word of what is not kept.
#[cfg(test)]
const REFUSES: &[(&str, &[&str])] = &[
    (
        "traces",
        &[
            "delete_traces_older_than",
            "distinct_requesters",
            "fetch_trace_events_page",
            "served_traces",
            "trace_agents",
        ],
    ),
    (
        "audit",
        &[
            "archive_audit_range",
            "lookup_audit_archive",
            "record_entry",
        ],
    ),
    (
        "detection events",
        &[
            "get_detection_events",
            "get_edge_detection_events",
            "put_edge_detection_event",
        ],
    ),
    (
        "fountain content",
        &[
            "get_fountain_content",
            "list_fountain_decay_candidates",
            "list_held_fountain_content",
            "list_held_fountain_content_federation_directory",
            "put_fountain_content",
            "store_planned_fountain_content",
        ],
    ),
    (
        "aggregation tiers",
        &[
            "get_aggregation",
            "list_aggregations_at_level",
            "put_aggregated_tier",
        ],
    ),
    (
        "storage budgets",
        &[
            "get_installed_storage_budget",
            "list_installed_storage_budgets",
            "put_installed_storage_budget",
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn names(table: &[(&str, &[&str])]) -> BTreeSet<String> {
        let all: Vec<_> = table.iter().flat_map(|(_, names)| *names).collect();
        let set: BTreeSet<String> = all.iter().map(|n| (**n).to_owned()).collect();
        assert_eq!(set.len(), all.len(), "a name is there twice");
        set
    }

    /// Each function of the backend that does not ask the store refuses, or is in the table with its reason; and the tables name no other.
    #[test]
    fn no_answer_without_looking_is_forgotten() {
        let (mut silent, mut refuses) = (BTreeSet::new(), BTreeSet::new());
        for (name, body) in super::super::lost::tests::functions() {
            // behind the arguments and the type of the answer, which can have such words in them
            let behind = body.split_once(") ->").map_or(&body[..], |b| b.1);
            let body = behind.split_once('{').map_or(behind, |b| b.1);
            if ["not_kept(", "NO_AUDIT", "NO_TRACES"]
                .iter()
                .any(|w| body.contains(w))
            {
                refuses.insert(name);
                continue;
            }
            let asks = ["self", "store.", "CegBackend::"]
                .iter()
                .any(|w| body.contains(w));
            if !asks
                && ["Ok(", "Err(", "dispatch_blocking"]
                    .iter()
                    .any(|w| body.contains(w))
            {
                silent.insert(name);
            }
        }
        let listed = names(SAYS_WITHOUT_LOOKING);
        let new: Vec<_> = silent.difference(&listed).collect();
        assert!(new.is_empty(), "refuse, or give a reason: {new:?}");
        let gone: Vec<_> = listed.difference(&silent).collect();
        assert!(gone.is_empty(), "no such answer: {gone:?}");
        assert_eq!(refuses, names(REFUSES));
    }
}
