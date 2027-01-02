//! **What is lost or damaged in this store, and how a host hears of it.** A disk error does not take a node down: it goes
//! on serving what is left, and says loudly what it cannot know any more, as data that a program can judge.
//!
//! **"Records lost".** In SQLite one file holds everything. Here the statements can stay while this device's own facts are
//! lost, and then "there is no such fact" may be wrong. The store says at each open whether its log of facts lost records
//! whose keys nobody knows, and once it is so it stays so. That, and nothing else, is this state.
//!
//! - No read and no write stops for it. Whoever looked for a fact, found none, and may be wrong, says so with
//!   [`Absence::may_lack`] and the name of the read, **before it answers**. A list that is not empty can lack something
//!   too: there it is said for every answer.
//! - Each such answer is counted by the name of its read. Which way a wrong "none" errs, and whether what was lost can be
//!   made again, is in one table, [`READS`].
//!
//! **A fact whose value is damaged is not this**: its key is known. A read of that key says "damaged"; a list serves the
//! rest; and where the key alone carries the meaning (a tombstone, a hold) it counts as there. Each is counted by its
//! kind, wherever it is met ([`super::noted`]).
//!
//! **The signal.** A host takes a receiver ([`Absence::signals`], by `Engine::store_signals`). The store puts a small
//! message into its queue when something is found, and before the first answer of each direction that may be wrong.
//! No code of the host runs here, so none can stop or break the store. The evidence is in [`super::News`].
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ceg_store::log::{Between, Damage, Harm, Which};
use ceg_store::store::{Broke, Counts, IndexNews, Opening, Trouble, Unrecorded};
use ceg_store::types::{Id, Space};
use chrono::{DateTime, Utc};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use super::copy::LeftAtMove;
use super::spaces;

/// Which way an answer errs that says "none" of a record that was lost. It is how grave the loss is for this read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Errs {
    /// The lost record forbade something, and now it is let through: a takedown, a revocation, a hold, a halt, the word
    /// that bytes are still needed.
    LetsThrough,
    /// The lost record allowed something, and now it is held back: a key, a grant, an answer the person gave.
    HoldsBack,
    /// It only helped: how to reach a node, how far something was read.
    Hint,
}

/// Whether a lost record of this kind can be made again from the statements the store still holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Again {
    /// All of it. Nobody does it yet.
    Yes,
    /// Some of it, or only while something else is still there.
    Partly,
    /// It was only in this device's own records.
    No,
}
use Again::{No, Partly, Yes};
use Errs::{Hint, HoldsBack, LetsThrough};

/// What a host can do that makes such records again, by the name of the door. `None`: nothing that is known.
pub type Remedy = Option<&'static str>;

/// What mends a damaged record of a kind. A kind that is not here has no remedy that is known.
const MENDED_BY: &[(&str, &str)] = &[
    ("AGENT_FEED", "Engine::agent_graph_sync(true)"),
    ("AGENT_NOTES", "Engine::agent_graph_sync(true). A node of a former owner may stay in the graph all the same: the host deletes it from the graph (GraphService::delete_node), and it stays away"),
    ("AGENT_ORIGIN", "Engine::agent_graph_sync(true)"),
    ("AGENT_VIEWS", "Engine::agent_graph_put_node, the node again as it is"),
    ("ATTESTATIONS", "Engine::record_equivocations"),
    (
        "BLACKHOLE",
        "Engine::blackhole_upsert or Engine::blackhole_remove, with the identity: it is the key",
    ),
    ("BLOB", "the same bytes put again"),
    (
        "DIAL_HINTS",
        "Engine::record_dial_hints, with the code shown again",
    ),
    ("GRAPH_EDGES", "GraphService::upsert_edge, the edge again with its id"),
    (
        "GRAPH_NODES",
        "GraphService::delete_node, then Engine::agent_graph_sync(true); its edges are not shown again",
    ),
    ("SECRETS", "SecretsService::forget_secret with its uuid, or with its key as RotationResult::failures names it, and the secret stored again. Until it is forgotten no master key is put away"),
    ("SECRETS_KEYS", "SecretsService::reencrypt_all to a new master key (rotate_master_key): once every secret is under that one, the damaged record of another is taken away"),
    ("SECRETS_FILTER", "SecretsService::update_filter_config, the settings written again"),
    ("RECEIPTS", "the statement offered again with its receipts"),
    ("statement", "the statement offered again"),
];

/// **Each read that may say a wrong "none"**, which way it errs, whether what it looks for can be made again, what that means, and the
/// remedy. A
/// test compares it with the calls of [`Absence::may_lack`]. A read that is not here counts as `LetsThrough` and `No`.
#[rustfmt::skip]
const READS: &[(&str, Errs, Again, &str, Remedy)] = &[
    ("get_task", LetsThrough, No, "a task that is lost is not found, and a host makes it again or works on without it; its thoughts stay", None),
    ("list_tasks", LetsThrough, No, "a task that is lost or damaged is not in the list, and a host can make it or do it a second time", None),
    ("try_claim_secret", Hint, No, "a text that was kept is kept a second time", None),
    ("try_claim_shared_task", LetsThrough, No, "a claim that was held and is lost is won by a second caller", None),
    ("get_thought", LetsThrough, No, "a thought that is lost is not found, and a host thinks it again", None),
    ("list_thoughts", LetsThrough, No, "a thought that is lost or damaged is not in the list, and a host can think it a second time", None),
    ("get_descendants", LetsThrough, No, "a thought that is lost or below a lost one is not in the chain", None),
    ("get_ticket", LetsThrough, No, "a ticket that is lost is not found, and a host opens it again", None),
    ("list_tickets", LetsThrough, No, "a ticket that is lost or damaged is not in the list, also not in the due ones, and its work can be missed or done twice", None),
    ("accord_skips", LetsThrough, No, "a feed that skipped a halt while this node held no root is not pulled again from there, and the halt can be missed", None),
    ("agent_record_feed", Hint, Yes, "the agent's statements are looked at from the beginning", Some("Engine::agent_graph_sync(true)")),
    ("agent_record_noted", Hint, Yes, "a version is opened and noted again", Some("Engine::agent_graph_sync(true)")),
    ("agent_record_origin", HoldsBack, Partly, "this place takes itself for the beginning of the agent's records, and what it writes counts for less", Some("Engine::agent_graph_sync(true)")),
    ("agent_record_readers", LetsThrough, No, "another agent here is not told what was forgotten; its next sync writes its line again", Some("Engine::agent_graph_sync(true)")),
    ("agent_record_versions", LetsThrough, Yes, "forgetting finds nothing to withdraw, and what a person had forgotten comes back", Some("Engine::agent_graph_sync(true)")),
    ("agent_record_view", HoldsBack, No, "a node of the graph follows its record no more", Some("Engine::agent_graph_put_node, the node again as it is")),
    ("agent_record_writers", HoldsBack, Yes, "a new key of the agent is given nothing", Some("Engine::agent_graph_sync(true)")),
    ("agent_records_forgotten_beside", LetsThrough, No, "what another agent on this store forgot comes back", None),
    ("agent_records_noted", LetsThrough, Yes, "after a change of owner the former owner's nodes stay in the graph", Some("Engine::agent_graph_sync(true)")),
    ("agent_records_to_grant", HoldsBack, Yes, "a new key of the agent is not given single records", Some("Engine::agent_graph_sync(true)")),
    ("blackhole_list", LetsThrough, No, "a node that was shut out is let in", Some("Engine::blackhole_upsert")),
    ("blob_first_seen_ms", HoldsBack, No, "words from before the record of what came with a row count as no row's, and are given to nobody", Some("the same bytes put again")),
    ("blob_head", HoldsBack, No, "the bytes count as not held", Some("the same bytes put again")),
    ("blob_provenance", HoldsBack, No, "whose the bytes are is not known, and no claim and no key grant is made for them", Some("the same bytes put again")),
    ("blob_received_under", LetsThrough, No, "bytes are offered wider than they came, or deleted though a row still needs them", None),
    ("chunk_manifest", HoldsBack, No, "a large file has no list of its chunks here, and is given to nobody", Some("the same bytes put again")),
    ("content sealed for the lost key pair", HoldsBack, No, "a peer still seals for the old pair, and it does not open", Some("the host signs a new identity:occurrence row with the new encryption_pubkeys (Engine::local_identity_aggregate)")),
    ("dag_manifests_of_chunk", LetsThrough, Partly, "a chunk that another file needs is deleted; the bytes of finished manifests say which", None),
    ("dag_streams_naming", LetsThrough, Partly, "a kept file row that names a chunk is not found, and the chunk is deleted or not offered; the bytes of finished manifests say the stream", None),
    ("dial_hints_for", Hint, No, "a node is not dialled by its code", Some("Engine::record_dial_hints, with the code shown again")),
    ("disclosure_seal_of", LetsThrough, No, "a takedown or a withdrawal does not find the sealed copy, and it stays in its file, and nothing waits for it; and the words are not found, or are sealed a second time", None),
    ("disclosure_seal_rows_at", LetsThrough, No, "a sealed copy counts as no row's, and can be deleted though a row still needs it", None),
    ("fold_held", LetsThrough, Partly, "a row that was held back counts as concluded", None),
    ("fold_held_page", LetsThrough, Partly, "a held row is missing in the list, and the list looks whole", None),
    ("fold_slot_held", LetsThrough, No, "bytes that were held back are served", None),
    ("fold_slot_rows", HoldsBack, No, "bytes that a concluded row allows are not served", None),
    ("fold_state", LetsThrough, No, "a halt that was judged can be judged again, one whose signer has no seat any more does not halt, and a confirmation over a bundle that was replaced does not count", None),
    ("forget_secret", LetsThrough, No, "no such secret was kept, it says, though its sealed bytes may be left in a damaged record", None),
    ("get_access_logs", Hint, No, "a look at a secret is missing in the list, or its name that a caller gave", None),
    ("get_active_halt", LetsThrough, Partly, "a host does not see the halt; the doors read the held statements, and the node stays halted", None),
    ("get_at_rest_grant", HoldsBack, Partly, "sealed bytes stay shut for who had been given their key", Some("the grant offered again")),
    ("get_at_rest_grant_row", HoldsBack, Partly, "the same, asked with the row of the grant", Some("the grant offered again")),
    ("get_blob", HoldsBack, No, "the bytes count as not held, though they may be in their file", Some("the same bytes put again")),
    ("get_blob_range", HoldsBack, No, "the same, asked for a part of them", Some("the same bytes put again")),
    ("get_filter_config", LetsThrough, No, "a text that comes in is not searched, and the secrets in it go on in plain", Some("the settings written again (SecretsService::update_filter_config)")),
    ("get_halt_latch", LetsThrough, Partly, "a halt whose holder has no seat any more, or whose statement is damaged, does not stand; a confirmed one can end; another begins its fuse anew", None),
    ("get_service_stats", Hint, No, "the secrets and the keys count as fewer than they were", None),
    ("graph delete_node", LetsThrough, Partly, "nothing was there, it says, though its text may be left in a damaged record", Some("Engine::agent_graph_sync(true)")),
    ("graph get_edges_for_node", LetsThrough, Partly, "a node is forgotten and the text of its edge is not", Some("Engine::agent_graph_sync(true)")),
    ("graph get_node", LetsThrough, Partly, "a node is missing, and it may have been an objection or the end of a consent", Some("Engine::agent_graph_sync(true)")),
    ("has_blob", LetsThrough, No, "a withdrawal leaves the bytes in their file, where nothing names them; and they are fetched and put again, which mends it", Some("the same bytes put again")),
    ("held_blob_is_a_disclosure", HoldsBack, No, "the bytes count as not held; as words of nobody they are given to nobody", Some("the same bytes put again")),
    ("holds_blob", HoldsBack, No, "the bytes count as not held: they are given to nobody, and asked of others again", Some("the same bytes put again")),
    ("latest_stream_sth", HoldsBack, No, "a large file has no list that can be checked, and is not shown", Some("the bytes of its manifest deleted (CegBackend::delete_blob, which waits, then delete_bytes_left), and the manifest offered again with its head")),
    ("list_announced_peers", Hint, No, "a peer that was heard of is missing", Some("the node announces itself again")),
    ("list_at_rest_grant_recipients", Hint, Partly, "somebody who has a key is missing in the list", None),
    ("list_dial_hints", Hint, No, "a contact is missing in the list", Some("Engine::record_dial_hints, with the code shown again")),
    ("list_disclosure_seals", HoldsBack, No, "the key of a sealed copy is given to nobody new", None),
    ("migrate_to_hardware_key", Hint, No, "every secret that is there is under the new key, and one that was lost is not named", None),
    ("list_hard_case_events", Hint, Partly, "a contradiction that was found is missing in the list", Some("Engine::record_equivocations")),
    ("list_open_edition2_roster_proposals", HoldsBack, No, "a proposal counts as not held, so its proposer cannot withdraw it here, and its window begins anew", None),
    ("list_purge_executions_since", LetsThrough, Partly, "a purge is not told to who asks for them", None),
    ("list_stored_secrets", HoldsBack, No, "a secret is missing in the list, and the list looks whole", Some("the secret stored again")),
    ("list_settled_edition2_roster_proposals", LetsThrough, No, "a roster row that landed counts as not landed: its eviction can be withdrawn, and the next row names the first record as its head", None),
    ("blob_cohort_scope", HoldsBack, No, "the bytes count as not held", Some("the same bytes put again")),
    ("check_revocation", LetsThrough, No, "a service token that was revoked is let in again", None),
    ("get_by_kid", HoldsBack, No, "a certificate is not found by its kid, and its holder is not signed in", None),
    ("get_by_oauth", LetsThrough, No, "a certificate is not found by its OAuth login, and the host makes the user anew, over the record", None),
    ("get_wa_cert", HoldsBack, No, "a certificate is not found, and its holder is not signed in", None),
    ("list_by_role", LetsThrough, No, "a certificate is missing in the list of its role: no owner is found, and first-run setup opens", None),
    ("list_keys_by_identity_type", HoldsBack, Yes, "a key is missing in the list; its held record says it", Some("the key's record offered again")),
    ("list_revocations", LetsThrough, No, "a service token that was revoked is missing in the list, and is let in again", None),
    ("lookup_public_key", HoldsBack, Yes, "a key is not known; its held record says it", Some("the key's record offered again")),
    ("purge_drop_tombstoned_row", LetsThrough, Partly, "a row stays that was to be dropped", None),
    ("purge_execution", LetsThrough, Partly, "a purge counts as not executed, and a person's keep or delete as not said", None),
    ("purge_row_stub", HoldsBack, No, "a dropped row reads as never held, and what names it waits", None),
    ("purge_tombstone_notices", LetsThrough, Partly, "an erasure does not hold against a peer's copy: the bytes are served again", None),
    ("purge_tombstoned", LetsThrough, Partly, "an erasure does not hold against a peer's copy: the row is taken in again", None),
    ("purge_tombstones_of", LetsThrough, Partly, "a purge is closed, or carried out by a sweep, though something of it is still held", None),
    ("reencrypt_all", Hint, No, "every secret that is there is under the new key, and one that was lost is not named", None),
    ("recall_secret", HoldsBack, No, "a secret that was kept counts as not there", Some("the secret stored again")),
    ("removal_acks_among", HoldsBack, No, "the device stays silent though its person has answered", Some("the person answers again")),
    ("remove_dial_hints", LetsThrough, No, "none was held, a person hears, though its text may be left in a damaged record", None),
    ("retrieve_secret", HoldsBack, No, "a secret that was kept counts as not there, or an older one of its name is given", Some("the secret stored again")),
    ("revocations_for_subject", LetsThrough, Partly, "a host does not see that a key is revoked; the doors read the held statements", Some("the revocation offered again")),
    ("root_edges_carried", HoldsBack, No, "an acceptance from before an upgrade does not attach its head any more: the node trusts less", None),
    ("store_detected_secret", Hint, No, "a text that was kept is kept a second time", None),
    ("stream_chunk_at", HoldsBack, Partly, "a chunk of a large file counts as not held", Some("the chunk offered again")),
    ("stream_chunks", HoldsBack, Partly, "a chunk is missing in the list, and a withdrawal leaves it in its file", Some("the chunk offered again")),
    ("stream_manifests", HoldsBack, Partly, "a large file has no list of its chunks, and is not shown", Some("the file's manifest offered again with its head")),
    ("stream_positions_of_chunk", LetsThrough, Partly, "a chunk that another stream needs is deleted", None),
    ("streams_of_manifest", LetsThrough, Partly, "the manifest of another file of the same bytes is deleted", None),
    ("stream_producer", LetsThrough, No, "whose a stream is is not known: a row of somebody else that names it counts as its own", Some("the bytes of its manifest deleted (CegBackend::delete_blob, which waits, then delete_bytes_left), and the manifest offered again with its head")),
    ("the takedowns of a blob", LetsThrough, Partly, "bytes that were taken down are kept and served again", None),
    ("unreadable_bundles", LetsThrough, No, "a start does not know that the node had lost its root, and puts the genesis that is built in", Some("Engine::put_genesis_bundle, with the node's own bundle")),
    ("voice_proofs", HoldsBack, Partly, "a statement is proven anew by what is held now, and not every one that was proven comes out so again", None),
    ("tree_cache_entries", Hint, No, "cached bytes are not counted, and are never made room of", None),
];

/// **Each other function**, by the reason why it does not say it. A new one that is neither here
/// nor in [`READS`] fails a test.
#[cfg(test)]
#[rustfmt::skip]
const SAYS_NOTHING: &[(&str, &[&str])] = &[
    ("it reads statements, and those are not lost with facts: a damaged one is named by its id", &[
        "edition2_changed_since", "edition2_first_held_each", "edition2_first_held_us", "edition2_generation", "edition2_objects",
        "edition2_row_heads", "edition2_rows_addressed_to", "edition2_rows_at_address", "edition2_rows_authored_in_family",
        "edition2_rows_behind", "edition2_rows_naming", "edition2_rows_of_family", "edition2_rows_of_key", "edition2_rows_open_of_key",
        "edition2_rows_where", "edition2_statement", "edition2_statement_ids_since", "edition2_statements_about",
        "edition2_statements_since", "edition2_subs_of_family", "edition2_voices", "first_row_stating",
    ]),
    ("the upkeep: it says what it did and what it could not do", &["archive_expired", "give_back_room", "maintain", "vacuum_substrate"]),
    ("it asks other functions of this backend, and those say it", &[
        "attesting_identity_type", "manifest_blob", "purge_delete_tombstoned_trace",
        "stream_named_digests", "trace_blob_held", "trace_id_of_blob",
    ]),
    ("nothing is ever kept of it, so none is true", &[
        "archive_audit_range", "delete_traces_for_agent_id_hash", "delete_traces_older_than", "evict_fountain_content_hard_delete",
        "evict_fountain_content_hard_delete_federation_directory", "evict_fountain_content_to_tier",
        "evict_fountain_content_to_tier_federation_directory", "insert_trace_events_batch", "insert_trace_llm_calls_batch",
        "list_attestations", "list_canonical_withdrawals", "list_identity_occurrences_by_occurrence_key",
        "list_signed_transport_destinations_for", "lookup_audit_archive",
        "put_signed_transport_destination", "record_entry",
    ]),
    ("it forgets old hints, and what is lost is forgotten", &[
        "prune_announced_peers_not_seen_since", "prune_transport_destinations_not_seen_since",
    ]),
    ("it counts what there is on the disk", &[
        "storage_summary", "storage_summary_with_table_bytes", "store_space",
    ]),
    ("where the key may be lost it gives an error of its own, and never none", &[
        "bring_back_content_master", "load_content_kem_private_halves", "load_or_init_content_kem_identity",
        "load_or_init_content_master", "load_or_init_content_master_row", "make_new_content_keys", "older_masters", "pair",
        "wrap_anew_from_old_masters",
        "decrypt", "encrypt", "is_healthy", "test_encryption",
    ]),
    ("no store does it yet, and it says so", &["decapsulate_secrets_in_parameters"]),
    ("it looks for what was lost or damaged", &[
        "everything_lost", "evidence_of_missing_keys",
        "bytes_left", "cuts_to_do", "cutting", "damaged_rows_are_read_again", "damaged_statements", "deleting", "halts_not_applied",
        "is_withheld_for_a_word", "purges_to_carry_out_again", "purges_to_look_at", "words_to_ask",
    ]),
    ("it writes, and answers only what it did", &[
        "asked_to_end", "agent_record_gone", "agent_record_granted", "agent_record_note", "blackhole_prune_expired", "blackhole_record_hit",
        "blackhole_remove", "blackhole_upsert", "clear_accord_skip", "clear_active_halt",
        "copy_was_judged", "cuts_are_done", "delete_blob", "delete_blob_unless_claimed", "delete_bytes_left", "discard_trace_blob",
        "drop_edge", "drop_erased_row", "drop_held_row", "note_accord_skip", "note_blob_received", "note_voice_proofs", "prune", "purge_mark_finalized", "purge_put_execution", "lost_statements_were_looked_at", "purge_was_looked_at",
        "put_at_rest_grant", "put_dial_hints", "put_disclosure_seal", "put_edition2_object", "put_edition2_statement",
        "put_erasure_execution", "put_fold_record", "put_transport_destination", "record_announced_peer",
        "record_hard_case", "removal_ack_put", "remove_files_set_aside", "replace_at_rest_grant", "set_active_halt",
        "opened_without_root", "root_is_in_force", "root_lost",
        "set_agent_record_feed", "set_agent_record_origin", "set_agent_record_view", "settle_edition2_roster_proposal", "stamp_at_rest_grant",
        "record_revocation", "set_active", "update_last_login", "upsert_wa_cert",
        "store_planned_blob", "store_planned_dag", "store_planned_destination", "store_planned_hard_case",
        "store_purge_execution", "store_stream_sth", "store_trace_blob", "tree_cache_delete_blob", "tree_cache_forget",
        "upsert_task", "update_task_status", "delete_task", "upsert_thought", "update_thought_status", "delete_thought",
        "upsert_ticket", "assign_ticket", "update_ticket_status",
        "rotate_master_key", "store_secret", "update_filter_config",
        "tree_cache_note", "tree_cache_touch", "upsert_edge", "upsert_edition2_key_projection", "upsert_node", "write_back",
    ]),
    ("it copies files, or looks at a copy of them", &["check_store_copy", "copy_store"]),
    ("it is the way to the store, or a help for tests", &[
        "content_master_kind_if_there", "keyed", "open", "open_in_memory", "open_whatever_is_beside", "open_with", "pause_after_tombstone_precheck", "seed_content_master",
        "listing", "statements", "store",
    ]),
];

/// A message to the host. What there is to judge by is in `Engine::store_news`, which it asks then. Each is sent once in an
/// open at the most, so a receiver that nobody reads holds only a few.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signal {
    /// The open found a loss or damage, or an earlier open did. With `records_lost` the store does not know any more what
    /// it does not hold, for good.
    AtOpen {
        /// Facts were lost, and nobody knows which.
        records_lost: bool,
    },
    /// **One of the two logs was lost whole, and this open or an earlier one began it anew** ([`LogLost`]).
    LogLost {
        /// Which one.
        log: Which,
    },
    /// **The store takes no writes any more until it is opened anew**, and goes on answering reads ([`StoppedForWrites`]).
    StoppedForWrites,
    /// **This store was put back from a copy, and the host has not judged yet what that means** ([`super::FromACopy`]), so its state is an older one. At each
    /// open until it calls [`crate::Engine::copy_was_judged`].
    PutBackFromACopy,
    /// The store's index broke while it ran. The news says whether it was made again (`News::index`).
    IndexBroke,
    /// The move from the older store left out so many damaged rows, by the host's word ([`super::News::left_at_move`]). At each open, as long as nobody has
    /// offered them again.
    LeftAtMove {
        /// How many.
        how_many: u64,
    },
    /// This node opened without a root, and it may have had one ([`super::News::opened_without_root`]).
    OpenedWithoutRoot,
    /// **A halt that was held at the open was put in force now, and its time counts from now** ([`HaltInForceAnew`]).
    HaltInForceAnew {
        /// The halt's row.
        row: [u8; 32],
    },
    /// **The record of an accord's halts cannot be read, so a halt stands for it** ([`HaltRecordDamaged`]).
    HaltRecordDamaged {
        /// SHA-256 of the accord's id.
        accord: [u8; 32],
    },
    /// **The disk gave an error for the record of an accord's halts.** A halt stands while it does ([`HaltRecordNotRead`]).
    HaltRecordNotRead {
        /// SHA-256 of the accord's id.
        accord: [u8; 32],
    },
    /// A deletion for good waits, because it rests on an answer that may be wrong ([`Waiting`]). The first of this read.
    DeletionWaits {
        /// The read it rests on.
        read: &'static str,
    },
    /// **A key that this device made for itself is missing**, and what needs it does not go on ([`super::KeyMissing`]). It comes
    /// right behind `AtOpen`, or when it is met.
    KeyMissing {
        /// Which key.
        what: &'static str,
    },
    /// A work over the whole store was not brought to its end ([`Unfinished`]). Its name can be the door that ends it.
    Unfinished {
        /// Which.
        work: &'static str,
    },
    /// The host ordered a new key, now or before this open ([`NewKey`]).
    NewKey {
        /// Which key.
        what: &'static str,
    },
    /// **The damaged record of a takedown, a purge or a members' removal was made again from its notice**, now or at an earlier open, and the
    /// act is carried out once more ([`super::News::purges_made_again`]).
    PurgeMadeAgain {
        /// The notice's id; of a members' removal the report's.
        notice: [u8; 32],
    },
    /// The store mended something by itself.
    Mended {
        /// What.
        what: &'static str,
    },
    /// The first answer that may be wrong in this direction is about to be given, by this read.
    Answered {
        /// The read.
        read: &'static str,
        /// Which way it errs.
        errs: Errs,
    },
    /// A damaged record was met, the first of its kind since the open.
    Damaged {
        /// The kind of fact (a name in `spaces.rs`), or `statement`.
        kind: &'static str,
    },
}

/// **A halt that this store held already when it was opened, and that the accord's latch had no record of.** A question about the
/// accord, also one that only reads, found it and put it in force. The halt runs from then on for its whole time, so longer than it
/// would have if the latch had been there: what had run before is not counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltInForceAnew {
    /// The accord it halts.
    pub accord: String,
    /// The halt's row.
    pub row: [u8; 32],
    /// This node has a record that it judged the halt before: then the latch was lost. Else a cut came before the latch was
    /// written, or that record was lost too, or a bundle that seats the signer came only now.
    pub judged_before: bool,
    /// When it was put in force. Its time counts from here.
    pub since: DateTime<Utc>,
}

/// **No copy of what this node had written down of an accord's halts could be read.** A halt may have been in force of which nothing
/// else tells, so one stands: [`halt_in_force`](crate::federation::edition2::halt::halt_in_force) names it by
/// [`name`](Self::name), it has no row and no end, and no signed row lifts it. A halt that comes in counts beside it.
///
/// The host ends it when it knows how things stand, with
/// [`clear_active_halt`](crate::federation::FederationDirectory::clear_active_halt), the accord and this name. The halts that the held
/// statements tell of go on standing then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltRecordDamaged {
    /// The accord.
    pub accord: String,
    /// The name of the halt that stands for the record.
    pub name: &'static str,
    /// What was in it that no statement says.
    pub lost: &'static str,
    /// When it was met in this open. The damage may be older.
    pub met: DateTime<Utc>,
    /// The record is written anew, and the halt is kept in it.
    pub written_anew: bool,
}

/// **The disk gave an error, and not a wrong text, when this node looked for the record of an accord's halts.** That may pass. Each question
/// that met it was answered with a halt that stands, named as in [`HaltRecordDamaged`], and nothing was written down for it: when the
/// record can be read again, the halts are as they were. An error that is still there at the next open counts as damage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltRecordNotRead {
    /// The accord.
    pub accord: String,
    /// The first error.
    pub error: String,
    /// How many looks met one.
    pub times: u64,
    /// The first.
    pub first: DateTime<Utc>,
    /// The last.
    pub last: DateTime<Utc>,
}

/// What [`HaltRecordDamaged::lost`] says.
const LOST_OF_THE_HALTS: &str = "which halts had latched here, also those whose holder has no seat any more or whose statement \
                                 cannot be read; how much of each fuse had run, and how long it was; which confirmations and \
                                 resumptions were counted";

/// The answers of a read that may have been wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    /// The read.
    pub read: &'static str,
    /// Which way a wrong one errs.
    pub errs: Errs,
    /// Whether what it looks for can be made again.
    pub again: Again,
    /// What a wrong "none" means here.
    pub because: &'static str,
    /// What makes the records again.
    pub mended_by: Remedy,
    /// How many since the open.
    pub given: u64,
    /// When the first was given.
    pub first: Option<DateTime<Utc>>,
}

/// A key that the host ordered because the old one was missing. The old record is written over by nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewKey {
    /// `the content master` or `the content KEM identity`.
    pub what: &'static str,
    /// When it was made.
    pub made: DateTime<Utc>,
    /// An older one is there too and can be read: somebody brought it back, or a fault that made it unreadable has gone. The new
    /// one is the one in use. What the older one sealed opens again after `Engine::wrap_anew_from_old_masters`, which bringing it
    /// back does by itself.
    pub old_is_there: bool,
    /// What it means.
    pub because: &'static str,
}

/// The two keys a device makes for itself, and what a new one means.
const NEW_KEYS: &[(&str, &str)] = &[
    (
        MASTER,
        "private words, files and the kept state of rooms from before are shut until the old key is brought back",
    ),
    (
        KEM,
        "what others wrapped for the old pair stays shut, and they wrap for it until this node's identity occurrence names \
         the new one (Engine::local_identity_aggregate has it)",
    ),
];
/// The key that seals content on this device.
pub(super) const MASTER: &str = "the content master";
/// The key pair that others wrap content keys for.
pub(super) const KEM: &str = "the content KEM identity";

/// Something the store did by itself to mend what was wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mended {
    /// What.
    pub what: &'static str,
    /// How often since the open.
    pub times: u64,
    /// When, the last time.
    pub last: DateTime<Utc>,
}

/// A deletion for good that was not done, because "there is none" may be wrong where it rests on it. All else goes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// The read it rests on.
    pub read: &'static str,
    /// How often one was held up since the open. The same one counts each time it is tried.
    pub times: u64,
    /// When the first was.
    pub first: DateTime<Utc>,
}

/// A work over the whole store that did not go through the last time it ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unfinished {
    /// Its name, of the door or of the step of the open.
    pub work: &'static str,
    /// How many things it could not do.
    pub left: u64,
    /// The first error.
    pub first: Option<String>,
}

/// The damaged records of one kind that were met since the open. Their keys are known, and only they cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagedKind {
    /// The kind of fact (a name in `spaces.rs`), or `statement`.
    pub kind: &'static str,
    /// How many.
    pub met: usize,
    /// Their keys in the store, or the ids of the statements. `spaces.rs` says what a key is made of.
    pub keys: Vec<Vec<u8>>,
    /// What makes them again.
    pub mended_by: Remedy,
}

/// **A log that was lost whole and begun anew.** Its files are set aside in the store's folder, and nothing reads them. They are
/// what there is to judge by, until somebody has them removed ([`crate::Engine::remove_files_set_aside`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLost {
    /// Which one.
    pub log: Which,
    /// Its files, each with its length. A file that is gone is not among them.
    pub files: Vec<(String, u64)>,
    /// What it means.
    pub because: &'static str,
}

fn lost_log_means(log: Which) -> &'static str {
    match log {
        Which::Statements => {
            "every statement is gone, and with them every erasure is forgotten: an erased statement that comes in again is taken \
             as new. The files set aside may hold text that no erasure reaches, also of what is erased later"
        }
        Which::Facts => {
            "all of this device's own facts are gone: what it was told to forget, to keep, to hold back, and its keys. The files \
             set aside may hold text that no erasure reaches"
        }
    }
}

/// Purges whose damaged record was made again ([`super::News::purges_made_again`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgesMadeAgain {
    /// How many.
    pub purges: usize,
    /// So many of them are not final.
    pub unfinished: usize,
    /// **So many of those no sweep ends**, for no record says that the host had asked for their end. What they take down is withheld until the host
    /// asks ([`crate::Engine::purge_finalize`]).
    pub to_ask_for: usize,
    /// When the first of them was made again.
    pub since: DateTime<Utc>,
}

/// Damage that an open found in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// What it is.
    pub kind: Harm,
    /// The fact, if it is known whose record it was: its kind (a name in `spaces.rs`) and its key.
    pub fact: Option<(&'static str, Vec<u8>)>,
    /// What stands sound before and behind it, as far as this open read: so whether it is one record or a stretch of the disk.
    pub between: Between,
    /// The file in the store's folder. `log-` has statements, `own-` this device's own facts.
    pub file: String,
    /// Its first byte.
    pub at: u64,
    /// How many bytes.
    pub len: u64,
    /// The statement, if its head still says so.
    pub statement: Option<[u8; 32]>,
}

impl Place {
    /// What the log is told of it: the kind of harm, the kind of record, and where it lies. **Not the record's key, and not the
    /// statement's id**: a log is handed on to others. A host that wants them asks the engine ([`crate::Engine::everything_lost`]).
    fn for_the_log(&self) -> String {
        let record = self.fact.as_ref().map_or("no record known", |f| f.0);
        format!(
            "ceg: a part of the log cannot be read: {:?} ({record}) in {} at byte {}, {} bytes",
            self.kind, self.file, self.at, self.len
        )
    }
}

impl From<&Damage> for Place {
    fn from(d: &Damage) -> Self {
        let named = |(space, key): &(Space, Vec<u8>)| (spaces::name_of(*space), key.clone());
        Self {
            kind: d.kind,
            fact: d.fact.as_ref().map(named),
            between: d.between,
            file: d.file.clone(),
            at: d.at,
            len: d.len,
            statement: d.statement,
        }
    }
}

/// **The store takes no writes any more.** An error of the disk left it not knowing what the disk holds, so every change is refused until the
/// node is started anew. Reads go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoppedForWrites {
    /// When this backend saw it first.
    pub since: DateTime<Utc>,
    /// What the store said at the write that failed.
    pub why: String,
}

/// All that is lost or damaged in the store ([`super::CegBackend::everything_lost`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EverythingLost {
    /// Where the log is damaged, and what stands sound next to it. **Also where nothing is lost by it**: an old value that nobody needs.
    pub places: Vec<Place>,
    /// The statements that are held and cannot be read. A peer that has one mends it.
    pub statements: Vec<[u8; 32]>,
    /// The records of this device that are there and cannot be read: the kind (a name in `spaces.rs`) and the key.
    pub facts: Vec<(&'static str, Vec<u8>)>,
    /// There was no index to ask, so the two lists are empty, and that says nothing.
    pub no_index: bool,
    /// More statements are lost, or may be, and nobody can name them.
    pub statements_lost: bool,
    /// The same of this device's records ([`super::News::records_lost`]).
    pub records_lost: bool,
    /// So many commits in a row could not note how far their log goes, as on a full disk. The commits are safe, but damage to them could go
    /// untold until a note goes through.
    pub notes_missed: u32,
    /// As in the news.
    pub stopped_for_writes: Option<StoppedForWrites>,
}

/// Whether "there is no such fact" can be believed, and all else that is wrong with this store. One for the open store;
/// it can be taken along into the work on it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Absence(Arc<State>);

#[derive(Debug, Default)]
struct State {
    /// It can turn true while the store runs, if the index breaks and takes names of lost facts with it.
    lost: AtomicBool,
    /// Statements were lost, now or at an earlier open, and nobody knows which.
    statements_lost: bool,
    /// The index knew them and the log has them no more.
    facts_named: usize,
    /// How many losses the store had counted at the open.
    counts: Counts,
    /// Those of facts by now.
    facts_counted: AtomicUsize,
    /// So many facts the move from an older store left out. They have a name, so the store does not count them, and they are lost all the same.
    facts_left: AtomicUsize,
    /// This open itself found damage in the log of facts, or in a note of it. That the log was begun anew is not among it.
    facts_damaged: bool,
    aside: Mutex<Vec<LogLost>>,
    from_a_copy: Mutex<Option<super::FromACopy>>,
    index_broke: Option<Broke>,
    since: Option<DateTime<Utc>>,
    at_open: Vec<Place>,
    /// The files of bytes that no fact names. `None`: it could not be found out.
    unrecorded: Option<Vec<([u8; 32], u64)>>,
    met: Mutex<Met>,
}

/// The damaged statements and how often the index had broken, and of those the ones of no known family with their rows.
type OfNoFamily = ((Vec<Id>, usize), Vec<(Id, Id)>);

#[derive(Debug, Default)]
struct Met {
    given: BTreeMap<&'static str, (u64, DateTime<Utc>)>,
    /// The damaged facts, each once.
    facts: BTreeSet<(Space, Vec<u8>)>,
    statements: BTreeSet<[u8; 32]>,
    /// Those of them of which nobody knows what they were about, by all that there were then.
    of_no_family: Option<OfNoFamily>,
    keys_missing: Vec<super::KeyMissing>,
    new_keys: Vec<NewKey>,
    mended: BTreeMap<&'static str, (u64, DateTime<Utc>)>,
    unfinished: BTreeMap<&'static str, (u64, Option<String>)>,
    waiting: BTreeMap<&'static str, (u64, DateTime<Utc>)>,
    /// By the notice: since when, whether it is carried out, and whether a sweep does that.
    purges_again: BTreeMap<[u8; 32], (DateTime<Utc>, bool, bool)>,
    without_root: Option<super::WithoutRoot>,
    left_at_move: Vec<LeftAtMove>,
    halts: Vec<HaltInForceAnew>,
    /// The halts of which this run wrote the first record that they were judged.
    judged_first: BTreeSet<Id>,
    /// How often the index had broken when it was last looked at, and when that was seen to change.
    index_news: usize,
    index_since: Option<DateTime<Utc>>,
    stopped: Option<StoppedForWrites>,
    halt_records: Vec<HaltRecordDamaged>,
    halts_not_read: Vec<HaltRecordNotRead>,
    /// SHA-256 of the accords whose record could not be read at the open.
    halts_not_read_at_open: BTreeSet<[u8; 32]>,
    /// The accords whose last question for the latch was answered without the record.
    halts_answered_without: BTreeSet<String>,
    sent: Vec<Signal>,
    hosts: Vec<UnboundedSender<Signal>>,
}

impl Met {
    /// Once: the queue of a host that never reads stays short.
    fn send(&mut self, signal: Signal) {
        if self.sent.contains(&signal) {
            return;
        }
        self.sent.push(signal);
        // who has let its receiver go wants no more
        self.hosts.retain(|host| host.send(signal).is_ok());
    }

    fn damaged(&mut self, kind: &'static str) {
        tracing::error!(kind, "ceg: a damaged record was met");
        self.send(Signal::Damaged { kind });
    }
}

fn logs_lost(found: &Opening) -> Vec<LogLost> {
    let mut logs: Vec<LogLost> = vec![];
    // one of which no file is left has none set aside
    for d in found.damage.iter().filter(|d| d.kind == Harm::BegunAnew) {
        let log = match d.file.starts_with("own-") {
            true => Which::Facts,
            false => Which::Statements,
        };
        let (files, because) = (vec![], lost_log_means(log));
        logs.push(LogLost {
            log,
            files,
            because,
        });
    }
    for f in &found.aside {
        let file = (f.file.clone(), f.bytes);
        match logs.iter_mut().find(|l| l.log == f.log) {
            Some(lost) => lost.files.push(file),
            None => logs.push(LogLost {
                log: f.log,
                files: vec![file],
                because: lost_log_means(f.log),
            }),
        }
    }
    logs
}

fn errs_of(read: &str) -> Errs {
    let line = READS.iter().find(|(name, ..)| *name == read);
    line.map_or(LetsThrough, |(_, errs, ..)| *errs)
}

impl Absence {
    /// What the store said when it was opened. `folder`: where it is, if it is on the machine's disk.
    pub(super) fn new(found: &Opening, folder: Option<&Path>) -> Self {
        let at_open: Vec<Place> = found.damage.iter().map(Place::from).collect();
        let state = State {
            lost: AtomicBool::new(found.facts_lost),
            statements_lost: found.statements_lost,
            facts_named: found.facts_named,
            counts: found.counts,
            facts_counted: AtomicUsize::new(found.counts.facts),
            facts_left: AtomicUsize::default(),
            facts_damaged: found.damage.iter().any(|d| {
                let of_facts = d.file.starts_with("own-") || d.file == "newest-own";
                let hides = of_facts || d.may_hide() == Some(Which::Facts);
                // told at every open until the host has judged it, and lost once
                hides && d.kind != Harm::BegunAnew
            }),
            aside: Mutex::new(logs_lost(found)),
            from_a_copy: Mutex::new(found.from_a_copy.map(Into::into)),
            index_broke: found.index_broke.clone(),
            // the store writes this file when it first finds the loss
            since: folder
                .filter(|_| found.facts_lost)
                .and_then(|f| std::fs::metadata(f.join("facts-lost")).ok())
                .and_then(|m| m.modified().ok())
                .map(DateTime::from),
            unrecorded: match &found.unrecorded {
                Unrecorded::Nothing => Some(vec![]),
                Unrecorded::Files(files) => Some(files.clone()),
                Unrecorded::NotKnown => None,
            },
            at_open,
            met: Mutex::default(),
        };
        let records_lost = found.facts_lost;
        if records_lost {
            tracing::error!(
                "ceg: RECORDS LOST: this store does not know any more what it does not hold. It goes on serving what is \
                 left, and some of its answers may be wrong. Ask the engine for its store_news()"
            );
        }
        let from = found.from_a_copy.map(super::FromACopy::from);
        if let Some(from) = from.filter(|from| from.judged) {
            tracing::info!(made = %from.made, put_back = %from.put_back, "ceg: this store came from a copy, and the host has judged that");
        }
        let from = from.filter(|from| !from.judged);
        if let Some(from) = from {
            tracing::warn!(
                made = %from.made, put_back = %from.put_back,
                "ceg: THIS STORE WAS PUT BACK FROM A COPY, so its state is an older one. Let the node fetch from its peers first: until then \
                 mint no room key, sign no head, change no seat, and do not trust that there is no halt. Then tell the engine: copy_was_judged()"
            );
        }
        for d in &state.at_open {
            tracing::error!("{}", d.for_the_log());
        }
        let this = Self(Arc::new(state));
        if from.is_some() {
            this.met().send(Signal::PutBackFromACopy);
        }
        if records_lost || !this.0.at_open.is_empty() {
            this.met().send(Signal::AtOpen { records_lost });
        }
        for lost in this.aside().iter() {
            tracing::error!(?lost, "ceg: A LOG WAS LOST WHOLE and is begun anew");
            this.met().send(Signal::LogLost { log: lost.log });
        }
        // their names are known: each is in every list, and reading it says "damaged"
        for (space, key) in found.damage.iter().filter_map(|d| d.fact.as_ref()) {
            this.damaged_fact(*space, key);
        }
        this
    }

    pub(super) fn aside(&self) -> MutexGuard<'_, Vec<LogLost>> {
        self.0.aside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the index has met since the open. If names of lost facts went with it, "none" may be wrong from now on.
    pub(super) fn index_met(&self, news: &[IndexNews]) {
        let mut met = self.met();
        if news.len() == met.index_news {
            return;
        }
        met.index_news = news.len();
        met.index_since = Some(crate::host::clock::now());
        drop(met);
        if let Some(newest) = news.iter().map(|n| n.counts.facts).max() {
            self.0.facts_counted.fetch_max(newest, SeqCst);
        }
        if news.iter().any(|n| n.facts_lost) && !self.0.lost.swap(true, SeqCst) {
            tracing::error!(
                "ceg: RECORDS LOST: the index broke, and the names of lost facts went with it"
            );
            self.met().send(Signal::AtOpen { records_lost: true });
        }
        self.met().send(Signal::IndexBroke);
    }

    /// The store has stopped taking writes. `why`: what it said, for who heard it. The first word counts.
    pub(super) fn stopped(&self, why: Option<&ceg_store::Error>) {
        let mut met = self.met();
        if met.stopped.is_some() {
            return;
        }
        let why = why.map_or_else(|| "an error of the disk".to_owned(), ToString::to_string);
        tracing::error!(why, "ceg: THE STORE TAKES NO WRITES ANY MORE until the node is started anew. It goes on answering reads");
        let since = crate::host::clock::now();
        met.stopped = Some(StoppedForWrites { since, why });
        met.send(Signal::StoppedForWrites);
    }

    fn met(&self) -> MutexGuard<'_, Met> {
        self.0.met.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// **`read` is about to answer "none", or with a list that may lack something.** If facts were lost it may be wrong,
    /// and this counts it and signals it. Call it before the answer goes out. It stops nothing.
    pub(crate) fn may_lack(&self, read: &'static str) {
        if !self.sure() {
            self.wrong(read);
        }
    }

    /// **`read` leaves out a damaged entry, and that lets something through.** It is counted by the read's name, each time, in every
    /// store: this answer *is* wrong. What was met is counted once by its kind beside it ([`super::noted`]).
    pub(crate) fn left_out(&self, read: &'static str) {
        self.wrong(read);
    }

    fn wrong(&self, read: &'static str) {
        let errs = errs_of(read);
        let now = crate::host::clock::now();
        let mut met = self.met();
        met.given.entry(read).or_insert((0, now)).0 += 1;
        let said = |s: &Signal| matches!(s, Signal::Answered { errs: e, .. } if *e == errs);
        if !met.sent.iter().any(said) {
            tracing::error!(
                read,
                ?errs,
                "ceg: records are lost or damaged, and an answer that lacks them may be wrong"
            );
            met.send(Signal::Answered { read, errs });
        }
    }

    /// A key is missing.
    pub(super) fn key_missing(&self, missing: super::KeyMissing) {
        let mut met = self.met();
        if met.keys_missing.contains(&missing) {
            return;
        }
        tracing::error!(%missing, "ceg: A KEY OF THIS DEVICE IS MISSING");
        let what = missing.what;
        met.keys_missing.retain(|m| m.what != what);
        met.keys_missing.push(missing);
        met.send(Signal::KeyMissing { what });
    }

    /// It is there again.
    pub(super) fn key_is_there(&self, what: &'static str) {
        self.met().keys_missing.retain(|m| m.what != what);
    }

    /// The host ordered a new key, now or before this open. Say it before the key is used.
    pub(super) fn new_key(&self, what: &'static str, made: DateTime<Utc>, old_is_there: bool) {
        let because = NEW_KEYS.iter().find(|(k, _)| *k == what);
        let because = because.map_or("", |(_, because)| *because);
        tracing::error!(what, %made, old_is_there, because, "ceg: a new key is in the place of one that was missing");
        let mut met = self.met();
        met.keys_missing.retain(|m| m.what != what);
        met.new_keys.push(NewKey {
            what,
            made,
            old_is_there,
            because,
        });
        met.send(Signal::NewKey { what });
    }

    /// The first of these keys was brought back.
    pub(super) fn old_key_is_back(&self, what: &'static str) {
        let mut met = self.met();
        let new = met.new_keys.iter_mut().filter(|k| k.what == what);
        new.for_each(|k| k.old_is_there = true);
    }

    /// The store mended `what` by itself.
    pub(super) fn mended(&self, what: &'static str) {
        tracing::warn!(what, "ceg: mended");
        let now = crate::host::clock::now();
        let mut met = self.met();
        let times = met.mended.get(what).map_or(0, |m| m.0) + 1;
        met.mended.insert(what, (times, now));
        met.send(Signal::Mended { what });
    }

    /// The record of this purge was made again, and the host has not looked at that yet.
    /// `by_a_sweep`: its end was asked for, so the next sweep carries it out once more; else the host has to ask.
    pub(super) fn purge_made_again(
        &self,
        notice: [u8; 32],
        since: DateTime<Utc>,
        finished: bool,
        by_a_sweep: bool,
    ) {
        let mut met = self.met();
        met.purges_again
            .insert(notice, (since, finished, by_a_sweep));
        tracing::warn!(notice = %hex::encode(notice), finished, by_a_sweep, "ceg: the record of a purge was damaged and is made again");
        met.send(Signal::PurgeMadeAgain { notice });
    }

    /// It is carried out to its end now.
    pub(super) fn purge_is_finished(&self, notice: &[u8; 32]) {
        if let Some(purge) = self.met().purges_again.get_mut(notice) {
            purge.1 = true;
        }
    }

    /// No sweep ends it any more.
    pub(super) fn purge_waits_for_the_host(&self, notice: &[u8; 32]) {
        if let Some(purge) = self.met().purges_again.get_mut(notice) {
            purge.2 = false;
        }
    }

    /// The host has looked at it.
    pub(super) fn purge_is_looked_at(&self, notice: &[u8; 32]) {
        self.met().purges_again.remove(notice);
    }

    /// `work` has run over the store and could not do `left` things. None: it went through.
    pub(super) fn unfinished(&self, work: &'static str, left: u64, first: Option<String>) {
        let mut met = self.met();
        if left == 0 {
            met.unfinished.remove(work);
        } else {
            met.unfinished.insert(work, (left, first));
            met.send(Signal::Unfinished { work });
        }
    }

    /// **Something is about to be deleted for good because `read` found nothing.** Where facts were lost that may be wrong, and
    /// a deletion cannot be undone: so this one waits, with an error that says so, and the host is told. Everything else goes on.
    ///
    /// # Errors
    /// Facts were lost.
    pub(crate) fn may_delete<E: super::BackendError>(&self, read: &'static str) -> Result<(), E> {
        if self.sure() {
            return Ok(());
        }
        self.deletion_waits(read);
        Err(E::backend(format!(
            "ceg: records lost: {read} finds nothing, which may be wrong, so nothing is deleted for good on it"
        )))
    }

    /// A deletion for good was held up for this reason, whether facts were lost or not. It is counted, and the host is told.
    pub(super) fn deletion_waits(&self, read: &'static str) {
        let now = crate::host::clock::now();
        let mut met = self.met();
        met.waiting.entry(read).or_insert((0, now)).0 += 1;
        met.send(Signal::DeletionWaits { read });
    }

    /// There was no record that this halt was judged here, and now there is one.
    pub(super) fn halt_judged_first(&self, row: Id) {
        self.met().judged_first.insert(row);
    }

    pub(super) fn is_judged_first(&self, row: &Id) -> bool {
        self.met().judged_first.contains(row)
    }

    /// A held halt was put in force, and that is written down.
    pub(super) fn halt_in_force_anew(&self, halt: HaltInForceAnew) {
        tracing::error!(
            ?halt,
            "ceg: a held halt was put in force, and its time counts from now"
        );
        let mut met = self.met();
        let row = halt.row;
        met.halts.push(halt);
        met.send(Signal::HaltInForceAnew { row });
    }

    /// A halt stands for the record of this accord's halts, which could not be read.
    pub(super) fn halt_record_damaged(&self, accord: &str, written_anew: bool) {
        let mut met = self.met();
        if let Some(known) = met.halt_records.iter_mut().find(|r| r.accord == accord) {
            known.written_anew |= written_anew;
            return;
        }
        tracing::error!(
            accord,
            written_anew,
            "ceg: THE RECORD OF AN ACCORD'S HALTS WAS DAMAGED, so a halt stands for it until the host ends it"
        );
        met.halt_records.push(HaltRecordDamaged {
            accord: accord.to_owned(),
            name: super::UNREADABLE_HALTS,
            lost: LOST_OF_THE_HALTS,
            met: crate::host::clock::now(),
            written_anew,
        });
        let accord = super::keys::hash(accord);
        met.send(Signal::HaltRecordDamaged { accord });
    }

    /// The disk gave an error for the record of this accord's halts.
    pub(super) fn halt_record_not_read(&self, accord: &str, error: &std::io::Error) {
        let now = crate::host::clock::now();
        let mut met = self.met();
        if let Some(known) = met.halts_not_read.iter_mut().find(|r| r.accord == accord) {
            (known.times, known.last) = (known.times + 1, now);
            return;
        }
        tracing::error!(accord, %error, "ceg: the record of an accord's halts cannot be read; a halt stands while that lasts");
        met.halts_not_read.push(HaltRecordNotRead {
            accord: accord.to_owned(),
            error: error.to_string(),
            times: 1,
            first: now,
            last: now,
        });
        let accord = super::keys::hash(accord);
        met.send(Signal::HaltRecordNotRead { accord });
    }

    /// Who asked for the latch got none, though there may be one: what they write next would lack it. `false`: they got what there is.
    pub(super) fn latch_was_answered_without(&self, accord: &str, without: bool) {
        let asked = &mut self.met().halts_answered_without;
        if without {
            asked.insert(accord.to_owned());
        } else {
            asked.remove(accord);
        }
    }

    /// Whether that is so, and then no more: the error that follows says it.
    pub(super) fn take_latch_was_answered_without(&self, accord: &str) -> bool {
        self.met().halts_answered_without.remove(accord)
    }

    pub(super) fn halts_are_not_read_at_open(&self, accord: [u8; 32]) {
        self.met().halts_not_read_at_open.insert(accord);
    }

    pub(super) fn halts_not_read_at_open(&self, accord: &[u8; 32]) -> bool {
        self.met().halts_not_read_at_open.contains(accord)
    }

    /// The host has ended that halt, or none stood for this accord.
    pub(super) fn halt_record_is_answered(&self, accord: &str) {
        self.met().halt_records.retain(|r| r.accord != accord);
    }

    /// The move from the older store left these out, so many of them facts. With one of those "there is none" may be wrong from now on.
    pub(super) fn left_at_move(&self, left: Vec<LeftAtMove>, facts: usize) {
        if left.is_empty() {
            return;
        }
        let how_many = left.len() as u64;
        tracing::error!(
            how_many,
            facts,
            "ceg: damaged rows were left out when this store was moved here. Ask the engine for its store_news()"
        );
        self.0.facts_left.store(facts, SeqCst);
        let is_new = facts > 0 && !self.0.lost.swap(true, SeqCst);
        let mut met = self.met();
        met.left_at_move = left;
        if is_new {
            met.send(Signal::AtOpen { records_lost: true });
        }
        met.send(Signal::LeftAtMove { how_many });
    }

    /// The engine's start put no genesis.
    pub(super) fn without_root(&self, why: super::WithoutRoot) {
        let mut met = self.met();
        met.without_root = Some(why);
        met.send(Signal::OpenedWithoutRoot);
    }

    /// Whether this open found damage in the log of statements.
    pub(super) fn statements_damaged_at_open(&self) -> bool {
        self.0.at_open.iter().any(|d| d.file.starts_with("log-"))
    }

    /// How many answers of this read may have been wrong.
    #[cfg(any(test, feature = "ceg-under-test"))]
    pub(super) fn given(&self, read: &str) -> u64 {
        self.met().given.get(read).map_or(0, |g| g.0)
    }

    /// Whether no fact was lost, for who can leave something undone.
    pub(super) fn sure(&self) -> bool {
        !self.0.lost.load(SeqCst)
    }

    /// What was found the last time of these damaged statements ([`super::unread`]). `None`: there are others now.
    pub(super) fn of_no_family(&self, now: &(Vec<Id>, usize)) -> Option<Vec<(Id, Id)>> {
        let met = self.met();
        let found = met.of_no_family.as_ref();
        found.filter(|(of, _)| of == now).map(|(_, f)| f.clone())
    }

    pub(super) fn are_of_no_family(&self, of: (Vec<Id>, usize), found: Vec<(Id, Id)>) {
        self.met().of_no_family = Some((of, found));
    }

    /// How many losses of statements were counted at the open, as [`super::News::losses`] tells them.
    pub(super) fn statements_counted(&self) -> usize {
        self.0.counts.statements
    }

    /// How many losses of facts are counted by now. They only grow: more than somebody saw before means that something more was lost
    /// since, which may be an answer that was given to the loss before. What a move left out counts too, the same at each open.
    pub(super) fn facts_counted(&self) -> usize {
        self.0.facts_counted.load(SeqCst) + self.0.facts_left.load(SeqCst)
    }

    /// As the index news raise it while the store runs.
    #[cfg(any(test, feature = "ceg-under-test"))]
    pub(super) fn count_one_more_loss(&self) {
        self.0.lost.store(true, SeqCst);
        self.0.facts_counted.fetch_add(1, SeqCst);
    }

    /// Facts are lost and this open tells of damage among them, found by itself or by one before it after which nothing was written. Beside the count: that one has an end.
    /// It says yes too often: also for damage that hides nothing. A log of facts that was lost as a whole is not told here: whoever goes
    /// by this has kept what it saw before in a fact, and that is lost with it.
    pub(super) fn may_have_lost_more(&self) -> bool {
        !self.sure() && self.0.facts_damaged
    }

    /// This fact is there and cannot be read.
    pub(super) fn damaged_fact(&self, space: Space, key: &[u8]) {
        let mut met = self.met();
        if met.facts.insert((space, key.to_vec())) {
            met.damaged(spaces::name_of(space));
        }
    }

    /// Whether this fact was met, and could not be read.
    #[cfg(test)]
    pub(super) fn is_damaged(&self, space: Space, key: &[u8]) -> bool {
        self.met().facts.contains(&(space, key.to_vec()))
    }

    /// The damaged statements that are known: those that were met, and those that the open found.
    pub(super) fn damaged_statements(&self) -> Vec<[u8; 32]> {
        let mut known = self.met().statements.clone();
        known.extend(self.0.at_open.iter().filter_map(|place| place.statement));
        known.into_iter().collect()
    }

    /// These facts were written anew or deleted: none of them is damaged any more.
    pub(super) fn written(&self, changes: &[ceg_store::log::Change]) {
        let mut met = self.met();
        if !met.facts.is_empty() {
            for c in changes {
                met.facts.remove(&(c.space, c.key.to_vec()));
            }
        }
    }

    /// This statement is held and cannot be read. Whether that is new.
    pub(super) fn damaged_statement(&self, statement: [u8; 32]) -> bool {
        let mut met = self.met();
        let new = met.statements.insert(statement);
        if new {
            met.damaged("statement");
        }
        new
    }

    /// These were put again: each can be read, and the news name it no more.
    pub(super) fn statements_are_whole(&self, statements: &[[u8; 32]]) {
        if !statements.is_empty() {
            let mut met = self.met();
            for statement in statements {
                met.statements.remove(statement);
            }
        }
    }

    /// All that the store finds lost or damaged now. The news has the names from then on, for each was met.
    pub(super) fn everything(&self, found: ceg_store::store::Losses) -> EverythingLost {
        for (space, key) in &found.facts {
            self.damaged_fact(*space, key);
        }
        for held in &found.statements {
            self.damaged_statement(held.statement);
        }
        let named = |(space, key): (Space, Vec<u8>)| (spaces::name_of(space), key);
        EverythingLost {
            places: found.damage.iter().map(Place::from).collect(),
            statements: found.statements.iter().map(|h| h.statement).collect(),
            facts: found.facts.into_iter().map(named).collect(),
            no_index: found.no_index,
            statements_lost: found.statements_lost,
            records_lost: found.facts_lost,
            notes_missed: found.words_missed,
            stopped_for_writes: self.met().stopped.clone(),
        }
    }

    fn was_a_copy(&self) -> MutexGuard<'_, Option<super::FromACopy>> {
        let from = self.0.from_a_copy.lock();
        from.unwrap_or_else(PoisonError::into_inner)
    }

    /// The host has judged what it means that this store is an older state.
    pub(super) fn copy_is_judged(&self) {
        if let Some(from) = &mut *self.was_a_copy() {
            from.judged = true;
        }
    }

    /// From now on, and from the beginning: every message that was sent since the open is there at once.
    pub(super) fn signals(&self) -> UnboundedReceiver<Signal> {
        let (host, receiver) = unbounded_channel();
        let mut met = self.met();
        for signal in &met.sent {
            // the receiver is here
            let _ = host.send(*signal);
        }
        met.hosts.push(host);
        receiver
    }

    /// What there is to judge by, but for what others keep.
    pub(super) fn news(
        &self,
        served_without_merged_receipts: usize,
        index: Vec<IndexNews>,
        trouble: Trouble,
    ) -> super::News {
        self.index_met(&index);
        let met = self.met();
        let mut kinds: BTreeMap<&'static str, Vec<Vec<u8>>> = BTreeMap::new();
        for (space, key) in &met.facts {
            let keys = kinds.entry(spaces::name_of(*space)).or_default();
            keys.push(key.clone());
        }
        if !met.statements.is_empty() {
            let ids = met.statements.iter().map(|id| id.to_vec());
            kinds.insert("statement", ids.collect());
        }
        let remedy = |kind| {
            MENDED_BY
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, by)| *by)
        };
        super::News {
            opened_without_root: met.without_root.clone(),
            from_a_copy: *self.was_a_copy(),
            halts_in_force_anew: met.halts.clone(),
            halt_records_damaged: met.halt_records.clone(),
            halt_records_not_read: met.halts_not_read.clone(),
            logs_lost: self.aside().clone(),
            // whoever needs it waits, or gets an error
            index_broken_since: (index.last())
                .filter(|newest| newest.made_again != Some(true))
                .and(met.index_since),
            stopped_for_writes: met.stopped.clone(),
            trouble,
            facts_named: self.0.facts_named,
            index_broke_at_open: self.0.index_broke.clone(),
            records_lost: !self.sure(),
            records_lost_since: self.0.since.or_else(|| {
                let facts = met.left_at_move.iter().filter(|l| l.is_a_fact());
                facts.map(|l| l.at).min()
            }),
            left_at_move: met.left_at_move.clone(),
            old_file: crate::store::moving::over::OldFile::Empty,
            statements_lost: self.0.statements_lost || index.iter().any(|n| n.statements_lost),
            losses: index.iter().fold(self.0.counts, |c, n| Counts {
                facts: c.facts.max(n.counts.facts),
                statements: c.statements.max(n.counts.statements),
            }),
            keys_missing: met.keys_missing.clone(),
            new_keys: met.new_keys.clone(),
            answers: READS
                .iter()
                .map(|(read, errs, again, because, mended_by)| Answers {
                    read,
                    errs: *errs,
                    again: *again,
                    because,
                    mended_by: *mended_by,
                    given: met.given.get(read).map_or(0, |g| g.0),
                    first: met.given.get(read).map(|g| g.1),
                })
                .collect(),
            damage_at_open: self.0.at_open.clone(),
            damaged: kinds
                .into_iter()
                .map(|(kind, keys)| DamagedKind {
                    kind,
                    met: keys.len(),
                    keys,
                    mended_by: remedy(kind),
                })
                .collect(),
            unfinished: met
                .unfinished
                .iter()
                .map(|(work, (left, first))| Unfinished {
                    work,
                    left: *left,
                    first: first.clone(),
                })
                .collect(),
            waiting: met
                .waiting
                .iter()
                .map(|(read, (times, first))| Waiting {
                    read,
                    times: *times,
                    first: *first,
                })
                .collect(),
            purges_made_again: met.purges_again.values().map(|p| p.0).min().map(|since| {
                PurgesMadeAgain {
                    purges: met.purges_again.len(),
                    unfinished: met.purges_again.values().filter(|p| !p.1).count(),
                    to_ask_for: met.purges_again.values().filter(|p| !p.1 && !p.2).count(),
                    since,
                }
            }),
            mended: met
                .mended
                .iter()
                .map(|(what, (times, last))| Mended {
                    what,
                    times: *times,
                    last: *last,
                })
                .collect(),
            index,
            index_look: None,
            served_without_merged_receipts,
            bytes_without_record: self.0.unrecorded.clone(),
        }
    }
}

/// For tests: from the next open on, the store in `folder` says that it lost facts.
///
/// # Errors
/// The file cannot be written.
#[cfg(any(test, feature = "ceg-under-test"))]
pub(super) fn say(folder: &Path) -> std::io::Result<()> {
    // the store's own file for this. A test sees that an open reads it
    std::fs::write(folder.join("facts-lost"), b"")
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The sources of the backend, but for its tests and what only tests use, without their comments.
    fn sources() -> Vec<String> {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/store/ceg");
        let mut folders = vec![folder];
        let mut texts = vec![];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let path = path.to_string_lossy();
                let of_tests = [
                    "for_tests.rs",
                    "on_sim.rs",
                    "watched.rs",
                    "traits.rs",
                    "lost.rs",
                ];
                if of_tests.contains(&&name[..])
                    || name.ends_with("tests.rs")
                    || path.contains("cuts")
                {
                    continue;
                }
                let path = &path[..];
                let text = std::fs::read_to_string(path).unwrap();
                // a comment says nothing
                let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
                texts.push(code.flat_map(|l| [l, "\n"]).collect());
            }
        }
        texts
    }

    /// The functions of the backend by name, each with its text.
    pub(in crate::store::ceg) fn functions() -> Vec<(String, String)> {
        let mut all = vec![];
        for text in sources() {
            let text = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
            // what they are made of says it for itself
            let text = text.replace("\n    pub async fn ", "\n    pub(crate) async fn ");
            // some are written in the block of their trait
            let text = text.replace("\n    async fn ", "\n    pub(crate) async fn ");
            for f in text.split("\n    pub(crate) async fn ").skip(1) {
                let name = f.split(['(', '<']).next().unwrap();
                let body = f.split("\n    }\n").next().unwrap();
                all.push((name.to_owned(), body.to_owned()));
            }
        }
        all
    }

    /// Each function that looks and does not write is in the table, or in the other list with its reason.
    #[test]
    fn no_read_is_forgotten() {
        let mut quiet = BTreeSet::new();
        for (name, body) in functions() {
            let says = [
                ".may_lack(",
                ".left_out(",
                ".serving(",
                "not_yet(",
                "not_kept(",
            ];
            if !says.iter().any(|s| body.contains(s)) {
                quiet.insert(name);
            }
        }
        let listed = SAYS_NOTHING.iter().flat_map(|(_, names)| *names);
        let listed: BTreeSet<String> = listed.map(|n| (*n).to_owned()).collect();
        let (new, gone) = (quiet.difference(&listed), listed.difference(&quiet));
        let (new, gone): (Vec<_>, Vec<_>) = (new.collect(), gone.collect());
        assert!(
            new.is_empty() && gone.is_empty(),
            "say it or give a reason: {new:?}; no such quiet read: {gone:?}"
        );
        assert!(READS.iter().all(|(read, ..)| !listed.contains(*read)));
    }

    /// The table has a line for each read that says it, and none for a read that does not.
    #[test]
    fn the_table_has_every_read_that_may_lack() {
        let mut says = BTreeSet::new();
        for text in sources() {
            let code: String = text.lines().flat_map(|l| [l.trim(), " "]).collect();
            // a list of a table that serves the rest says it under the name that its caller gives
            let code = code.replace(".absence().left_out(self.read)", "");
            let code = code.replace(".left_out(", ".may_lack(");
            let code = code.replace(".serving(", ".may_lack(");
            for call in code.split(".may_lack").skip(1) {
                let read = call.split('"').nth(1);
                says.insert(read.expect("the name of the read, as text").to_owned());
            }
        }
        let table: BTreeSet<String> = READS.iter().map(|(n, ..)| (*n).to_owned()).collect();
        assert_eq!(table.len(), READS.len(), "a read is there twice");
        assert_eq!(says, table);
    }

    /// A remedy that names a door names one that is there.
    #[test]
    fn every_remedy_is_there() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let files = ["engine.rs", "engine/agent_doors.rs"].map(|f| src.join(f));
        let engine = files.map(|f| std::fs::read_to_string(f).unwrap()).concat();
        let reads = READS.iter().filter_map(|(.., by)| *by);
        let kinds = MENDED_BY.iter().map(|(_, by)| *by);
        let because = NEW_KEYS.iter().map(|(_, because)| *because);
        let mut doors = 0;
        for text in reads.chain(kinds).chain(because) {
            for door in text.split("Engine::").skip(1) {
                let end = door.find(|c: char| c != '_' && !c.is_alphanumeric());
                let door = &door[..end.unwrap_or(door.len())];
                assert!(engine.contains(&format!("pub async fn {door}(")), "{door}");
                doors += 1;
            }
        }
        assert!(doors > 10);
    }

    fn found(facts_lost: bool) -> Opening {
        Opening {
            facts_lost,
            ..Opening::default()
        }
    }

    fn all(signals: &mut UnboundedReceiver<Signal>) -> Vec<Signal> {
        std::iter::from_fn(|| signals.try_recv().ok()).collect()
    }

    /// Every line of the table: the answer is counted by its name, and the signal is in the queue when the answer goes.
    #[test]
    fn no_answer_goes_out_uncounted_or_before_its_signal() {
        for (read, errs, again, because, _) in READS {
            let store = Absence::new(&found(true), None);
            let mut host = store.signals();
            assert_eq!(all(&mut host), [Signal::AtOpen { records_lost: true }]);
            store.may_lack(read);
            assert_eq!(all(&mut host), [Signal::Answered { read, errs: *errs }]);
            store.may_lack(read);
            assert_eq!(all(&mut host), [], "{read}: once for a direction");
            let news = store.news(0, vec![], Trouble::default());
            let given: Vec<_> = news.answers.iter().filter(|a| a.given > 0).collect();
            assert_eq!(given.len(), 1, "{read}: under its own name");
            assert_eq!(
                (given[0].read, given[0].given, given[0].first.is_some()),
                (*read, 2, true)
            );
            assert_eq!((given[0].errs, given[0].again), (*errs, *again));
            assert!(!because.is_empty(), "{read}");
        }
        let well = Absence::new(&found(false), None);
        well.may_lack("fold_held");
        assert!(well.news(0, vec![], Trouble::default()).is_well());
        assert_eq!(all(&mut well.signals()), []);
    }

    /// What a move left out is told. With a fact among it no "none" is believed any more, a deletion waits, and it counts as a loss at each open.
    #[test]
    fn a_fact_that_a_move_left_out_counts_as_records_lost() {
        let left = |table: &str| LeftAtMove {
            table: table.into(),
            key: "00".into(),
            kind: "unreadable".into(),
            at: DateTime::from_timestamp_millis(7).unwrap(),
        };
        let news = |store: &Absence| store.news(0, vec![], Trouble::default());
        for facts in [0, 1] {
            let store = Absence::new(&found(false), None);
            store.left_at_move(vec![], 0);
            assert!(news(&store).is_well() && store.sure());
            let of = ["ceg_statements", ["ceg_statements", "a table"][facts]];
            store.left_at_move(of.map(left).to_vec(), facts);
            let (now, with_a_fact) = (news(&store), facts > 0);
            assert_eq!(now.left_at_move.len(), 2);
            assert!(!now.is_well());
            assert_eq!(now.records_lost, with_a_fact);
            assert_eq!(now.records_lost_since.is_some(), with_a_fact);
            assert_eq!((store.sure(), store.facts_counted()), (!with_a_fact, facts));
            let may = store.may_delete::<crate::store::Error>("fold_held");
            assert_eq!(may.is_err(), with_a_fact);
            store.may_lack("purge_tombstoned");
            assert_eq!(store.given("purge_tombstoned"), facts as u64);
            let told = all(&mut store.signals());
            assert!(told.contains(&Signal::LeftAtMove { how_many: 2 }));
            let lost = Signal::AtOpen { records_lost: true };
            assert_eq!(told.contains(&lost), with_a_fact);
        }
    }

    /// A receiver that nobody reads: whatever is met, and however often, it holds each message once, and nothing waits for it.
    #[test]
    fn a_queue_that_nobody_reads_stays_short() {
        let store = Absence::new(&found(true), None);
        let silent = store.signals();
        for n in 0..100u32 {
            READS.iter().for_each(|(read, ..)| store.may_lack(read));
            for (_, space) in spaces::ALL {
                store.damaged_fact(*space, &n.to_be_bytes());
            }
            store.damaged_statement([n as u8; 32]);
            store.mended("the index");
            store.new_key(MASTER, Utc::now(), false);
            store.new_key(KEM, Utc::now(), false);
        }
        // the open, three directions, each kind and the statements, two keys, the index
        assert_eq!(silent.len(), 1 + 3 + spaces::ALL.len() + 1 + 2 + 1);
        assert_eq!(
            store.news(0, vec![], Trouble::default()).mended[0].times,
            100
        );
    }

    /// A work that did not go through is in the news until it does.
    #[test]
    fn a_work_that_did_not_go_through_is_in_the_news() {
        let store = Absence::new(&found(false), None);
        store.unfinished("withdrawal_sweep", 2, Some("disk".into()));
        let news = store.news(0, vec![], Trouble::default());
        let work = "withdrawal_sweep";
        let first = Some("disk".to_owned());
        assert_eq!(
            news.unfinished,
            [Unfinished {
                work,
                left: 2,
                first
            }]
        );
        assert!(!news.is_well());
        // once, however often it is tried
        store.unfinished(work, 3, None);
        assert_eq!(all(&mut store.signals()), [Signal::Unfinished { work }]);
        store.unfinished(work, 0, None);
        assert!(store.news(0, vec![], Trouble::default()).is_well());
    }

    /// A deletion for good waits only where facts were lost, and the host hears of it.
    #[test]
    fn a_deletion_on_an_answer_that_may_be_wrong_waits() {
        type E = crate::store::Error;
        let well = Absence::new(&found(false), None);
        well.may_delete::<E>("a read").unwrap();
        assert!(well.news(0, vec![], Trouble::default()).is_well());
        let store = Absence::new(&found(true), None);
        for _ in 0..2 {
            let why = store.may_delete::<E>("a read").unwrap_err().to_string();
            assert!(why.contains("a read finds nothing"), "{why}");
        }
        let told = all(&mut store.signals());
        assert_eq!(told[1..], [Signal::DeletionWaits { read: "a read" }]);
        let waiting = store.news(0, vec![], Trouble::default()).waiting;
        assert_eq!((waiting[0].read, waiting[0].times), ("a read", 2));
    }

    /// An entry that is left out is counted each time, and also where nothing is lost.
    #[test]
    fn what_a_list_leaves_out_is_counted_each_time() {
        for lost in [false, true] {
            let store = Absence::new(&found(lost), None);
            store.left_out("blackhole_list");
            store.left_out("blackhole_list");
            assert_eq!(store.given("blackhole_list"), 2);
            let told = Signal::Answered {
                read: "blackhole_list",
                errs: LetsThrough,
            };
            assert_eq!(all(&mut store.signals()).last(), Some(&told));
        }
    }

    /// Who comes late is told what was told before, in its order. Who has gone, or never reads, is in nobody's way.
    #[test]
    fn a_late_host_hears_all_and_one_that_is_gone_harms_nothing() {
        let store = Absence::new(&found(true), None);
        let (early, silent) = (store.signals(), store.signals());
        drop(early);
        store.may_lack("fold_held");
        store.may_lack("purge_tombstoned");
        store.may_lack("dial_hints_for");
        store.damaged_fact(spaces::FOLD, b"a");
        store.damaged_fact(spaces::FOLD, b"a");
        store.damaged_fact(spaces::FOLD, b"b");
        assert!(store.damaged_statement([1; 32]) && !store.damaged_statement([1; 32]));
        let told = [
            Signal::AtOpen { records_lost: true },
            Signal::Answered {
                read: "fold_held",
                errs: LetsThrough,
            },
            Signal::Answered {
                read: "dial_hints_for",
                errs: Hint,
            },
            Signal::Damaged { kind: "FOLD" },
            Signal::Damaged { kind: "statement" },
        ];
        for mut host in [store.signals(), silent] {
            assert_eq!(all(&mut host), told);
        }
        let news = store.news(0, vec![], Trouble::default());
        let damaged: Vec<_> = news.damaged.iter().map(|d| (d.kind, d.met)).collect();
        assert_eq!(damaged, [("FOLD", 2), ("statement", 1)]);
        let by = news.damaged.iter().map(|d| d.mended_by.is_some());
        assert_eq!(by.collect::<Vec<_>>(), [false, true]);
        let kinds: Vec<_> = spaces::ALL.iter().map(|(name, _)| *name).collect();
        for (kind, _) in MENDED_BY {
            assert!(*kind == "statement" || kinds.contains(kind), "{kind}");
        }
        assert!(!news.is_well());
    }

    /// A record's key and a statement's id are in no line of the log.
    #[test]
    fn the_log_is_told_no_key_of_a_damaged_record() {
        let key = vec![0xAB, 0xCD, 0xEF, 0x12];
        let place = Place {
            kind: Harm::Record,
            fact: Some(("TASKS", key.clone())),
            between: Between::default(),
            file: "own-00000001".into(),
            at: 77,
            len: 9,
            statement: Some([0x5A; 32]),
        };
        let line = place.for_the_log();
        assert!(
            line.contains("TASKS") && line.contains("own-00000001") && line.contains("77"),
            "{line}"
        );
        for hidden in ["171, 205", "abcd", "ABCD", "90, 90", "5a5a", "5A5A"] {
            assert!(!line.contains(hidden), "{hidden} in: {line}");
        }
        // the debug form would have had both, which is why the log does not take it
        let debug = format!("{place:?}");
        assert!(
            debug.contains("171, 205") && debug.contains("90, 90"),
            "{debug}"
        );
    }
}
