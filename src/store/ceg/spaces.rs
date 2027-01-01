//! The spaces of this device's own facts in the store, one line for each kind.
//!
//! A part that keeps a new kind asks the owner of this file for a line. A number is never used for a second kind,
//! also after the first has gone: the numbers are in the log of stores that exist.
//!
//! **A key holds ids, hashes and numbers only (or one fixed word of the code), never a text of anybody's.** A key lies in plain in the store's files, and can stay
//! there after its fact is deleted. A number of several bytes has its high byte first, so that keys are in its order.
//!
//! The store keeps two spaces for itself (`ceg_store::log::{PIECES, LOOSE}`), which no line here may name.
#![allow(dead_code)] // until the parts keep facts
use ceg_store::types::Space;

macro_rules! spaces {
    ($($(#[$words:meta])* $name:ident = $number:literal;)*) => {
        $($(#[$words])* pub(crate) const $name: Space = $number;)*
        /// Every space, with its name.
        pub(crate) const ALL: &[(&'static str, Space)] = &[$((stringify!($name), $name)),*];
    };
}

/// The name of a kind of fact.
pub(super) fn name_of(space: Space) -> &'static str {
    ALL.iter()
        .find(|(_, s)| *s == space)
        .map_or("the store's own", |(name, _)| name)
}

spaces! {
    /// How this device is set, one key for each setting that has to outlive a restart.
    DEVICE = 1;

    // ---- the part "rows" (ROWS.md)
    /// The receipts merged into a held statement after it was first held, and its new place in the feed. Key: the
    /// statement's id.
    RECEIPTS = 2;
    /// Trust edges carried over an upgrade. Key: the row's id. Nothing writes it before step 4.
    ROOT_EDGES = 3;
    /// Under which rows a blob was received. Key: the blob's hash, then the row's id.
    BLOBS_RECEIVED = 4;
    /// The note of `drop_held_row`: this row is being dropped. Key: the row's id. No value. The part "erase" writes it.
    ROWS_DROPPING = 5;

    // ---- the part "blobs" (BLOBS.md, section 1, has the value of each)
    /// A blob is held if it is here. Key: its hash.
    BLOB = 6;
    /// This piece must go, whatever else is known. Key: its hash. No value.
    BLOB_GOING = 7;
    /// The rooms of a blob. Key: its hash, then a hash of scope and group. No door reads it since Persist 63.10.0 (#1407).
    BLOB_ROOM = 8;
    /// The epoch a blob is sealed under. Key: its hash.
    BLOB_EPOCH = 9;
    /// A manifest's chunks. Key: the manifest, a hash of the stream's id, the chunk's place.
    DAG_CHUNK = 10;
    /// The same by chunk. Key: the chunk, the manifest, a hash of the stream's id, the place. No value.
    DAG_OF_CHUNK = 11;
    /// The same by stream. Key: a hash of the stream's id, the manifest. No value.
    DAG_OF_STREAM = 12;
    /// A stream. Key: a hash of its id.
    STREAM = 13;
    /// The places of a stream. Key: a hash of its id, the place.
    STREAM_CHUNK = 14;
    /// The same by chunk. Key: the chunk, a hash of the stream's id, the place.
    STREAM_OF_CHUNK = 15;
    /// How many chunks a stream has in an epoch. Key: a hash of its id, the epoch.
    STREAM_COUNT = 16;
    /// The signed heads of a stream, the newest first. Key: a hash of its id, the largest number less the tree's size.
    STREAM_HEAD = 17;
    /// The children of a large manifest. Key: the root, the child's index.
    ROOT_CHILD = 18;
    /// The same by child. Key: the child, the root, the index. No value.
    CHILD_ROOT = 19;
    /// A blob's key, wrapped for a recipient. Key: the blob's hash, a hash of the recipient.
    BLOB_GRANT = 20;
    /// This device's content key, as SQLite keeps it. Key: one zero byte. One that the host ordered for a
    /// missing one is behind it: that byte, the number of the newest statement, the milliseconds. The last one counts. The value can be a key in plain.
    CONTENT_MASTER = 21;
    /// The seals of private words. Key: the digest.
    SEAL = 22;
    /// The same by address. Key: the sealed address, the digest.
    SEAL_AT = 23;
    /// The file-tree cache. Key: the blob's hash.
    TREE_CACHE = 24;
    // ---- the shell
    // 25 was the state "records lost", which the store itself keeps now

    // ---- the part "keys and fold"
    /// What the fold said of a row: held and why, or concluded. Key: the row's id.
    FOLD = 26;
    /// The read model of a key, worked out from its held records. Key: a hash of the key's id.
    KEYS = 27;
    /// The read model of the revocations of a key. Key: the digest of the revoked key, then SHA-256 of the revocation's
    /// id. And under that second hash alone: the digest, so that an id counts once.
    REVOCATIONS = 28;

    // ---- the part "erase" (ERASE.md, section 1)
    /// The header of each purge or erasure. Key: its notice's id; under `last` the newest place in their order,
    /// under `lost` how many statements there were when the store first found that it lost facts.
    PURGE_NOTICES = 29;
    /// The same in order of arrival. Key: the place in microseconds, the notice's id. No value.
    PURGE_ORDER = 30;
    /// What a notice tombstones. Key: the notice's id, a hash of the plane and the record's name.
    TOMBSTONES = 31;
    /// The same the other way round. Key: that hash, the notice's id. No value.
    TOMBSTONED = 32;
    /// What is kept of a row that was dropped whole. Key: the row's id.
    ROW_STUBS = 33;
    /// Attestations. Key: the attestation's id, as text (for a row its 64 hex digits, else a
    /// UUID made of a hash). Only hard cases are written (DOORS-2.md), and `drop_erased_row` asks whether there is one.
    ATTESTATIONS = 34;

    // ---- the part "keys and fold", for the group "rest"
    /// The halt an accord is under (`accord_active_halt`). Key: SHA-256 of the accord's id.
    HALTS = 35;
    /// The removal requests this device's person has answered (`local_removal_acks`). Key: the request's row id.
    REMOVAL_ACKS = 36;

    // ---- the part "blobs" again
    /// This device's key pair that others wrap content keys for, as SQLite keeps it. Key: as `CONTENT_MASTER`. The
    /// private halves are sealed under the content key.
    CONTENT_KEM = 37;

    // ---- the part "agent" (AGENT.md). H is SHA-256, K a hash with the content key in it.
    /// What this place read of a version of an agent's record. Key: the row's id.
    AGENT_NOTES = 38;
    /// The same by record. Key: H(agent), the record's name key, the row's id. No value.
    AGENT_NOTES_NAMED = 39;
    /// The same by writer and by the set of keys it was given to. Key: H(agent), H(signer, store), the set's digest or
    /// zeros, the row's id. No value.
    AGENT_NOTES_GIVEN = 40;
    /// What the graph shows of a record. Key: H(agent), the record's name key.
    AGENT_VIEWS = 41;
    /// The records another agent forgot here. Key: the same. No value.
    AGENT_BESIDE = 42;
    /// Where the agent's records began. Key: H(agent).
    AGENT_ORIGIN = 43;
    /// How far the agent has read the statements. Key: H(agent).
    AGENT_FEED = 44;
    /// A node of the graph. Key: K(scope, node id).
    GRAPH_NODES = 45;
    /// An edge. Key: K(edge id).
    GRAPH_EDGES = 46;
    /// The edges at a node. Key: K(scope, node id), K(edge id). No value.
    GRAPH_EDGES_AT = 47;

    // ---- the part "keys and fold", for the group "rest"
    /// Who announced itself (`announced_peers`). Key: SHA-256 of the key's id. And one that is no note: under one byte 1
    /// the number of the last note.
    PEERS = 48;
    /// Where a key can be reached (`transport_destinations`). Key: SHA-256 of the key's id, SHA-256 of the kind. And two
    /// that are no note: under one zero byte the last place in the order of serving, under one byte 1 the number of the
    /// last note.
    ROUTES = 49;

    // ---- the part "agent", for the group "rest" (DIAL.md)
    /// How a node can be dialled, from a code this device was shown (`ceg_dial_hints`). Key: SHA-256 of the node's id.
    DIAL_HINTS = 50;

    // ---- the part "blobs" again
    // 51 was a symbol of a record that the host sealed itself, until Persist 63.10.0 (#1407)

    // ---- the part "agent", for the group "rest" again (DOORS-2.md)
    /// A transport identity that the operator denies (`blackhole_rules`). Key: the identity, 16 bytes of a hash.
    BLACKHOLE = 52;
    // 53 was how many past epochs of a room's keys to keep, until Persist 63.10.0 (#1411)

    // ---- the content keys, for the part "agent" (AGENT.md, section 15)
    /// All names of the graph and of the agents' records are being made anew under another content master. Key: one zero byte. No
    /// value. It is written before the first name, and goes in the write that keeps the master.
    NAMES_UNDER_WAY = 54;

    // ---- step 4, the move from an older store (step4/MOVE.md)
    /// A damaged row of the older store that was left out by the host's word. Key: its table, one zero byte, its key in hex.
    LEFT_AT_MOVE = 55;

    // ---- the part "rows" again. It is written later (`later.rs`)
    /// This statement was proven a voice of its issuer. Key: the number of the rules, 8 bytes, the high byte first, then the
    /// statement's id. No value.
    VOICE_PROOF = 56;

    // ---- the part "keys and fold", for the group "rest", again (step4/FACTS.md)
    /// Where a feed's first skipped statement lies, from a time that this node held no accord root (`ceg_accord_rescan`). Key:
    /// SHA-256 over the plane and the peer, each behind its length. The texts are in the value.
    ACCORD_RESCAN = 57;
    /// What this node first held of a proposal to change a person's roster, and how it ended (`ceg_roster_proposals`). Key: the
    /// proposal's row id.
    ROSTER_PROPOSALS = 58;

    // ---- the certificates and revoked tokens of a host's sign-in (`certs.rs`).
    /// A Wise-Authority certificate, as `wa_cert` keeps it. Key: SHA-256 of the certificate's id. The record is the value.
    WA_CERT = 59;
    /// Whose certificate a `jwt_kid` is, so that one is in no two. Key: SHA-256 of the kid. The value is the certificate's id.
    WA_CERT_KID = 60;
    /// A service token that was revoked. Key: SHA-256 of the token's hash. The record is the value.
    REVOKED_TOKEN = 61;

    // ---- records of a host that are no statements (`tables/`): of each kind the records, then their places in lists
    /// An agent's tasks.
    TASKS = 70;
    TASKS_LISTED = 71;
    /// An agent's thoughts.
    THOUGHTS = 72;
    THOUGHTS_LISTED = 73;
    /// Tickets.
    TICKETS = 74;
    TICKETS_LISTED = 75;
    /// What an agent's services did.
    CORRELATIONS = 76;
    CORRELATIONS_LISTED = 77;
    /// Reports of deferrals.
    DEFERRALS = 78;
    DEFERRALS_LISTED = 79;
    /// The secrets that an agent keeps, sealed.
    SECRETS = 80;
    SECRETS_LISTED = 81;
    /// Who looked at a secret.
    SECRETS_LOOKED_AT = 82;
    SECRETS_LOOKED_AT_LISTED = 83;
    /// The sealed keys of the secrets, and the filter's settings.
    SECRETS_KEYS = 84;
    SECRETS_KEYS_LISTED = 85;
    SECRETS_FILTER = 86;
    SECRETS_FILTER_LISTED = 87;
    /// The audit chain.
    AUDIT = 88;
    AUDIT_LISTED = 89;
    AUDIT_LEAVES = 90;
    AUDIT_LEAVES_LISTED = 91;
    AUDIT_HEADS = 92;
    AUDIT_HEADS_LISTED = 93;
    /// The keys that an accord's traces and an audit chain are checked with.
    ACCORD_KEYS = 94;
    ACCORD_KEYS_LISTED = 95;
    /// The parts of a trace that its owner keeps alone.
    TRACE_EVENTS = 96;
    TRACE_EVENTS_LISTED = 97;
    TRACE_LLM_CALLS = 98;
    TRACE_LLM_CALLS_LISTED = 99;
    /// What a host keeps sealed beside its store: the keys of its rooms and calls.
    SEALED_PAIRS = 100;
    SEALED_PAIRS_LISTED = 101;
}

#[cfg(test)]
mod tests {
    use super::ALL;

    #[test]
    fn no_two_kinds_of_fact_share_a_space() {
        let mut numbers: Vec<_> = ALL.iter().map(|(_, n)| *n).collect();
        numbers.extend([ceg_store::log::PIECES, ceg_store::log::LOOSE]);
        numbers.sort_unstable();
        let all = numbers.len();
        numbers.dedup();
        assert_eq!(
            numbers.len(),
            all,
            "two kinds of fact in one space: {ALL:?}"
        );
    }
}
