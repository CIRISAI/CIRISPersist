//! The tables of: an agent's records and its graph, hard cases, dial hints, denied identities (`super`; `design/ceg-store/step4/FACTS.md`).
//!
//! Each line is made into a value of the type that the new store's own door writes (`Attestation`, `BlackholeRecord`, `DialHints`, `Noted`, `Shown`, `Began`,
//! `ReadTo`, `Node`, `Edge`), and that value is encoded by the encoder of that door. So there is one encoding, and the key is the door's too (`view_key`,
//! `Noted::named_key`, `Keyed`).
//!
//! - **Nothing here needs the content master but the graph.** A record's name key is a column of SQLite's line, made by SQLite under the same master, and the
//!   new store keeps it as it is; only the graph makes its keys when it writes.
//! - **A line is named to the host by its row number in SQLite (`line`), never by the agent, the scope or the node id**: any of them can be a text about
//!   somebody. The tables with an id that is a hash (`row_id`, `identity_hash`) are named by it.
//! - **`federation_attestations` moves hard cases only.** A line that is none is an error that names the column that says so, and it is never skipped:
//!   the host is told that SQLite holds a row that has no place in the new store.
//! - **The graph is moved only where the crate has it** (the feature `cirisgraph`): its encoders are the graph's.
use rusqlite::Row;

use ciris_verify_core::cde::{self, Value};
use serde::de::DeserializeOwned;
use serde::Serialize;

use super::super::agent_records::{hex_of, view_key, Began, Noted, ReadTo, Shown};
use super::super::blobs::facts::{encode as encode_note, hash as agent_hash};
use super::super::fold::encode as encode_row;
use super::super::keys::hash as node_hash;
use super::super::spaces::{
    AGENT_BESIDE, AGENT_FEED, AGENT_NOTES, AGENT_NOTES_GIVEN, AGENT_NOTES_NAMED, AGENT_ORIGIN,
    AGENT_VIEWS, ATTESTATIONS, BLACKHOLE, DIAL_HINTS,
};
#[cfg(feature = "cirisgraph")]
use super::super::spaces::{GRAPH_EDGES, GRAPH_EDGES_AT, GRAPH_NODES};
use crate::ask::agent_record_notes::{Note, Origin, Seen, StoreMark, View, Writer};
use crate::federation::blackhole::validate_identity_hash_len;
use crate::federation::edition2::contact::DialHints;
use crate::federation::edition2::names::RowId;
use crate::federation::hard_case::is_hard_case_dimension;
use crate::federation::types::{attestation_tier, attestation_type, cohort_scope};
use crate::federation::{Attestation, BlackholeRecord};
#[cfg(feature = "cirisgraph")]
use crate::store::moving::facts::yes_or_no;
use crate::store::moving::facts::{
    column, count, id, instant, instant_or_none, Fact, Given, NotRead, Table, PLAIN,
};

pub(super) const TABLES: &[Table] = &[
    Table {
        name: "federation_attestations",
        // the rows are named to the host by their place, for the id of a row that is none of the cases can be any text
        select: "SELECT rowid AS line, attestation_id, attesting_key_id, attested_key_id, attestation_type, weight, asserted_at, expires_at, \
                 attestation_envelope, original_content_hash, scrub_signature_classical, scrub_signature_pqc, scrub_key_id, scrub_timestamp, \
                 pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM federation_attestations ORDER BY attestation_id",
        key: &["line"],
        facts: of_an_attestation,
        ..PLAIN
    },
    Table {
        name: "ceg_dial_hints",
        select: "SELECT rowid AS line, node, body, recorded_at_ms FROM ceg_dial_hints ORDER BY node",
        key: &["line"],
        facts: of_dial_hints,
        ..PLAIN
    },
    Table {
        name: "blackhole_rules",
        select: "SELECT identity_hash, until, reason, added_at, hits, persist_row_hash FROM blackhole_rules ORDER BY identity_hash",
        key: &["identity_hash"],
        facts: of_a_rule,
        ..PLAIN
    },
    Table {
        name: "local_agent_records",
        select: "SELECT row_id, agent, name_key, name, signer, store, seen, origin, granted_to FROM local_agent_records ORDER BY row_id",
        key: &["row_id"],
        facts: of_a_note,
        ..PLAIN
    },
    Table {
        name: "local_agent_record_views",
        select: "SELECT rowid AS line, agent, name_key, shown, graph_version FROM local_agent_record_views ORDER BY agent, name_key",
        key: &["line"],
        facts: of_a_view,
        ..PLAIN
    },
    Table {
        name: "local_agent_record_origins",
        select: "SELECT rowid AS line, agent, origin, heard_us FROM local_agent_record_origins ORDER BY agent",
        key: &["line"],
        facts: of_an_origin,
        ..PLAIN
    },
    Table {
        name: "local_agent_record_feed",
        select: "SELECT rowid AS line, agent, admitted_us, statement_id FROM local_agent_record_feed ORDER BY agent",
        key: &["line"],
        facts: of_a_feed,
        ..PLAIN
    },
    #[cfg(feature = "cirisgraph")]
    Table {
        name: "cirisgraph_nodes",
        select: "SELECT rowid AS line, node_id, scope, node_type, attributes, version, updated_by, updated_at, created_at, signature, signing_key_id, \
                 signature_verified, original_content_hash, persist_row_hash, consolidation_level FROM cirisgraph_nodes \
                 WHERE NOT (node_type = 'tsdb_data' AND node_id GLOB 'metric_*' \
                         OR node_type IN ('tsdb_summary', 'task_summary', 'conversation_summary', 'trace_summary', 'audit_summary') \
                         OR node_type = 'audit_entry' AND scope = 'LOCAL' AND (node_id GLOB 'audit_*' OR node_id GLOB 'incident_*')) \
                 ORDER BY node_id, scope",
        key: &["line"],
        facts: of_a_node,
        needs_the_master: true,
        ..PLAIN
    },
    #[cfg(feature = "cirisgraph")]
    Table {
        name: "cirisgraph_edges",
        // but for those of a node that stays behind
        select: "SELECT rowid AS line, edge_id, source_node_id, target_node_id, scope, relationship, weight, attributes, created_at \
                 FROM cirisgraph_edges WHERE NOT EXISTS (SELECT 1 FROM cirisgraph_nodes n \
                     WHERE n.scope = cirisgraph_edges.scope AND n.node_id IN (source_node_id, target_node_id) \
                       AND (n.node_type = 'tsdb_data' AND n.node_id GLOB 'metric_*' \
                         OR n.node_type IN ('tsdb_summary', 'task_summary', 'conversation_summary', 'trace_summary', 'audit_summary') \
                         OR n.node_type = 'audit_entry' AND n.scope = 'LOCAL' AND (n.node_id GLOB 'audit_*' OR n.node_id GLOB 'incident_*'))) \
                 ORDER BY edge_id",
        key: &["line"],
        facts: of_an_edge,
        needs_the_master: true,
        ..PLAIN
    },
];

/// Columns that no fact has: the table, the column, the reason.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[
    (
        "federation_attestations",
        "admitted_at",
        "the serve position of the row in SQLite's table; a hard case in the new store is a row and nothing more, and no read of it (the list of hard cases, drop_erased_row) asks where it was served (DOORS-2.md)",
    ),
    (
        "federation_attestations",
        "restatement_key",
        "worked out from the row alone by `crossing::restatement_key_of_row` where it is written, never in the envelope; the new store keeps the row, and no read of a hard case asks for the key (V300, DOORS-2.md)",
    ),
    #[cfg(feature = "cirisgraph")]
    (
        "cirisgraph_nodes",
        "original_content_hash",
        "nobody of this group reads it, and no door writes it (AGENT.md, section 1)",
    ),
    #[cfg(feature = "cirisgraph")]
    (
        "cirisgraph_nodes",
        "persist_row_hash",
        "a copy of `signature` that SQLite's door writes beside it, or a fixed word that telemetry writes; the three columns of a signature are not what the graph shows of a record, and no door reads this one (AGENT.md, section 8)",
    ),
    #[cfg(feature = "cirisgraph")]
    (
        "cirisgraph_nodes",
        "consolidation_level",
        "read by telemetry's own SQL and by nothing that is kept: the old kind, which goes with the Python surface (AGENT.md, section 17). It stands in the attributes of each summary, too. A store with summaries is not moved before the host has said that it does not use telemetry any more",
    ),
];

/// A column that holds JSON, read as `T`.
fn json_in<T: DeserializeOwned>(line: &Row<'_>, name: &'static str) -> Result<T, NotRead> {
    let text: String = column(line, name)?;
    serde_json::from_str(&text).map_err(|_| NotRead(name))
}

/// A value, as the door that writes it encodes it. Nothing of it is in the error: `name` is the column that it was made from.
fn kept<T: Serialize>(
    encode: fn(&T) -> Result<Vec<u8>, ceg_store::Error>,
    value: &T,
    name: &'static str,
) -> Result<Vec<u8>, NotRead> {
    encode(value).map_err(|_| NotRead(name))
}

/// A column of bytes that a CDE value is made of, read by `of`.
fn cde_in<T>(
    line: &Row<'_>,
    name: &'static str,
    of: fn(&Value) -> Option<T>,
) -> Result<T, NotRead> {
    let bytes: Vec<u8> = column(line, name)?;
    let value = cde::decode(&bytes).ok();
    value.as_ref().and_then(of).ok_or(NotRead(name))
}

// ---- hard cases

fn of_an_attestation(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let rule: Option<i64> = column(line, "withdraws_admission_rule")?;
    let rule = rule.map(u8::try_from).transpose();
    let withdraws_admission_rule = rule.map_err(|_| NotRead("withdraws_admission_rule"))?;
    let (tier, scope): (String, String) = (column(line, "tier")?, column(line, "cohort_scope")?);
    if !attestation_tier::is_valid(&tier) {
        return Err(NotRead("tier"));
    }
    if !cohort_scope::is_valid(&scope) {
        return Err(NotRead("cohort_scope"));
    }
    let content: Vec<u8> = column(line, "original_content_hash")?;
    let row = Attestation {
        attestation_id: column(line, "attestation_id")?,
        attesting_key_id: column(line, "attesting_key_id")?,
        attested_key_id: column(line, "attested_key_id")?,
        attestation_type: column(line, "attestation_type")?,
        weight: column(line, "weight")?,
        asserted_at: instant(line, "asserted_at")?,
        expires_at: instant_or_none(line, "expires_at")?,
        attestation_envelope: json_in(line, "attestation_envelope")?,
        original_content_hash: hex::encode(content),
        scrub_signature_classical: column(line, "scrub_signature_classical")?,
        scrub_signature_pqc: column(line, "scrub_signature_pqc")?,
        scrub_key_id: column(line, "scrub_key_id")?,
        scrub_timestamp: instant(line, "scrub_timestamp")?,
        pqc_completed_at: instant_or_none(line, "pqc_completed_at")?,
        persist_row_hash: column(line, "persist_row_hash")?,
        subject_key_ids: json_in(line, "subject_key_ids")?,
        withdraws_admission_rule,
        cohort_scope: scope,
        tier,
        promoted_at: instant_or_none(line, "promoted_at")?,
        additional_scrubs: json_in(line, "additional_scrubs")?,
    };
    // Only the hard cases are kept (DOORS-2.md): the other rows of this table are of the time before statements, and nothing reads them, so nothing comes of them. One
    // whose parts do not name one event is moved: the list of hard cases passes it over, there and here
    let dimension = row.attestation_envelope.get("dimension");
    let dimension = dimension.and_then(|d| d.as_str());
    if row.attestation_type != attestation_type::SCORES
        || !dimension.is_some_and(is_hard_case_dimension)
    {
        return Ok(vec![]);
    }
    Ok(vec![Fact {
        space: ATTESTATIONS,
        key: row.attestation_id.clone().into_bytes(),
        value: kept(encode_row, &row, "attestation_envelope")?,
    }])
}

fn of_dial_hints(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let (node, recorded): (String, i64) = (column(line, "node")?, column(line, "recorded_at_ms")?);
    let hints: DialHints = json_in(line, "body")?;
    // the key and the time are in the body also: a line whose two disagree is damaged, and neither is the one to take
    if hints.node != node {
        return Err(NotRead("node"));
    }
    if hints.recorded_at_ms != recorded {
        return Err(NotRead("recorded_at_ms"));
    }
    Ok(vec![Fact {
        space: DIAL_HINTS,
        key: node_hash(&hints.node).to_vec(),
        value: kept(encode_row, &hints, "body")?,
    }])
}

// ---- denied identities

fn of_a_rule(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let identity: Vec<u8> = column(line, "identity_hash")?;
    validate_identity_hash_len(&identity).map_err(|_| NotRead("identity_hash"))?;
    let hits = i64::try_from(count(line, "hits")?).map_err(|_| NotRead("hits"))?;
    let rule = BlackholeRecord {
        identity_hash: identity.clone(),
        // none: a rule that does not end, until the operator removes it
        until: instant_or_none(line, "until")?,
        reason: column(line, "reason")?,
        added_at: instant(line, "added_at")?,
        hits,
        persist_row_hash: column(line, "persist_row_hash")?,
    };
    Ok(vec![Fact {
        space: BLACKHOLE,
        key: identity,
        value: kept(encode_row, &rule, "persist_row_hash")?,
    }])
}

// ---- an agent's records

fn of_a_note(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let row = id(line, "row_id")?;
    let agent: String = column(line, "agent")?;
    let store: Vec<u8> = column(line, "store")?;
    let store = StoreMark::of_value(&Value::Bytes(store)).ok_or(NotRead("store"))?;
    let origin: Option<Vec<u8>> = column(line, "origin")?;
    let origin = origin.map(|bytes| {
        let value = cde::decode(&bytes).ok();
        value.as_ref().and_then(Origin::of_value)
    });
    let note = Note {
        row: RowId(row),
        name_key: id(line, "name_key")?,
        name: column(line, "name")?,
        by: Writer {
            key: column(line, "signer")?,
            store,
        },
        seen: cde_in(line, "seen", Seen::of_value)?,
        origin: origin.map(|o| o.ok_or(NotRead("origin"))).transpose()?,
    };
    // "given to nobody yet" is a line without it: the key then has zeros where the set is
    let given: Option<Vec<u8>> = column(line, "granted_to")?;
    let given = given.map(<[u8; 32]>::try_from).transpose();
    let given = given.map_err(|_| NotRead("granted_to"))?;
    let mut noted = Noted::of(&agent, &note);
    noted.given = given.map(hex::encode);
    Ok(vec![
        Fact {
            space: AGENT_NOTES,
            key: row.to_vec(),
            value: kept(encode_note, &noted, "name")?,
        },
        Fact {
            space: AGENT_NOTES_NAMED,
            key: noted.named_key(&row).map_err(|_| NotRead("name_key"))?,
            value: vec![],
        },
        Fact {
            space: AGENT_NOTES_GIVEN,
            key: noted.given_key(&row).map_err(|_| NotRead("granted_to"))?,
            value: vec![],
        },
    ])
}

fn of_a_view(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let agent: String = column(line, "agent")?;
    let at = view_key(&agent, &id(line, "name_key")?);
    // the versions it was written from, 32 bytes each
    let rows: Vec<u8> = column(line, "shown")?;
    if !rows.len().is_multiple_of(32) {
        return Err(NotRead("shown"));
    }
    let version: i64 = column(line, "graph_version")?;
    let graph_version = i32::try_from(version).map_err(|_| NotRead("graph_version"))?;
    let shown = Shown {
        rows: hex::encode(rows),
        graph_version,
    };
    let mut facts = vec![Fact {
        space: AGENT_VIEWS,
        key: at.clone(),
        value: kept(encode_note, &shown, "shown")?,
    }];
    // another agent forgot the record: the key says it without the value
    if graph_version == View::FORGOTTEN_BESIDE {
        facts.push(Fact {
            space: AGENT_BESIDE,
            key: at,
            value: vec![],
        });
    }
    Ok(facts)
}

fn of_an_origin(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let agent: String = column(line, "agent")?;
    let origin = cde_in(line, "origin", Origin::of_value)?;
    let began = Began {
        origin: hex_of(&origin.value()),
        heard_us: column(line, "heard_us")?,
    };
    Ok(vec![Fact {
        space: AGENT_ORIGIN,
        key: agent_hash(&agent).to_vec(),
        value: kept(encode_note, &began, "origin")?,
    }])
}

fn of_a_feed(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let agent: String = column(line, "agent")?;
    let read_to = ReadTo {
        agent: agent.clone(),
        admitted_us: column(line, "admitted_us")?,
        statement: hex::encode(id(line, "statement_id")?),
    };
    Ok(vec![Fact {
        space: AGENT_FEED,
        key: agent_hash(&agent).to_vec(),
        value: kept(encode_note, &read_to, "statement_id")?,
    }])
}

// ---- the graph

/// The attributes, as the door writes them: the text that SQLite keeps is read as JSON and written again. There is no cap here, as in a bulk import: what
/// SQLite holds is held.
#[cfg(feature = "cirisgraph")]
fn attributes_in(line: &Row<'_>, name: &'static str) -> Result<String, NotRead> {
    let value: serde_json::Value = json_in(line, name)?;
    super::super::graph::attributes_text(&value, true).map_err(|_| NotRead(name))
}

/// A scope, in the spelling of the SQL's check.
#[cfg(feature = "cirisgraph")]
fn scope_in(line: &Row<'_>) -> Result<String, NotRead> {
    let text: String = column(line, "scope")?;
    let scope = crate::graph::types::GraphScope::from_sql_str(&text);
    Ok(scope.ok_or(NotRead("scope"))?.as_sql_str().to_owned())
}

/// A time, as the door writes it.
#[cfg(feature = "cirisgraph")]
fn time_in(line: &Row<'_>, name: &'static str) -> Result<String, NotRead> {
    Ok(super::super::graph::time_text(instant(line, name)?))
}

#[cfg(feature = "cirisgraph")]
fn of_a_node(line: &Row<'_>, given: &Given) -> Result<Vec<Fact>, NotRead> {
    let keyed = super::super::graph::Keyed(*given.master()?);
    let version: i64 = column(line, "version")?;
    let version = i32::try_from(version).map_err(|_| NotRead("version"))?;
    // the door refuses a node of a version below 1
    if version < 1 {
        return Err(NotRead("version"));
    }
    let node = super::super::graph::Node {
        id: column(line, "node_id")?,
        scope: scope_in(line)?,
        kind: column(line, "node_type")?,
        attributes: attributes_in(line, "attributes")?,
        version,
        by: column(line, "updated_by")?,
        updated: time_in(line, "updated_at")?,
        created: time_in(line, "created_at")?,
        signature: column(line, "signature")?,
        signer: column(line, "signing_key_id")?,
        verified: yes_or_no(line, "signature_verified")?,
    };
    Ok(vec![Fact {
        space: GRAPH_NODES,
        key: keyed.node(&node.scope, &node.id).to_vec(),
        value: kept(encode_note, &node, "node_id")?,
    }])
}

#[cfg(feature = "cirisgraph")]
fn of_an_edge(line: &Row<'_>, given: &Given) -> Result<Vec<Fact>, NotRead> {
    let keyed = super::super::graph::Keyed(*given.master()?);
    let weight: Option<f64> = column(line, "weight")?;
    let edge = super::super::graph::Edge {
        id: column(line, "edge_id")?,
        from: column(line, "source_node_id")?,
        to: column(line, "target_node_id")?,
        scope: scope_in(line)?,
        relationship: column(line, "relationship")?,
        // SQLite has no such number as NaN and keeps none, so the door writes none
        weight: weight.filter(|w| !w.is_nan()).map(f64::to_bits),
        attributes: attributes_in(line, "attributes")?,
        created: time_in(line, "created_at")?,
    };
    let mut facts: Vec<Fact> = keyed
        .ends(&edge)
        .into_iter()
        .map(|end| Fact {
            space: GRAPH_EDGES_AT,
            key: end,
            value: vec![],
        })
        .collect();
    facts.push(Fact {
        space: GRAPH_EDGES,
        key: keyed.edge(&edge.id).to_vec(),
        value: kept(encode_note, &edge, "edge_id")?,
    });
    Ok(facts)
}

#[cfg(test)]
pub(super) mod tests;
