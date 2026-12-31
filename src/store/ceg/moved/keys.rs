//! The tables of: the fold, keys and revocations, halts, answers to removal requests, peers and routes, two tables of the accord and of device lists (`super`; `design/ceg-store/step4/FACTS.md`).
//!
//! Each fact is built by the struct that the store's own door writes, and written by `json`, which is `serde_json::to_vec` as the doors' `encode` is. So there is one encoding.
//!
//! **Instants.** A time is read in the forms that SQLite's doors write, and kept in the spelling of the door that the fact belongs to (`text`, RFC 3339 with `+00:00`; for a receipt of a
//! roster proposal SQLite's own, at microseconds). A time after the year 9999 has a text that SQLite's reads cannot read back, and the new store reads it no better: it moves with its
//! text, so that both stores say the same of it (see [`read_time`]). One that is no time at all is an error.
//!
//! **Not written, because the new store has no place for it** (each is an error that names the column, never a skipped line):
//! - a key of an earlier edition (`federation_keys.edition` is not 2). Only the projection of a statement is kept here.
//! - a route with a signature (`transport_destinations`). The door for signed routes is "unsupported" in SQLite too.
use std::collections::BTreeSet;

use chrono::{DateTime, Datelike as _, Utc};
use rusqlite::Row;

use super::super::fold::{proposal_time, skip_key, Fold, Hold, Proposal};
use super::super::halt_record::{keys as halt_keys, Halt};
use super::super::keys::{hash, text, Key, Revoked, LAST_PLACE};
use super::super::rest::peers::{route_key, Peer, Route, LAST_NUMBER};
use super::super::spaces::{
    ACCORD_RESCAN, FOLD, HALTS, KEYS, PEERS, REMOVAL_ACKS, REVOCATIONS, ROSTER_PROPOSALS, ROUTES,
};
use crate::federation::edition2::accord_rescan::AccordRescan;
use crate::store::moving::facts::{
    column, count, id, id_in_hex, instant, instant_or_none, json, yes_or_no, Fact, Given, NotRead,
    Table, PLAIN,
};

pub(super) const TABLES: &[Table] = &[
    // The lines of the fold's reads are in the fact of their row. This table gives none of its own: it proves that each line has its row
    Table {
        name: "ceg_fold_reads",
        select: "SELECT r.*, row_number() OVER (PARTITION BY r.row_id ORDER BY r.read_key) - 1 AS nth, \
                 EXISTS (SELECT 1 FROM ceg_fold_state s WHERE s.row_id = r.row_id) AS has_a_row \
                 FROM ceg_fold_reads r ORDER BY r.row_id, r.read_key",
        // not `read_key`, which names a key or a family
        key: &["row_id", "nth"],
        facts: |line, _| {
            id(line, "row_id")?;
            column::<String>(line, "read_key")?;
            // a read of a row that has no line cannot be put anywhere, and nobody may drop it unseen
            if !yes_or_no(line, "has_a_row")? {
                return Err(NotRead("row_id"));
            }
            Ok(vec![])
        },
        ..PLAIN
    },
    Table {
        name: "ceg_fold_state",
        select: "SELECT s.*, (SELECT json_group_array(read_key) FROM \
                    (SELECT read_key FROM ceg_fold_reads r WHERE r.row_id = s.row_id ORDER BY read_key)) AS reads \
                 FROM ceg_fold_state s ORDER BY s.row_id",
        key: &["row_id"],
        facts: of_a_fold,
        ..PLAIN
    },
    Table {
        name: "federation_keys",
        select: "SELECT rowid AS at, * FROM federation_keys ORDER BY key_id",
        // not `key_id`: it can be a name that somebody gave
        key: &["at"],
        facts: of_a_key,
        ..PLAIN
    },
    // Once, behind all keys: the place that the next one is given after. It is the maximum of what SQLite's allocator reads
    // (`KEY_SERVE_POSITION_SQLITE`: the later of `admitted_at` and `mutated_at`), as text, as it does
    Table {
        name: "federation_keys",
        select: "SELECT MAX(MAX(admitted_at, COALESCE(mutated_at, admitted_at))) AS at FROM federation_keys HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: KEYS,
                key: LAST_PLACE.to_vec(),
                value: json(&said(line, "at")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "federation_revocations",
        // "place": how many of this subject came before it, in the order of arrival, so two with one instant keep theirs
        select: "SELECT rowid AS at, *, row_number() OVER (PARTITION BY revoked_key_sha256_ed25519_raw ORDER BY rowid) - 1 AS place \
                 FROM federation_revocations ORDER BY revocation_id",
        key: &["at"],
        facts: of_a_revocation,
        ..PLAIN
    },
    Table {
        name: "federation_revocations",
        select: "SELECT MAX(admitted_at) AS at FROM federation_revocations HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: REVOCATIONS,
                key: LAST_PLACE.to_vec(),
                value: json(&said(line, "at")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "accord_active_halt",
        select: "SELECT rowid AS at, * FROM accord_active_halt ORDER BY family_key_id",
        key: &["at"],
        facts: of_a_halt,
        ..PLAIN
    },
    Table {
        name: "local_removal_acks",
        select: "SELECT * FROM local_removal_acks ORDER BY request_id",
        key: &["request_id"],
        facts: |line, _| {
            Ok(vec![Fact {
                space: REMOVAL_ACKS,
                key: id(line, "request_id")?.to_vec(),
                value: json(&column::<i64>(line, "acked_at_ms")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "announced_peers",
        // "number": the order in which the notes were first written, which SQLite's rowid keeps: two of one time stay in it
        select: "SELECT rowid AS at, *, row_number() OVER (ORDER BY rowid) AS number FROM announced_peers ORDER BY rowid",
        key: &["at"],
        facts: of_a_peer,
        ..PLAIN
    },
    Table {
        name: "announced_peers",
        select: "SELECT count(*) AS last FROM announced_peers HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: PEERS,
                key: LAST_NUMBER.to_vec(),
                value: json(&count(line, "last")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "transport_destinations",
        select: "SELECT rowid AS at, *, row_number() OVER (ORDER BY rowid) AS number FROM transport_destinations ORDER BY rowid",
        key: &["at"],
        facts: of_a_route,
        ..PLAIN
    },
    Table {
        name: "transport_destinations",
        select: "SELECT MAX(admitted_at) AS at FROM transport_destinations HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: ROUTES,
                key: LAST_PLACE.to_vec(),
                value: json(&said(line, "at")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "transport_destinations",
        select: "SELECT count(*) AS last FROM transport_destinations HAVING count(*) > 0",
        key: &[],
        facts: |line, _| {
            Ok(vec![Fact {
                space: ROUTES,
                key: LAST_NUMBER.to_vec(),
                value: json(&count(line, "last")?),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "ceg_accord_rescan",
        // by the order that SQLite gives them in; the names of the feeds are the host's, so a line is named by its number
        select: "SELECT *, row_number() OVER (ORDER BY plane, peer) AS nth FROM ceg_accord_rescan ORDER BY plane, peer",
        key: &["nth"],
        facts: |line, _| {
            let skip = AccordRescan {
                plane: column(line, "plane")?,
                peer: column(line, "peer")?,
                from_position: column(line, "from_position")?,
                skipped_at_ms: column(line, "skipped_at_ms")?,
            };
            Ok(vec![Fact {
                space: ACCORD_RESCAN,
                key: skip_key(&skip.plane, &skip.peer).to_vec(),
                value: json(&skip),
            }])
        },
        ..PLAIN
    },
    Table {
        name: "ceg_roster_proposals",
        select: "SELECT rowid AS at, * FROM ceg_roster_proposals ORDER BY row_id",
        key: &["at"],
        facts: of_a_proposal,
        ..PLAIN
    },
];

/// Columns that no fact has: the table, the column, the reason.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[
    (
        "ceg_fold_reads",
        "read_key",
        "it goes into `reads` of the fact of its row, which the table `ceg_fold_state` gives",
    ),
    (
        "federation_keys",
        "algorithm",
        "always `hybrid` (a CHECK), and `Key::record` says it",
    ),
    (
        "federation_keys",
        "identity_ref",
        "the door writes `key_id` into it, and `Key::record` says it so",
    ),
    (
        "federation_keys",
        "registration_envelope",
        "the row is slim (V313): it names `record_row_id`, which the fact has, and `Key::record` makes the same text",
    ),
    (
        "federation_keys",
        "scrub_signature_classical",
        "empty in a slim row (V313): the statement of the record has the signature",
    ),
    (
        "federation_keys",
        "scrub_signature_pqc",
        "the door never writes it; `Key::record` gives none",
    ),
    (
        "federation_keys",
        "pqc_completed_at",
        "the door writes `scrub_timestamp` into it, and `Key::record` says it so",
    ),
    (
        "federation_keys",
        "consent_role",
        "`unregistered` in an edition-2 row, which reads as none; the new store has no door for another",
    ),
    (
        "federation_keys",
        "trust_type",
        "a default of the table: the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_keys",
        "trust_relationship",
        "a default of the table: the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_keys",
        "trust_domains",
        "the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_keys",
        "trusted_at",
        "a default of the table (the time of its first write): the edition-2 door never sets it",
    ),
    (
        "federation_keys",
        "trusted_by",
        "the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_keys",
        "expires_at",
        "the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_keys",
        "roles",
        "the edition-2 door never sets it, and `Key::record` gives no roles",
    ),
    (
        "federation_keys",
        "additional_scrubs",
        "`[]` in an edition-2 row, and `Key::record` gives none",
    ),
    (
        "federation_keys",
        "attestation_id",
        "the edition-2 door never sets it, and the new store has no place for it",
    ),
    (
        "federation_revocations",
        "scrub_signature_pqc",
        "the door never writes it; `Revoked::revocation` gives none",
    ),
    (
        "federation_revocations",
        "pqc_completed_at",
        "the door never writes it; `Revoked::revocation` gives none",
    ),
    (
        "federation_revocations",
        "observed_region",
        "`us` for every row (the table's default; the door never sets it), and `Revoked::revocation` says it",
    ),
    (
        "federation_revocations",
        "attestation_id",
        "the edition-2 door never sets it, and the new store has no place for it",
    ),
];

/// A time in a form that SQLite's doors write. And one after the year 9999, which they write too (`to_rfc3339` gives `+10000-01-01T00:00:00+00:00`) and
/// `parse_sqlite_instant` does not read: its year is read apart, and the rest as of the year 0.
fn read_time(text: &str) -> Option<DateTime<Utc>> {
    if let Some(t) = crate::store::sqlite::parse_sqlite_instant(text) {
        return Some(t);
    }
    let rest = text.strip_prefix('+')?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits < 5 {
        return None;
    }
    let (year, tail) = rest.split_at(digits);
    let year: i32 = year.parse().ok()?;
    crate::store::sqlite::parse_sqlite_instant(&format!("0000{tail}"))?.with_year(year)
}

/// A column that is a time, or `NULL`. One that is neither is an error.
fn when(line: &Row<'_>, name: &'static str) -> Result<Option<DateTime<Utc>>, NotRead> {
    let said: Option<String> = column(line, name)?;
    said.map(|t| read_time(&t).ok_or(NotRead(name))).transpose()
}

/// A time, as the door that keeps it spells it.
fn said(line: &Row<'_>, name: &'static str) -> Result<String, NotRead> {
    Ok(text(when(line, name)?.ok_or(NotRead(name))?))
}

fn said_or_none(line: &Row<'_>, name: &'static str) -> Result<Option<String>, NotRead> {
    Ok(when(line, name)?.map(text))
}

/// A text that is JSON, as a value. One that is not is an error.
fn json_of(line: &Row<'_>, name: &'static str) -> Result<serde_json::Value, NotRead> {
    let said: String = column(line, name)?;
    serde_json::from_str(&said).map_err(|_| NotRead(name))
}

/// What SQLite keeps in `ceg_fold_state` and `ceg_fold_reads`, as one fact. A line that is held has a reason, a detail and a time, or none of the three.
fn of_a_fold(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let row = id(line, "row_id")?;
    let held = match (
        column::<Option<String>>(line, "reason")?,
        column::<Option<String>>(line, "detail")?,
        column::<Option<i64>>(line, "since_us")?,
    ) {
        (None, None, None) => None,
        (Some(reason), Some(detail), Some(since_us)) => Some(Hold {
            reason,
            detail,
            since_us,
        }),
        (Some(_), None, _) | (None, Some(_), _) => return Err(NotRead("detail")),
        _ => return Err(NotRead("since_us")),
    };
    let reads: String = column(line, "reads")?;
    let reads: Vec<String> = serde_json::from_str(&reads).map_err(|_| NotRead("reads"))?;
    let fold = Fold {
        family: column(line, "family")?,
        tier: column(line, "tier")?,
        replicated: yes_or_no(line, "replicated")?,
        plane: column(line, "plane")?,
        slot: column(line, "slot")?,
        held,
        reads: reads.into_iter().collect::<BTreeSet<_>>(),
    };
    Ok(vec![Fact {
        space: FOLD,
        key: row.to_vec(),
        value: json(&fold),
    }])
}

fn of_a_key(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    // only the projection of a statement is kept here: no place for a key of an earlier edition
    if column::<i64>(line, "edition")? != 2 {
        return Err(NotRead("edition"));
    }
    let key_id: String = column(line, "key_id")?;
    let ml_dsa_65: Option<String> = column(line, "pubkey_ml_dsa_65_base64")?;
    // no evidence is JSON `null` in a door's row; a line with none at all says the same
    let evidence: Option<String> = column(line, "attestation_evidence")?;
    let evidence = match evidence {
        None => serde_json::Value::Null,
        Some(_) => json_of(line, "attestation_evidence")?,
    };
    let key = Key {
        key_id: key_id.clone(),
        ed25519: column(line, "pubkey_ed25519_base64")?,
        ml_dsa_65: ml_dsa_65.ok_or(NotRead("pubkey_ml_dsa_65_base64"))?,
        identity_type: column(line, "identity_type")?,
        valid_from: said(line, "valid_from")?,
        valid_until: said_or_none(line, "valid_until")?,
        content_hash: hex::encode(column::<Vec<u8>>(line, "original_content_hash")?),
        signer: column(line, "scrub_key_id")?,
        signed_at: said(line, "scrub_timestamp")?,
        row_hash: column(line, "persist_row_hash")?,
        evidence,
        record_row: hex::encode(id(line, "record_row_id")?),
        kid: hex::encode(id(line, "kid")?),
        admitted_at: said(line, "admitted_at")?,
        mutated_at: said_or_none(line, "mutated_at")?,
    };
    Ok(vec![Fact {
        space: KEYS,
        key: hash(&key_id).to_vec(),
        value: json(&key),
    }])
}

/// Two facts, as the door writes them: the revocation under its subject, and under its own hash alone the subject, so that an id counts once.
fn of_a_revocation(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let id: String = column(line, "revocation_id")?;
    let subject = id_in_hex(line, "revoked_key_sha256_ed25519_raw")?;
    let revoked_key: Option<String> = column(line, "revoked_key_id")?;
    let revoked = Revoked {
        id: id.clone(),
        key_id: revoked_key.ok_or(NotRead("revoked_key_id"))?,
        by: column(line, "revoking_key_id")?,
        reason: column(line, "reason")?,
        revoked_at: said(line, "revoked_at")?,
        effective_at: said(line, "effective_at")?,
        revoked_after: said_or_none(line, "revoked_after")?,
        envelope: json_of(line, "revocation_envelope")?,
        content_hash: hex::encode(column::<Vec<u8>>(line, "original_content_hash")?),
        signature: column(line, "scrub_signature_classical")?,
        signer: column(line, "scrub_key_id")?,
        signed_at: said(line, "scrub_timestamp")?,
        row_hash: column(line, "persist_row_hash")?,
        subject: hex::encode(subject),
        place: count(line, "place")?,
        admitted_at: said(line, "admitted_at")?,
    };
    let own = hash(&id);
    Ok(vec![
        Fact {
            space: REVOCATIONS,
            key: [&subject[..], &own].concat(),
            value: json(&revoked),
        },
        Fact {
            space: REVOCATIONS,
            key: own.to_vec(),
            value: subject.to_vec(),
        },
    ])
}

/// The record of the halts, in both copies, with the latch as SQLite has it. A line with no halt's id and a latch is the latch alone, and moves like any other: with it
/// a halt that lapsed would stand again.
///
/// `set_at` is carried over, so this is not `set_active_halt`, which takes the time of the call. The number that says which copy is newer is the same at every run:
/// not the clock but the microseconds of `set_at`, or 0 where that is no time.
fn of_a_halt(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let set_at: String = column(line, "set_at")?;
    let latch: Option<String> = column(line, "latch_json")?;
    // the text as it is: in the form of any release, and not written anew
    if latch
        .as_deref()
        .is_some_and(|l| serde_json::from_str::<serde::de::IgnoredAny>(l).is_err())
    {
        return Err(NotRead("latch_json"));
    }
    let halt = Halt {
        accord: column(line, "family_key_id")?,
        halt: column(line, "active_halt_id")?,
        written: read_time(&set_at).map_or(0, |t| t.timestamp_micros()),
        set_at,
        latch,
    };
    let value = json(&halt);
    Ok(halt_keys(&halt.accord)
        .into_iter()
        .map(|key| Fact {
            space: HALTS,
            key,
            value: value.clone(),
        })
        .collect())
}

fn of_a_peer(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let key_id: String = column(line, "key_id")?;
    let peer = Peer {
        key_id: key_id.clone(),
        ed25519: column(line, "pubkey_ed25519_base64")?,
        ml_dsa_65: column(line, "pubkey_ml_dsa_65_base64")?,
        claimed_type: column(line, "claimed_identity_type")?,
        first_seen: said(line, "first_seen_at")?,
        last_seen: said(line, "last_seen_at")?,
        announced: column(line, "announce_count")?,
        number: count(line, "number")?,
    };
    Ok(vec![Fact {
        space: PEERS,
        key: hash(&key_id).to_vec(),
        value: json(&peer),
    }])
}

/// A route without a signature, retired or not. A signed one has no place here, and is an error that names the column that makes it so.
fn of_a_route(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    for signed in ["signature", "signed_envelope", "attesting_key_id"] {
        if column::<Option<String>>(line, signed)?.is_some() {
            return Err(NotRead(signed));
        }
    }
    let (key_id, kind): (String, String) = (
        column(line, "occurrence_key_id")?,
        column(line, "transport_kind")?,
    );
    let token: String = column(line, "binding_provenance")?;
    let provenance = crate::federation::transport_admit::stored_binding_provenance(Some(&token))
        .map_err(|_| NotRead("binding_provenance"))?;
    let epoch: i64 = column(line, "epoch")?;
    if epoch < 0 {
        return Err(NotRead("epoch"));
    }
    let route = Route {
        key_id: key_id.clone(),
        kind: kind.clone(),
        destination: column(line, "destination")?,
        asserted_at: said(line, "asserted_at")?,
        last_seen: said_or_none(line, "last_seen_at")?,
        ed25519: column(line, "transport_ed25519_pubkey_base64")?,
        x25519: column(line, "transport_x25519_pubkey_base64")?,
        provenance: provenance.as_str().to_owned(),
        epoch,
        retired_at: said_or_none(line, "retired_at")?,
        admitted_at: said(line, "admitted_at")?,
        number: count(line, "number")?,
    };
    Ok(vec![Fact {
        space: ROUTES,
        key: route_key(&key_id, &kind),
        value: json(&route),
    }])
}

/// A receipt of a proposal to change a roster. The instants are written as `first_held_instant_text` does, for the new store reads them as RFC 3339.
fn of_a_proposal(line: &Row<'_>, _: &Given) -> Result<Vec<Fact>, NotRead> {
    let row = id_in_hex(line, "row_id")?;
    let (settled_at, outcome): (Option<DateTime<Utc>>, Option<String>) = (
        instant_or_none(line, "settled_at")?,
        column(line, "outcome")?,
    );
    // settled with an outcome, or neither (a CHECK of the table)
    if settled_at.is_some() != outcome.is_some() {
        return Err(NotRead("outcome"));
    }
    let proposal = Proposal {
        identity_key_id: column(line, "identity_key_id")?,
        received_at: proposal_time(instant(line, "received_at")?),
        settled_at: settled_at.map(proposal_time),
        outcome,
    };
    Ok(vec![Fact {
        space: ROSTER_PROPOSALS,
        key: row.to_vec(),
        value: json(&proposal),
    }])
}

#[cfg(test)]
pub(super) mod tests;
