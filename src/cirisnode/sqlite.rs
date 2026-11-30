// Multi-tuple SELECT projections inside query_row closures lint under
// clippy's `type_complexity`; the tuples bind locally, so a type alias would
// be invasive for no readability gain (same call as src/secrets/sqlite.rs).
#![allow(clippy::type_complexity)]

//! SQLite impl of [`NodeCoreService`] (v0.9.4, CIRISPersist#40; narrowed in
//! v60.0.0, CIRISPersist#988 item 1).
//!
//! What the cirisnode track still stores itself: the credits / expertise
//! ledger reads (the ledgers are projections of this node's rows, written by
//! the attestation plane's executor), the promotion records and the
//! delivery attestations. Every cirisnode CLASS is a row (`super::rows`).
//!
//! Dialect notes: `TIMESTAMPTZ` is `TEXT` (RFC 3339), `UUID[]` (promotion
//! `target_ids`) a JSON array in `TEXT`, `BOOLEAN` an `INTEGER 0/1`.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use super::federation_announcement::{DeliveryAttestation, TransportMedium};
use super::service::{LegacyLedgerRow, NodeCoreService};
use super::types::{
    CreditsLedgerEntry, CreditsUpdate, ExpertiseLedgerEntry, ExpertiseUpdate, PromotionAttestation,
    RoutableContributor, TargetRowKind, VoteWeight,
};
use super::Error;

// ─── helpers ────────────────────────────────────────────────────────

fn target_kind_str(k: TargetRowKind) -> &'static str {
    match k {
        TargetRowKind::Contribution => "contribution",
        TargetRowKind::Vote => "vote",
        TargetRowKind::ModerationEvent => "moderation_event",
        TargetRowKind::SlashingAttestation => "slashing_attestation",
        TargetRowKind::ReconsiderationAttestation => "reconsideration_attestation",
    }
}

/// Parse a UUID string (the promotion record's own id is a UUID).
fn parse_id(s: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(s)
        .map_err(|e| Error::InvalidArgument(format!("id parse: {e} (id={s}) — expected UUID")))
}

/// Translate a rusqlite::Error: a constraint violation is `Conflict`, a type
/// mismatch `InvalidArgument`, everything else `Backend`.
fn map_sqlite_error(e: rusqlite::Error, op: &str) -> Error {
    use rusqlite::ErrorCode;
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        match err.code {
            ErrorCode::ConstraintViolation => return Error::Conflict(format!("{op}: {e}")),
            ErrorCode::TypeMismatch => return Error::InvalidArgument(format!("{op}: {e}")),
            _ => {}
        }
    }
    Error::Backend(format!("{op}: {e}"))
}

/// Parse a TEXT timestamp: RFC 3339 (the projection's form) or SQLite's
/// space-separated default text (a pre-V203 ledger row).
fn parse_datetime(s: &str) -> Result<DateTime<Utc>, Error> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| Error::Backend(format!("datetime parse: {e} (raw={s})")))
}

/// Format a UTC DateTime as RFC 3339 with microsecond precision.
fn fmt_datetime(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

// ─── backend ────────────────────────────────────────────────────────

/// SQLite-backed [`NodeCoreService`]. Wraps the `Arc<Mutex<Connection>>`
/// shared with [`crate::store::sqlite::SqliteBackend`], whose directory view
/// over the same connection answers the row reads.
pub struct SqliteNodeCoreBackend {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteNodeCoreBackend {
    /// Construct from a shared connection handle (typically
    /// `SqliteBackend::conn_handle()`).
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    fn directory(&self) -> crate::store::sqlite::SqliteBackend {
        crate::store::sqlite::SqliteBackend::from_conn_handle(self.conn.clone())
    }
}

impl NodeCoreService for SqliteNodeCoreBackend {
    async fn routable_contributors(
        &self,
        domain: &str,
        language: &str,
    ) -> Result<Vec<RoutableContributor>, Error> {
        let guard = self.conn.lock();
        let mut stmt = guard
            .prepare(
                "SELECT contributor_id, expertise FROM cirisnode_expertise_ledger \
                 WHERE domain = ?1 AND language = ?2 AND is_active = 1",
            )
            .map_err(|e| map_sqlite_error(e, "routable_contributors prepare"))?;
        let rows = stmt
            .query_map(params![domain, language], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_error(e, "routable_contributors query"))?;
        let rows: Vec<(String, String)> = rows
            .collect::<Result<_, _>>()
            .map_err(|e| map_sqlite_error(e, "routable_contributors collect"))?;
        // v62.0.0 (P1-fix8) — `TEXT` cannot order a decimal: the above-zero
        // filter and the ranking are the exact rule both backends share.
        super::service::rank_routable(rows)
    }

    async fn read_vote_weight(
        &self,
        contributor_id: &str,
        domain: &str,
        language: &str,
        subject: &str,
    ) -> Result<Option<VoteWeight>, Error> {
        let (credits, expertise_row) = {
            let guard = self.conn.lock();
            let credits: Option<String> = guard
                .query_row(
                    "SELECT balance FROM cirisnode_credits_ledger \
                     WHERE contributor_id = ?1 AND domain = ?2 \
                       AND language = ?3 AND subject = ?4",
                    params![contributor_id, domain, language, subject],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "read_vote_weight credits"))?;
            let expertise_row: Option<(String, bool)> = guard
                .query_row(
                    "SELECT expertise, is_active FROM cirisnode_expertise_ledger \
                     WHERE contributor_id = ?1 AND domain = ?2 AND language = ?3",
                    params![contributor_id, domain, language],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "read_vote_weight expertise"))?;
            (credits, expertise_row)
        };
        // v62.0.0 (P1-fix8) — SCHEMA.md §5.2, exactly (the shared rule).
        super::service::vote_weight_of(
            (contributor_id, domain, language, subject),
            credits,
            expertise_row,
        )
    }

    async fn get_credits_ledger(
        &self,
        contributor_id: &str,
        domain: &str,
        language: &str,
        subject: &str,
    ) -> Result<Option<CreditsLedgerEntry>, Error> {
        let raw = {
            let guard = self.conn.lock();
            guard
                .query_row(
                    "SELECT contributor_id, domain, language, subject, balance, \
                            last_update_contribution, last_updated_at, created_at, attestation_id \
                     FROM cirisnode_credits_ledger \
                     WHERE contributor_id = ?1 AND domain = ?2 \
                       AND language = ?3 AND subject = ?4",
                    params![contributor_id, domain, language, subject],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, Option<String>>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "get_credits_ledger"))?
        };
        raw.map(|(c, d, l, s, balance, src, upd, created, id)| {
            Ok(CreditsLedgerEntry {
                contributor_id: c,
                domain: d,
                language: l,
                subject: s,
                // v62.0.0 (P1-fix8) — the exact decimal, canonical text.
                balance: super::service::stored_decimal("balance", &balance)?.canonical(),
                last_update_contribution: src,
                last_updated_at: parse_datetime(&upd)?,
                created_at: parse_datetime(&created)?,
                attestation_id: id,
            })
        })
        .transpose()
    }

    async fn get_expertise_ledger(
        &self,
        contributor_id: &str,
        domain: &str,
        language: &str,
    ) -> Result<Option<ExpertiseLedgerEntry>, Error> {
        let raw = {
            let guard = self.conn.lock();
            guard
                .query_row(
                    "SELECT contributor_id, domain, language, expertise, is_active, \
                            last_updated_at, last_update_contribution, created_at, attestation_id \
                     FROM cirisnode_expertise_ledger \
                     WHERE contributor_id = ?1 AND domain = ?2 AND language = ?3",
                    params![contributor_id, domain, language],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, bool>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, Option<String>>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, Option<String>>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "get_expertise_ledger"))?
        };
        raw.map(|(c, d, l, expertise, is_active, upd, src, created, id)| {
            Ok(ExpertiseLedgerEntry {
                contributor_id: c,
                domain: d,
                language: l,
                expertise: super::service::stored_decimal("expertise", &expertise)?.canonical(),
                is_active,
                last_updated_at: parse_datetime(&upd)?,
                last_update_contribution: src,
                created_at: parse_datetime(&created)?,
                attestation_id: id,
            })
        })
        .transpose()
    }

    async fn legacy_ledger_rows(&self) -> Result<Vec<LegacyLedgerRow>, Error> {
        let guard = self.conn.lock();
        let mut out = Vec::new();
        let mut stmt = guard
            .prepare(
                "SELECT contributor_id, domain, language, subject, balance, \
                        COALESCE(last_update_contribution, '') \
                 FROM cirisnode_credits_ledger WHERE attestation_id IS NULL \
                 ORDER BY contributor_id, domain, language, subject",
            )
            .map_err(|e| map_sqlite_error(e, "legacy credits prepare"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LegacyLedgerRow::Credits(CreditsUpdate {
                    contributor_id: r.get(0)?,
                    domain: r.get(1)?,
                    language: r.get(2)?,
                    subject: r.get(3)?,
                    new_balance: r.get(4)?,
                    source_contribution: r.get(5)?,
                }))
            })
            .map_err(|e| map_sqlite_error(e, "legacy credits"))?;
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_error(e, "legacy credits row"))?);
        }
        let mut stmt = guard
            .prepare(
                "SELECT contributor_id, domain, language, expertise, is_active, \
                        COALESCE(last_update_contribution, '') \
                 FROM cirisnode_expertise_ledger WHERE attestation_id IS NULL \
                 ORDER BY contributor_id, domain, language",
            )
            .map_err(|e| map_sqlite_error(e, "legacy expertise prepare"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LegacyLedgerRow::Expertise(ExpertiseUpdate {
                    contributor_id: r.get(0)?,
                    domain: r.get(1)?,
                    language: r.get(2)?,
                    new_expertise: r.get(3)?,
                    new_active_tier: r.get(4)?,
                    source_contribution: r.get(5)?,
                }))
            })
            .map_err(|e| map_sqlite_error(e, "legacy expertise"))?;
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_error(e, "legacy expertise row"))?);
        }
        Ok(out)
    }

    // ── Federation delivery attestations (v2.1, CIRISPersist#101) ──

    async fn list_delivery_attestations(
        &self,
        announcement_id: &str,
    ) -> Result<Vec<DeliveryAttestation>, Error> {
        let rows = {
            let guard = self.conn.lock();
            let mut stmt = guard
                .prepare(
                    "SELECT announcement_id, announcement_canonical_hash, peer_key_id, \
                            received_at, transport_id, signature_composite \
                     FROM cirisnode_federation_delivery_attestations \
                     WHERE announcement_id = ?1 \
                     ORDER BY received_at DESC",
                )
                .map_err(|e| map_sqlite_error(e, "list_delivery_attestations prepare"))?;
            let rows = stmt
                .query_map([announcement_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                })
                .map_err(|e| map_sqlite_error(e, "list_delivery_attestations query"))?;
            let out: Result<Vec<_>, _> = rows.collect();
            out.map_err(|e| map_sqlite_error(e, "list_delivery_attestations collect"))?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (id, hash, peer, received_at, transport, sig) in rows {
            let canonical_hash: [u8; 32] = <[u8; 32]>::try_from(hash.as_slice())
                .map_err(|_| Error::Backend("stored canonical_hash not 32 bytes".to_string()))?;
            let transport_id = TransportMedium::from_wire_str(&transport).ok_or_else(|| {
                Error::Backend(format!("unknown transport_id from DB: {transport}"))
            })?;
            out.push(DeliveryAttestation {
                announcement_id: id,
                announcement_canonical_hash_base64:
                    super::federation_announcement::encode_canonical_hash_base64(&canonical_hash),
                peer_key_id: peer,
                received_at: parse_datetime(&received_at)?,
                transport_id,
                signature_composite_base64: super::federation_announcement::encode_signature_base64(
                    &sig,
                ),
            });
        }
        Ok(out)
    }

    async fn count_delivery_attestations(&self, announcement_id: &str) -> Result<u64, Error> {
        let guard = self.conn.lock();
        let n: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM cirisnode_federation_delivery_attestations \
                 WHERE announcement_id = ?1",
                [announcement_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| map_sqlite_error(e, "count_delivery_attestations"))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}
