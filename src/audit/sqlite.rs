//! SQLite impl of [`AuditService`] (v0.8.5, CIRISPersist#38).
//!
//! Mirrors v0.8.1 Postgres impl with SQLite-dialect translations:
//! BYTEA → BLOB for the 32-byte sha256 hashes, JSONB → TEXT JSON
//! for the payload, TIMESTAMPTZ → RFC 3339 TEXT for timestamps.
//! Hash-chain semantics (AV-49/AV-50/AV-51) are unchanged.
//!
//! # Per-tenant tail-lock under SQLite
//!
//! Postgres uses `SELECT … FOR UPDATE` on the tail row. SQLite has
//! no per-row exclusive lock — concurrent writers serialize at the
//! DATABASE level via `BEGIN IMMEDIATE` (acquires the RESERVED
//! lock immediately, preventing any other writer until commit).
//! Slightly coarser-grained than per-tenant, but with the
//! `PRAGMA busy_timeout = 30000` set in `SqliteBackend` connection
//! init, concurrent writers wait up to 30s rather than failing
//! fast — sufficient for the audit-log write workload.
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.

use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension};

use super::service::AuditService;
use super::types::{
    AuditCursor, AuditEntry, AuditEventRef, AuditFilter, AuditListPage, ChainBreakReason,
    ChainVerification, ChainVerifyOutcome, CorrelationQuery, CORRELATION_QUERY_MAX_LIMIT,
};
use super::verify::{compute_entry_hash, stored_entry_instant_ms, verify_entry_signature};
use super::{Error, GENESIS_PREV_HASH};
use crate::federation::edition2::composite_verify::now_ms;
use crate::ClaimResult;

/// SQLite-backed [`AuditService`] impl. Wraps an
/// `Arc<Mutex<Connection>>` shared with
/// [`crate::store::sqlite::SqliteBackend`] so the audit-log writes
/// ride the same WAL + PRAGMA settings as the trace-ingest path.
pub struct SqliteAuditBackend {
    conn: Arc<Mutex<Connection>>,
    /// Optional local signer for the v1.5.0 Merkle transparency
    /// hook. Mirror of `PostgresBackend.merkle_signer`. When
    /// configured, every committed audit entry is appended to the
    /// tenant's `TransparencyLog<AuditLeaf>` and an STH is signed +
    /// stored. When `None`, the Merkle hook is a no-op. Wired by the
    /// Engine layer at construction (Phase G/H).
    merkle_signer: std::sync::RwLock<Option<Arc<crate::signing::LocalSigner>>>,
}

impl SqliteAuditBackend {
    /// Construct from a shared connection handle (typically
    /// `SqliteBackend::conn_handle()`). Merkle hook starts disabled
    /// — call [`Self::set_merkle_signer`] to opt in.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            merkle_signer: std::sync::RwLock::new(None),
        }
    }

    /// Install the Merkle-hook signer for v1.5.0 audit-service
    /// transparency. Engine layer wires this in at construction with
    /// `Arc::clone(&self.local_signer)`. Passing `None` disables
    /// the hook (no-op path). Idempotent.
    pub fn set_merkle_signer(&self, signer: Option<Arc<crate::signing::LocalSigner>>) {
        let mut guard = self
            .merkle_signer
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *guard = signer;
    }

    /// Snapshot the currently-installed Merkle signer (Phase C
    /// ingest path uses this to gate the hook).
    pub fn merkle_signer(&self) -> Option<Arc<crate::signing::LocalSigner>> {
        let guard = self.merkle_signer.read().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }

    /// Shared connection handle — exposed so the Phase C Merkle hook
    /// can build a tenant-scoped [`crate::audit::merkle_store::SqliteMerkleStore`]
    /// from `&self`.
    pub(crate) fn conn_handle(&self) -> Arc<Mutex<Connection>> {
        self.conn.clone()
    }

    /// v62.0.0 (F0-cp8) — the directory an entry's signer's `key:record` is
    /// read from: a view over the same connection (no pragmas, no readers),
    /// as `cirisnode::sqlite` builds one. Never built while the connection is
    /// locked.
    fn directory(&self) -> crate::store::sqlite::SqliteBackend {
        crate::store::sqlite::SqliteBackend::from_conn_handle(self.conn.clone())
    }
}

/// v1.5.0 Phase C — Merkle transparency hook for the SQLite audit
/// path. Parity with the PG `merkle_hook_pg` in `audit::postgres`:
/// chain commit FIRST, Merkle hook SECOND (option (b) from the
/// Phase C plan). See `merkle_hook_pg` rustdoc for the full
/// atomicity rationale.
async fn merkle_hook_sqlite(
    backend: &SqliteAuditBackend,
    entry: &super::types::AuditEntry,
    chain_event_id: i64,
) -> Result<(), Error> {
    use super::merkle_leaf::AuditLeaf;
    use super::merkle_store::{log_id_for_tenant, SqliteMerkleStore};
    use ciris_verify_core::transparency::{SignedTreeHead, TransparencyLog, TransparencyStore};
    use std::sync::Arc as StdArc;

    let Some(signer) = backend.merkle_signer() else {
        // No signer → no-op. CIRIS-RED / unconfigured-deployment shape.
        return Ok(());
    };

    let conn = backend.conn_handle();
    let tenant_id = entry.tenant_id.clone();
    let leaf = AuditLeaf::with_chain_event_id(entry.clone(), chain_event_id);
    let log_id = log_id_for_tenant(&tenant_id);

    let store: StdArc<dyn TransparencyStore<AuditLeaf>> =
        StdArc::new(SqliteMerkleStore::new(conn, tenant_id));
    let log = TransparencyLog::<AuditLeaf>::for_log(log_id.clone(), store.clone());

    // 1. Append + compute tree_size + merkle_root through the blocking
    //    dispatcher: the store is synchronous rusqlite (v62, P8), so this
    //    is the blocking pool natively and inline on a single-thread host.
    let log_for_block = log;
    let leaf_for_block = leaf;
    let head_jh = crate::host::rt::try_dispatch_blocking(
        move || -> Result<(u64, [u8; 32]), ciris_verify_core::transparency::TransparencyError> {
            let _idx = log_for_block.append(leaf_for_block)?;
            let ts = log_for_block.tree_size()?;
            let root = log_for_block.merkle_root()?;
            Ok((ts, root))
        },
    );
    let (tree_size, root_hash) = head_jh
        .await
        .map_err(|e| Error::Merkle(format!("append join: {e}")))?
        .map_err(|e| Error::Merkle(format!("append: {e}")))?;

    // 2. Sign the STH: the composite (v62.0.0, CC 2.6.1.7), the only form
    //    a v62 node writes.
    // v62.0.0 (PIN-fix2) — the head's instant crosses into Verify here.
    let timestamp = crate::verify::utc::to_verify(crate::host::clock::now())
        .map_err(|e| Error::Merkle(format!("sth timestamp: {e}")))?;
    let signing_bytes = SignedTreeHead::signing_bytes(&log_id, tree_size, &root_hash, timestamp);
    let signature = super::sth_form::sign_sth(&signer, &signing_bytes)
        .await
        .map_err(|e| Error::Merkle(format!("sign_sth: {e}")))?;

    let sth = SignedTreeHead {
        log_id,
        tree_size,
        root_hash,
        timestamp,
        signature,
        witness_signatures: Vec::new(),
    };

    // 3. Persist the STH (synchronous store → the blocking dispatcher).
    let store_for_store = store;
    let sth_for_store = sth;
    let store_jh = crate::host::rt::try_dispatch_blocking(
        move || -> Result<(), ciris_verify_core::transparency::TransparencyError> {
            store_for_store.store_sth(&sth_for_store)
        },
    );
    store_jh
        .await
        .map_err(|e| Error::Merkle(format!("store_sth join: {e}")))?
        .map_err(|e| Error::Merkle(format!("store_sth: {e}")))?;

    Ok(())
}

fn map_sqlite_error(e: rusqlite::Error, op: &str) -> Error {
    use rusqlite::ErrorCode;
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        if let ErrorCode::ConstraintViolation = err.code {
            return Error::Conflict(format!("{op}: {e}"));
        }
    }
    Error::Backend(format!("{op}: {e}"))
}

fn parse_datetime(s: &str) -> Result<chrono::DateTime<chrono::Utc>, Error> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    chrono::DateTime::parse_from_rfc3339(&normalized)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .map_err(|e| Error::Backend(format!("datetime parse: {e} (raw={s})")))
}

fn fmt_datetime(dt: chrono::DateTime<chrono::Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn decode_entry_row(row: &rusqlite::Row<'_>) -> Result<AuditEntry, Error> {
    let payload_str: String = row
        .get("payload")
        .map_err(|e| Error::Backend(format!("decode payload: {e}")))?;
    let payload = serde_json::from_str(&payload_str)
        .map_err(|e| Error::Backend(format!("payload JSON decode: {e}")))?;
    let recorded_at_str: String = row
        .get("recorded_at")
        .map_err(|e| Error::Backend(format!("decode recorded_at: {e}")))?;
    Ok(AuditEntry {
        entry_id: row
            .get("entry_id")
            .map_err(|e| Error::Backend(format!("decode entry_id: {e}")))?,
        sequence_number: row
            .get("sequence_number")
            .map_err(|e| Error::Backend(format!("decode seq: {e}")))?,
        tenant_id: row
            .get("tenant_id")
            .map_err(|e| Error::Backend(format!("decode tenant_id: {e}")))?,
        actor_id: row
            .get("actor_id")
            .map_err(|e| Error::Backend(format!("decode actor_id: {e}")))?,
        action_type: row
            .get("action_type")
            .map_err(|e| Error::Backend(format!("decode action_type: {e}")))?,
        subject_kind: row
            .get("subject_kind")
            .map_err(|e| Error::Backend(format!("decode subject_kind: {e}")))?,
        subject_id: row
            .get("subject_id")
            .map_err(|e| Error::Backend(format!("decode subject_id: {e}")))?,
        payload,
        prev_hash: row
            .get("prev_hash")
            .map_err(|e| Error::Backend(format!("decode prev_hash: {e}")))?,
        entry_hash: row
            .get("entry_hash")
            .map_err(|e| Error::Backend(format!("decode entry_hash: {e}")))?,
        recorded_at: parse_datetime(&recorded_at_str)?,
        signature: row
            .get("signature")
            .map_err(|e| Error::Backend(format!("decode signature: {e}")))?,
    })
}

impl AuditService for SqliteAuditBackend {
    async fn record_entry(&self, entry: AuditEntry) -> Result<(), Error> {
        if entry.sequence_number < 1 {
            return Err(Error::InvalidArgument(
                "sequence_number must be >= 1".into(),
            ));
        }
        if entry.tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        if entry.prev_hash.len() != 32 {
            return Err(Error::InvalidArgument(format!(
                "prev_hash must be 32 bytes, got {}",
                entry.prev_hash.len()
            )));
        }
        if entry.entry_hash.len() != 32 {
            return Err(Error::InvalidArgument(format!(
                "entry_hash must be 32 bytes, got {}",
                entry.entry_hash.len()
            )));
        }

        // AV-49 entry_hash re-derive.
        let derived = compute_entry_hash(&entry)?;
        if derived.as_slice() != entry.entry_hash.as_slice() {
            return Err(Error::ChainIntegrity(
                "entry_hash mismatch: caller-claimed differs from canonical-bytes derivation"
                    .into(),
            ));
        }

        // v62.0.0 (F0-cp8) — the entry's ONE composite, under its signer's
        // live edition-2 key at this node's now.
        verify_entry_signature(&self.directory(), &entry, now_ms()).await?;

        let payload_str = serde_json::to_string(&entry.payload)
            .map_err(|e| Error::Internal(format!("payload serialize: {e}")))?;
        let recorded_at = fmt_datetime(entry.recorded_at);
        let conn = self.conn.clone();
        // Phase C: clone the entry up-front so the Merkle hook below
        // can use it after the chain-commit closure consumes its
        // copy. The clone is cheap (small AuditEntry; payload is
        // JSON Value).
        let entry_for_chain = entry.clone();
        (move || -> Result<(), Error> {
            let entry = entry_for_chain;
            let mut guard = conn.lock();
            // BEGIN IMMEDIATE acquires the database-level RESERVED
            // lock — coarser than Postgres FOR UPDATE but combined
            // with PRAGMA busy_timeout=30000 (v0.8.4) it serializes
            // writers safely without deadlock risk.
            let tx = guard
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| map_sqlite_error(e, "audit record begin tx"))?;
            let tail = tx
                .query_row(
                    "SELECT sequence_number, entry_hash FROM cirislens_audit_log \
                     WHERE tenant_id = ?1 \
                     ORDER BY sequence_number DESC LIMIT 1",
                    params![entry.tenant_id],
                    |row| {
                        let seq: i64 = row.get(0)?;
                        let hash: Vec<u8> = row.get(1)?;
                        Ok((seq, hash))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "audit record tail read"))?;

            if let Some((prev_seq, prev_hash)) = tail {
                if entry.sequence_number != prev_seq + 1 {
                    return Err(Error::ChainIntegrity(format!(
                        "sequence gap: expected {} but got {}",
                        prev_seq + 1,
                        entry.sequence_number
                    )));
                }
                if entry.prev_hash.as_slice() != prev_hash.as_slice() {
                    return Err(Error::ChainIntegrity(format!(
                        "prev_hash mismatch at sequence {} for tenant {}",
                        entry.sequence_number, entry.tenant_id
                    )));
                }
            } else {
                if entry.sequence_number != 1 {
                    return Err(Error::ChainIntegrity(format!(
                        "first entry for tenant {} must have sequence_number=1, got {}",
                        entry.tenant_id, entry.sequence_number
                    )));
                }
                // v1.5.4 — bridge entry permitted per
                // docs/AUDIT_CHAIN_BRIDGE.md §1 (see PG comment).
                if entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice() {
                    tracing::info!(
                        tenant_id = %entry.tenant_id,
                        prev_hash_hex = %hex::encode(&entry.prev_hash),
                        "audit chain bridge entry — non-zero prev_hash on sequence_number=1"
                    );
                }
            }

            tx.execute(
                "INSERT INTO cirislens_audit_log (\
                    entry_id, sequence_number, tenant_id, actor_id, \
                    action_type, subject_kind, subject_id, payload, \
                    prev_hash, entry_hash, recorded_at, \
                    signature, signing_key_id, signature_verified, persist_row_hash\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14)",
                params![
                    entry.entry_id,
                    entry.sequence_number,
                    entry.tenant_id,
                    entry.actor_id,
                    entry.action_type,
                    entry.subject_kind,
                    entry.subject_id,
                    payload_str,
                    entry.prev_hash,
                    entry.entry_hash,
                    recorded_at,
                    entry.signature,
                    entry.actor_id,  // signing_key_id = actor_id (self-signed)
                    entry.signature, // persist_row_hash placeholder
                ],
            )
            .map_err(|e| map_sqlite_error(e, "audit record insert"))?;
            tx.commit()
                .map_err(|e| map_sqlite_error(e, "audit record commit"))?;
            Ok(())
        })()?;

        // v1.5.0 Phase C — Merkle transparency hook (SQLite parity).
        // Runs only when a local signer is installed; otherwise this
        // is a no-op and chain semantics are unchanged. Same option
        // (b) atomicity stance as PG: chain is source of truth, Merkle
        // is projection (see `merkle_hook_sqlite` rustdoc + the PG
        // sibling helper).
        merkle_hook_sqlite(self, &entry, entry.sequence_number).await?;

        Ok(())
    }

    async fn list_entries(
        &self,
        filter: AuditFilter,
        cursor: Option<AuditCursor>,
        limit: i64,
    ) -> Result<AuditListPage, Error> {
        if filter.tenant_id.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant_id is required (AV-51 — no cross-tenant reads)".into(),
            ));
        }
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }

        let mut where_parts: Vec<String> = vec!["tenant_id = ?".to_string()];
        let mut params: Vec<SqlValue> = vec![SqlValue::Text(filter.tenant_id)];
        if let Some(at) = filter.action_type {
            params.push(SqlValue::Text(at));
            where_parts.push("action_type = ?".to_string());
        }
        if let Some(aid) = filter.actor_id {
            params.push(SqlValue::Text(aid));
            where_parts.push("actor_id = ?".to_string());
        }
        if let Some(sk) = filter.subject_kind {
            params.push(SqlValue::Text(sk));
            where_parts.push("subject_kind = ?".to_string());
        }
        if let Some(sid) = filter.subject_id {
            params.push(SqlValue::Text(sid));
            where_parts.push("subject_id = ?".to_string());
        }
        if let Some(after) = filter.recorded_after {
            params.push(SqlValue::Text(fmt_datetime(after)));
            where_parts.push("recorded_at >= ?".to_string());
        }
        if let Some(before) = filter.recorded_before {
            params.push(SqlValue::Text(fmt_datetime(before)));
            where_parts.push("recorded_at <= ?".to_string());
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "AuditCursor version {} unsupported (expected v1)",
                    cur.version
                )));
            }
            // An empty `last_id` is the "no cursor yet — first page"
            // sentinel; skip the keyset predicate entirely rather
            // than emitting a degenerate `< (ts, '')` compare. Keeps
            // the two backends behaviourally identical
            // (CIRISPersist#86).
            if !cur.last_id.is_empty() {
                params.push(SqlValue::Text(fmt_datetime(cur.last_ts)));
                params.push(SqlValue::Text(cur.last_id.clone()));
                where_parts.push("(recorded_at, entry_id) < (?, ?)".to_string());
            }
        }
        params.push(SqlValue::Integer(limit));
        let where_sql = where_parts.join(" AND ");
        let sql = format!(
            "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                    action_type, subject_kind, subject_id, payload, \
                    prev_hash, entry_hash, recorded_at, signature \
             FROM cirislens_audit_log \
             WHERE {where_sql} \
             ORDER BY recorded_at DESC, entry_id DESC \
             LIMIT ?"
        );
        let conn = self.conn.clone();
        let limit_usize = limit as usize;
        (move || -> Result<AuditListPage, Error> {
            let guard = conn.lock();
            let mut stmt = guard
                .prepare(&sql)
                .map_err(|e| map_sqlite_error(e, "list_entries prepare"))?;
            let rows_iter = stmt
                .query_map(params_from_iter(params.iter()), |row| {
                    Ok(decode_entry_row(row))
                })
                .map_err(|e| map_sqlite_error(e, "list_entries query"))?;
            let mut items = Vec::new();
            for r in rows_iter {
                items.push(r.map_err(|e| map_sqlite_error(e, "list_entries row"))??);
            }
            let next_cursor = if items.len() == limit_usize {
                items
                    .last()
                    .map(|last| AuditCursor::from_trailing(last.recorded_at, last.entry_id.clone()))
            } else {
                None
            };
            Ok(AuditListPage { items, next_cursor })
        })()
    }

    async fn verify_chain(
        &self,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> Result<ChainVerification, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        if from_sequence < 1 {
            return Err(Error::InvalidArgument("from_sequence must be >= 1".into()));
        }
        let conn = self.conn.clone();
        let tenant_id = tenant_id.to_owned();
        // v62.0.0 (F0-cp8) — the rows are read under the lock and walked
        // after it is released: an entry's signature is verified through the
        // directory (its signer's `key:record`), which reads the same
        // connection. The PG walk holds the scanned rows the same way.
        let tenant_for_read = tenant_id.clone();
        let (to_seq_resolved, entries) = (move || -> Result<(i64, Vec<AuditEntry>), Error> {
            let tenant_id = tenant_for_read;
            let guard = conn.lock();

            let to_seq_resolved: i64 = match to_sequence {
                Some(n) => {
                    if n < from_sequence {
                        return Err(Error::InvalidArgument(format!(
                            "to_sequence ({n}) < from_sequence ({from_sequence})"
                        )));
                    }
                    n
                }
                None => guard
                    .query_row(
                        "SELECT COALESCE(MAX(sequence_number), 0) FROM cirislens_audit_log \
                         WHERE tenant_id = ?1",
                        params![tenant_id],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|e| map_sqlite_error(e, "verify_chain tail probe"))?,
            };

            if to_seq_resolved < from_sequence {
                return Ok((to_seq_resolved, Vec::new()));
            }

            let mut stmt = guard
                .prepare(
                    "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                            action_type, subject_kind, subject_id, payload, \
                            prev_hash, entry_hash, recorded_at, signature \
                     FROM cirislens_audit_log \
                     WHERE tenant_id = ?1 \
                       AND sequence_number BETWEEN ?2 AND ?3 \
                     ORDER BY sequence_number ASC",
                )
                .map_err(|e| map_sqlite_error(e, "verify_chain prepare"))?;
            let rows_iter = stmt
                .query_map(params![tenant_id, from_sequence, to_seq_resolved], |row| {
                    Ok(decode_entry_row(row))
                })
                .map_err(|e| map_sqlite_error(e, "verify_chain query"))?;
            let mut entries = Vec::new();
            for r in rows_iter {
                entries.push(r.map_err(|e| map_sqlite_error(e, "verify_chain row"))??);
            }
            Ok((to_seq_resolved, entries))
        })()?;

        let directory = self.directory();
        let brk = |walked: usize, at_sequence: i64, reason: ChainBreakReason, detail: String| {
            ChainVerification {
                tenant_id: tenant_id.clone(),
                from_sequence,
                to_sequence: to_seq_resolved,
                entries_walked: walked,
                outcome: ChainVerifyOutcome::Break {
                    at_sequence,
                    reason,
                    detail,
                },
            }
        };
        let mut prior_hash: Option<Vec<u8>> = None;
        let mut prior_seq: Option<i64> = None;
        let mut walked = 0usize;
        for entry in entries {
            walked += 1;

            match prior_seq {
                None => {
                    if entry.sequence_number == 1
                        && entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice()
                    {
                        return Ok(brk(
                            walked,
                            1,
                            ChainBreakReason::GenesisPrevHashNotZero,
                            "genesis entry must have prev_hash = all zeros".into(),
                        ));
                    }
                }
                Some(prev_n) => {
                    if entry.sequence_number != prev_n + 1 {
                        return Ok(brk(
                            walked,
                            entry.sequence_number,
                            ChainBreakReason::SequenceGap,
                            format!("expected {} got {}", prev_n + 1, entry.sequence_number),
                        ));
                    }
                    if let Some(ph) = &prior_hash {
                        if entry.prev_hash.as_slice() != ph.as_slice() {
                            return Ok(brk(
                                walked,
                                entry.sequence_number,
                                ChainBreakReason::PrevHashMismatch,
                                format!(
                                    "prev_hash at seq {} did not match prior entry's entry_hash",
                                    entry.sequence_number
                                ),
                            ));
                        }
                    }
                }
            }

            let derived = compute_entry_hash(&entry)?;
            if derived.as_slice() != entry.entry_hash.as_slice() {
                return Ok(brk(
                    walked,
                    entry.sequence_number,
                    ChainBreakReason::EntryHashMismatch,
                    format!(
                        "entry_hash at seq {} does not match canonical-bytes derivation",
                        entry.sequence_number
                    ),
                ));
            }

            if let Err(e) =
                verify_entry_signature(&directory, &entry, stored_entry_instant_ms(&entry)).await
            {
                return Ok(brk(
                    walked,
                    entry.sequence_number,
                    ChainBreakReason::SignatureFailure,
                    format!("signature failed at seq {}: {e}", entry.sequence_number),
                ));
            }

            prior_hash = Some(entry.entry_hash.clone());
            prior_seq = Some(entry.sequence_number);
        }

        Ok(ChainVerification {
            tenant_id: tenant_id.clone(),
            from_sequence,
            to_sequence: to_seq_resolved,
            entries_walked: walked,
            outcome: ChainVerifyOutcome::Ok,
        })
    }

    async fn try_claim_event(
        &self,
        content_hash: [u8; 32],
        entry: AuditEntry,
        accessor: String,
    ) -> Result<ClaimResult<AuditEventRef>, Error> {
        let _ = accessor; // surfaced into tracing only; actor_id is the identity

        // Same input gates as record_entry.
        if entry.sequence_number < 1 {
            return Err(Error::InvalidArgument(
                "sequence_number must be >= 1".into(),
            ));
        }
        if entry.tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        if entry.prev_hash.len() != 32 {
            return Err(Error::InvalidArgument(format!(
                "prev_hash must be 32 bytes, got {}",
                entry.prev_hash.len()
            )));
        }
        if entry.entry_hash.len() != 32 {
            return Err(Error::InvalidArgument(format!(
                "entry_hash must be 32 bytes, got {}",
                entry.entry_hash.len()
            )));
        }
        let derived = compute_entry_hash(&entry)?;
        if derived.as_slice() != entry.entry_hash.as_slice() {
            return Err(Error::ChainIntegrity(
                "entry_hash mismatch: caller-claimed differs from canonical-bytes derivation"
                    .into(),
            ));
        }
        // v62.0.0 (F0-cp8) — the entry's ONE composite, under its signer's
        // live edition-2 key at this node's now.
        verify_entry_signature(&self.directory(), &entry, now_ms()).await?;

        let payload_str = serde_json::to_string(&entry.payload)
            .map_err(|e| Error::Internal(format!("payload serialize: {e}")))?;
        let recorded_at = fmt_datetime(entry.recorded_at);
        let content_hash_vec = content_hash.to_vec();
        let conn = self.conn.clone();
        // Phase C: clone the entry so the Merkle hook below can use it
        // after the chain-commit closure consumes its copy.
        let entry_for_chain = entry.clone();
        let result = (move || -> Result<ClaimResult<AuditEventRef>, Error> {
            let entry = entry_for_chain;
            let mut guard = conn.lock();
            let tx = guard
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| map_sqlite_error(e, "try_claim_event begin tx"))?;

            // Already-claimed lookup before chain checks — cheaper
            // than running the full validation path when the row
            // already exists.
            let existing: Option<(String, String, i64)> = tx
                .query_row(
                    "SELECT entry_id, tenant_id, sequence_number \
                     FROM cirislens_audit_log \
                     WHERE content_hash = ?1",
                    params![content_hash_vec],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "try_claim_event lookup"))?;

            if let Some((entry_id, tenant_id, sequence_number)) = existing {
                tx.commit()
                    .map_err(|e| map_sqlite_error(e, "try_claim_event commit"))?;
                return Ok(ClaimResult::AlreadyClaimed(AuditEventRef {
                    entry_id,
                    tenant_id,
                    sequence_number,
                }));
            }

            // Chain gates on first-write path.
            let tail = tx
                .query_row(
                    "SELECT sequence_number, entry_hash FROM cirislens_audit_log \
                     WHERE tenant_id = ?1 \
                     ORDER BY sequence_number DESC LIMIT 1",
                    params![entry.tenant_id],
                    |row| {
                        let seq: i64 = row.get(0)?;
                        let hash: Vec<u8> = row.get(1)?;
                        Ok((seq, hash))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "try_claim_event tail read"))?;

            if let Some((prev_seq, prev_hash)) = tail {
                if entry.sequence_number != prev_seq + 1 {
                    return Err(Error::ChainIntegrity(format!(
                        "sequence gap: expected {} but got {}",
                        prev_seq + 1,
                        entry.sequence_number
                    )));
                }
                if entry.prev_hash.as_slice() != prev_hash.as_slice() {
                    return Err(Error::ChainIntegrity(format!(
                        "prev_hash mismatch at sequence {} for tenant {}",
                        entry.sequence_number, entry.tenant_id
                    )));
                }
            } else {
                if entry.sequence_number != 1 {
                    return Err(Error::ChainIntegrity(format!(
                        "first entry for tenant {} must have sequence_number=1, got {}",
                        entry.tenant_id, entry.sequence_number
                    )));
                }
                // v1.5.4 — bridge entry permitted per
                // docs/AUDIT_CHAIN_BRIDGE.md §1 (see PG comment).
                if entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice() {
                    tracing::info!(
                        tenant_id = %entry.tenant_id,
                        prev_hash_hex = %hex::encode(&entry.prev_hash),
                        "audit chain bridge entry — non-zero prev_hash on sequence_number=1"
                    );
                }
            }

            // Atomic INSERT OR IGNORE on content_hash. SQLite's
            // INSERT OR IGNORE suppresses both UNIQUE failures —
            // the content_hash one (our race-loss case) AND the
            // (tenant_id, sequence_number) one (would happen if a
            // racing writer claimed the same seq under a different
            // content_hash, which is a true chain violation that
            // we DON'T want to swallow).
            //
            // To distinguish: we run a SELECT by content_hash after
            // the INSERT and check whether the entry_id matches our
            // attempted entry_id. If it doesn't, our INSERT was
            // suppressed by the content_hash UNIQUE (race-loss);
            // if no row matches our content_hash at all, the
            // suppression was for (tenant, seq) instead — surface
            // as Conflict.
            tx.execute(
                "INSERT OR IGNORE INTO cirislens_audit_log (\
                    entry_id, sequence_number, tenant_id, actor_id, \
                    action_type, subject_kind, subject_id, payload, \
                    prev_hash, entry_hash, recorded_at, \
                    signature, signing_key_id, signature_verified, persist_row_hash, \
                    content_hash\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, ?15)",
                params![
                    entry.entry_id,
                    entry.sequence_number,
                    entry.tenant_id,
                    entry.actor_id,
                    entry.action_type,
                    entry.subject_kind,
                    entry.subject_id,
                    payload_str,
                    entry.prev_hash,
                    entry.entry_hash,
                    recorded_at,
                    entry.signature,
                    entry.actor_id,
                    entry.signature,
                    content_hash_vec,
                ],
            )
            .map_err(|e| map_sqlite_error(e, "try_claim_event insert"))?;

            // Read-back to determine outcome.
            let row = tx
                .query_row(
                    "SELECT entry_id, tenant_id, sequence_number \
                     FROM cirislens_audit_log \
                     WHERE content_hash = ?1",
                    params![content_hash_vec],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "try_claim_event read-back"))?;

            let result = match row {
                None => {
                    // INSERT OR IGNORE swallowed a non-content_hash
                    // constraint failure (most likely (tenant_id,
                    // sequence_number) UNIQUE — a true chain
                    // collision, not our atomic-claim case).
                    return Err(Error::Conflict(
                        "try_claim_event: (tenant_id, sequence_number) already claimed by a different content_hash".into(),
                    ));
                }
                Some((entry_id, tenant_id, sequence_number)) => {
                    let ref_ = AuditEventRef {
                        entry_id: entry_id.clone(),
                        tenant_id,
                        sequence_number,
                    };
                    if entry_id == entry.entry_id {
                        ClaimResult::Stored(ref_)
                    } else {
                        ClaimResult::AlreadyClaimed(ref_)
                    }
                }
            };

            tx.commit()
                .map_err(|e| map_sqlite_error(e, "try_claim_event commit"))?;
            Ok(result)
        })()?;

        // v1.5.0 Phase C — Merkle hook on the newly-stored path only
        // (same gating rule as the PG impl). On `AlreadyClaimed` the
        // existing row's Merkle leaf already landed at the original
        // call; re-appending here would double-count.
        if let ClaimResult::Stored(_) = &result {
            merkle_hook_sqlite(self, &entry, entry.sequence_number).await?;
        }

        Ok(result)
    }

    async fn query_by_correlation_id(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        filter: CorrelationQuery,
    ) -> Result<Vec<AuditEntry>, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant_id is required (AV-51 — no cross-tenant reads)".into(),
            ));
        }
        if correlation_id.is_empty() {
            // See PG impl note — empty correlation_id is a defined
            // no-op (returns empty Vec).
            return Ok(Vec::new());
        }
        let limit = filter.limit.clamp(1, CORRELATION_QUERY_MAX_LIMIT) as i64;
        let tenant_id = tenant_id.to_owned();
        let correlation_id = correlation_id.to_owned();
        let start = filter.time_window_start.map(fmt_datetime);
        let end = filter.time_window_end.map(fmt_datetime);
        let conn = self.conn.clone();
        (move || -> Result<Vec<AuditEntry>, Error> {
            let guard = conn.lock();
            // json_extract returns NULL when the key is absent and a
            // TEXT value when present (payload is stored as TEXT JSON
            // — see V014 SQLite). The equality compare against a
            // non-empty TEXT ? handles missing-key rows correctly
            // (NULL = '...' is NULL, filtered out).
            let mut stmt = guard
                .prepare(
                    "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                            action_type, subject_kind, subject_id, payload, \
                            prev_hash, entry_hash, recorded_at, signature \
                     FROM cirislens_audit_log \
                     WHERE tenant_id = ?1 \
                       AND json_extract(payload, '$.correlation_id') = ?2 \
                       AND (?3 IS NULL OR recorded_at >= ?3) \
                       AND (?4 IS NULL OR recorded_at <= ?4) \
                     ORDER BY recorded_at DESC, sequence_number DESC \
                     LIMIT ?5",
                )
                .map_err(|e| map_sqlite_error(e, "query_by_correlation_id prepare"))?;
            let rows_iter = stmt
                .query_map(
                    params![tenant_id, correlation_id, start, end, limit],
                    |row| Ok(decode_entry_row(row)),
                )
                .map_err(|e| map_sqlite_error(e, "query_by_correlation_id query"))?;
            let mut items = Vec::new();
            for r in rows_iter {
                items.push(r.map_err(|e| map_sqlite_error(e, "query_by_correlation_id row"))??);
            }
            Ok(items)
        })()
    }

    async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<super::service::ChainPosition, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        let tenant_owned = tenant_id.to_owned();
        let conn = self.conn.clone();
        (move || -> Result<super::service::ChainPosition, Error> {
            let guard = conn.lock();
            let row_opt: Option<(i64, Vec<u8>)> = guard
                .query_row(
                    "SELECT sequence_number, entry_hash FROM cirislens_audit_log \
                     WHERE tenant_id = ?1 \
                     ORDER BY sequence_number DESC LIMIT 1",
                    params![tenant_owned],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| map_sqlite_error(e, "next_chain_position tail probe"))?;
            if let Some((prev_seq, prev_hash_vec)) = row_opt {
                let prev_hash: [u8; 32] = prev_hash_vec.as_slice().try_into().map_err(|_| {
                    Error::Backend(format!(
                        "entry_hash column expected 32 bytes, got {}",
                        prev_hash_vec.len()
                    ))
                })?;
                Ok(super::service::ChainPosition {
                    next_sequence_number: prev_seq + 1,
                    prev_hash,
                })
            } else {
                Ok(super::service::ChainPosition {
                    next_sequence_number: 1,
                    prev_hash: GENESIS_PREV_HASH,
                })
            }
        })()
    }

    async fn current_sth(
        &self,
        tenant_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, Error> {
        use super::merkle_leaf::AuditLeaf;
        use super::merkle_store::SqliteMerkleStore;
        use ciris_verify_core::transparency::{SignedTreeHead, TransparencyStore};

        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        let conn = self.conn_handle();
        let tenant_owned = tenant_id.to_owned();
        let store: Arc<dyn TransparencyStore<AuditLeaf>> =
            Arc::new(SqliteMerkleStore::new(conn, tenant_owned));
        let jh: crate::host::rt::BlockingTask<
            Result<Option<SignedTreeHead>, ciris_verify_core::transparency::TransparencyError>,
        > = crate::host::rt::try_dispatch_blocking(move || store.latest_sth());
        let res = jh
            .await
            .map_err(|e| Error::Merkle(format!("current_sth join: {e}")))?
            .map_err(|e| Error::Merkle(format!("latest_sth: {e}")))?;
        Ok(res)
    }
}
