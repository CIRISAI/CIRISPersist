//! PostgreSQL impl of [`AuditService`] (v0.8.1, CIRISPersist#35).
//!
//! Per-tenant transactional INSERT: read the current tail under
//! `SELECT ... FOR UPDATE`, validate prev_hash + sequence_number +
//! entry_hash + signature, INSERT. The transaction's
//! row-level lock on the previous tail row serializes concurrent
//! writers within one tenant; the `UNIQUE (tenant_id,
//! sequence_number)` constraint is the secondary gate.

use super::service::AuditService;
use super::types::{
    AuditCursor, AuditEntry, AuditEventRef, AuditFilter, AuditListPage, ChainBreakReason,
    ChainVerification, ChainVerifyOutcome, CorrelationQuery, CORRELATION_QUERY_MAX_LIMIT,
};
use super::verify::{compute_entry_hash, stored_entry_instant_ms, verify_entry_signature};
use super::{Error, GENESIS_PREV_HASH};
use crate::federation::edition2::composite_verify::now_ms;
use crate::store::postgres::PostgresBackend;
use crate::ClaimResult;

use ciris_verify_core::transparency::SignedTreeHead;

use super::merkle_leaf::AuditLeaf;
use super::merkle_store::{log_id_for_tenant, PgMerkleStore};

/// v1.5.0 Phase C — Merkle transparency hook for the audit-service
/// ingest path. Called after the chain commit lands; **gated on the
/// backend's `merkle_signer` being configured** (no signer → no-op).
///
/// # Atomicity
///
/// Chain commit happens **first** in a dedicated transaction (the
/// existing AV-49 path; unchanged). The Merkle hook runs **after**
/// commit on a fresh connection.
///
/// This is option (b) from the Phase C plan: the audit chain is the
/// source of truth; the Merkle tables are a projection. A failure
/// inside this helper is surfaced as `Error::Merkle(_)` but the
/// chain row already stands committed and visible. Phase I's
/// backfill (V021 backfill task) recomputes any missed leaves +
/// re-issues STHs from the chain.
///
/// Option (a) (single transaction spanning chain + Merkle) is not
/// feasible at Phase C: `PgMerkleStore` opens its own pool
/// connection per call, and re-entering the pool while the chain tx
/// holds one connection would deadlock under pool size = 1. A real
/// single-tx implementation requires injecting the existing
/// transaction into the merkle store — out of scope for Phase C.
async fn merkle_hook_pg(
    backend: &PostgresBackend,
    entry: &AuditEntry,
    chain_event_id: i64,
) -> Result<(), Error> {
    let Some(signer) = backend.merkle_signer() else {
        // Signer not configured — no-op. Preserves the pre-Phase-C
        // behavior for CIRIS-RED deployments + tests without a
        // local identity loaded.
        return Ok(());
    };

    // v62.0.0 (P8) — the store is async end to end: append, size and root
    // are three `.await`s on tokio-postgres, in the order Verify's
    // `TransparencyLog` made them (append, tree_size, merkle_root). No
    // blocking-thread hop, no `block_on`.
    let tenant_id = entry.tenant_id.clone();
    let leaf = AuditLeaf::with_chain_event_id(entry.clone(), chain_event_id);
    let log_id = log_id_for_tenant(&tenant_id);
    let store = PgMerkleStore::from_backend(backend, tenant_id.clone());

    // 1. Append the leaf + compute tree_size + merkle_root.
    let head = async {
        let _idx = store.append(leaf).await?;
        let ts = store.tree_size().await?;
        let root = store.root().await?;
        Ok::<_, ciris_verify_core::transparency::TransparencyError>((ts, root))
    };
    let (tree_size, root_hash) = head
        .await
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

    // 3. Persist the STH.
    store
        .store_sth(&sth)
        .await
        .map_err(|e| Error::Merkle(format!("store_sth: {e}")))?;

    Ok(())
}

fn map_pg_error(e: tokio_postgres::Error, op: &str) -> Error {
    use tokio_postgres::error::SqlState;
    let code = e.as_db_error().map(|d| d.code().clone());
    let detail = e
        .as_db_error()
        .map(|d| d.message().to_owned())
        .unwrap_or_else(|| e.to_string());
    match code {
        Some(c) if c == SqlState::UNIQUE_VIOLATION => Error::Conflict(format!("{op}: {detail}")),
        Some(c) if c == SqlState::CHECK_VIOLATION => {
            Error::InvalidArgument(format!("{op} CHECK: {detail}"))
        }
        _ => Error::Backend(format!("{op}: {detail}")),
    }
}

fn parse_entry_id(s: &str) -> Result<uuid::Uuid, Error> {
    uuid::Uuid::parse_str(s).map_err(|e| Error::InvalidArgument(format!("entry_id parse: {e}")))
}

fn decode_entry_row(row: &tokio_postgres::Row) -> Result<AuditEntry, Error> {
    let entry_uuid: uuid::Uuid = row
        .try_get("entry_id")
        .map_err(|e| Error::Backend(format!("decode entry_id: {e}")))?;
    Ok(AuditEntry {
        entry_id: entry_uuid.to_string(),
        sequence_number: row
            .try_get("sequence_number")
            .map_err(|e| Error::Backend(format!("decode seq: {e}")))?,
        tenant_id: row
            .try_get("tenant_id")
            .map_err(|e| Error::Backend(format!("decode tenant_id: {e}")))?,
        actor_id: row
            .try_get("actor_id")
            .map_err(|e| Error::Backend(format!("decode actor_id: {e}")))?,
        action_type: row
            .try_get("action_type")
            .map_err(|e| Error::Backend(format!("decode action_type: {e}")))?,
        subject_kind: row
            .try_get("subject_kind")
            .map_err(|e| Error::Backend(format!("decode subject_kind: {e}")))?,
        subject_id: row
            .try_get("subject_id")
            .map_err(|e| Error::Backend(format!("decode subject_id: {e}")))?,
        payload: row
            .try_get("payload")
            .map_err(|e| Error::Backend(format!("decode payload: {e}")))?,
        prev_hash: row
            .try_get("prev_hash")
            .map_err(|e| Error::Backend(format!("decode prev_hash: {e}")))?,
        entry_hash: row
            .try_get("entry_hash")
            .map_err(|e| Error::Backend(format!("decode entry_hash: {e}")))?,
        recorded_at: row
            .try_get("recorded_at")
            .map_err(|e| Error::Backend(format!("decode recorded_at: {e}")))?,
        signature: row
            .try_get("signature")
            .map_err(|e| Error::Backend(format!("decode signature: {e}")))?,
    })
}

impl AuditService for PostgresBackend {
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

        // AV-49: re-derive entry_hash from canonical bytes. Caller-
        // claimed value MUST match — protects against a writer that
        // tampers with payload but forgets to update entry_hash.
        let derived = compute_entry_hash(&entry)?;
        if derived.as_slice() != entry.entry_hash.as_slice() {
            return Err(Error::ChainIntegrity(
                "entry_hash mismatch: caller-claimed differs from canonical-bytes derivation"
                    .into(),
            ));
        }

        // Signature verify (self-signed; actor_id IS the pubkey).
        // v62.0.0 (F0-cp8) — the entry's ONE composite, under its signer's
        // live edition-2 key at this node's now.
        verify_entry_signature(self, &entry, now_ms()).await?;

        let entry_uuid = parse_entry_id(&entry.entry_id)?;

        let mut client = self.checkout().await.map_err(Error::from)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;

        // Read the current tail row for this tenant under FOR UPDATE
        // so concurrent writers serialize. (For tenant-first-entry
        // there is no tail row; the FOR UPDATE is a no-op.)
        let tail = tx
            .query_opt(
                "SELECT sequence_number, entry_hash \
                 FROM cirislens.audit_log \
                 WHERE tenant_id = $1 \
                 ORDER BY sequence_number DESC \
                 LIMIT 1 \
                 FOR UPDATE",
                &[&entry.tenant_id],
            )
            .await
            .map_err(|e| map_pg_error(e, "record_entry tail read"))?;

        if let Some(row) = tail {
            // Existing tenant — validate continuity + prev_hash chain.
            let prev_seq: i64 = row
                .try_get("sequence_number")
                .map_err(|e| Error::Backend(format!("decode prev seq: {e}")))?;
            let prev_hash: Vec<u8> = row
                .try_get("entry_hash")
                .map_err(|e| Error::Backend(format!("decode prev hash: {e}")))?;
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
            // New tenant chain — must be genesis (sequence_number=1
            // + prev_hash=zeros).
            if entry.sequence_number != 1 {
                return Err(Error::ChainIntegrity(format!(
                    "first entry for tenant {} must have sequence_number=1, got {}",
                    entry.tenant_id, entry.sequence_number
                )));
            }
            // v1.5.4 — non-zero prev_hash on sequence_number=1 is a
            // bridge entry per docs/AUDIT_CHAIN_BRIDGE.md §1. The
            // verifier (`AuditService::verify_chain`) surfaces it as
            // `ChainBreakReason::GenesisPrevHashNotZero` so downstream
            // consumers can distinguish clean genesis from bridged-
            // from-legacy chain. Write path permits + logs.
            if entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice() {
                tracing::info!(
                    tenant_id = %entry.tenant_id,
                    prev_hash_hex = %hex::encode(&entry.prev_hash),
                    "audit chain bridge entry — non-zero prev_hash on sequence_number=1"
                );
            }
        }

        // All gates passed — INSERT with signature_verified=TRUE.
        tx.execute(
            "INSERT INTO cirislens.audit_log (\
                entry_id, sequence_number, tenant_id, actor_id, \
                action_type, subject_kind, subject_id, payload, \
                prev_hash, entry_hash, recorded_at, \
                signature, signing_key_id, signature_verified, persist_row_hash\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, TRUE, $14)",
            &[
                &entry_uuid,
                &entry.sequence_number,
                &entry.tenant_id,
                &entry.actor_id,
                &entry.action_type,
                &entry.subject_kind,
                &entry.subject_id,
                &entry.payload,
                &entry.prev_hash,
                &entry.entry_hash,
                &entry.recorded_at,
                &entry.signature,
                &entry.actor_id,  // signing_key_id = actor_id (self-signed)
                &entry.signature, // persist_row_hash placeholder
            ],
        )
        .await
        .map_err(|e| map_pg_error(e, "record_entry insert"))?;

        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit: {e}")))?;
        // v59.1.2 — release the client BEFORE the hooks: the Merkle append
        // and the trust-grant projection each check out their own, and
        // holding this one across them deadlocked two concurrent writers on
        // a pool of two (a 1-vCPU node's whole pool).
        drop(client);
        #[cfg(test)]
        self.test_hooks()
            .barrier_if_armed("audit_record_entry_after_commit")
            .await;

        // v1.5.0 Phase C — Merkle transparency hook. Runs only when a
        // local signer was installed via `set_merkle_signer`;
        // otherwise this is a no-op and the audit chain semantics are
        // unchanged. `sequence_number` is reused as the
        // `chain_event_id` per FSD §4.4.
        merkle_hook_pg(self, &entry, entry.sequence_number).await?;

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

        let mut where_parts: Vec<String> = vec!["tenant_id = $1".to_string()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            vec![Box::new(filter.tenant_id)];
        if let Some(at) = filter.action_type {
            params.push(Box::new(at));
            where_parts.push(format!("action_type = ${}", params.len()));
        }
        if let Some(aid) = filter.actor_id {
            params.push(Box::new(aid));
            where_parts.push(format!("actor_id = ${}", params.len()));
        }
        if let Some(sk) = filter.subject_kind {
            params.push(Box::new(sk));
            where_parts.push(format!("subject_kind = ${}", params.len()));
        }
        if let Some(sid) = filter.subject_id {
            params.push(Box::new(sid));
            where_parts.push(format!("subject_id = ${}", params.len()));
        }
        if let Some(after) = filter.recorded_after {
            params.push(Box::new(after));
            where_parts.push(format!("recorded_at >= ${}", params.len()));
        }
        if let Some(before) = filter.recorded_before {
            params.push(Box::new(before));
            where_parts.push(format!("recorded_at <= ${}", params.len()));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "AuditCursor version {} unsupported (expected v1)",
                    cur.version
                )));
            }
            // An empty `last_id` is the documented "no cursor yet —
            // return the first page" sentinel. Parse it as a UUID and
            // apply the keyset predicate only for a real cursor;
            // otherwise skip the predicate entirely. Matches
            // `task_list` and the SQLite arm (CIRISPersist#86).
            if !cur.last_id.is_empty() {
                let last_uuid = parse_entry_id(&cur.last_id)?;
                params.push(Box::new(cur.last_ts));
                let p_ts = params.len();
                params.push(Box::new(last_uuid));
                let p_id = params.len();
                where_parts.push(format!("(recorded_at, entry_id) < (${p_ts}, ${p_id})"));
            }
        }
        params.push(Box::new(limit));
        let p_limit = params.len();
        let where_sql = where_parts.join(" AND ");
        let sql = format!(
            "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                    action_type, subject_kind, subject_id, payload, \
                    prev_hash, entry_hash, recorded_at, signature \
             FROM cirislens.audit_log \
             WHERE {where_sql} \
             ORDER BY recorded_at DESC, entry_id DESC \
             LIMIT ${p_limit}"
        );

        let client = self.checkout().await.map_err(Error::from)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| map_pg_error(e, "list_entries"))?;

        let mut items: Vec<AuditEntry> = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_entry_row(row)?);
        }
        let next_cursor = if items.len() == limit as usize {
            items
                .last()
                .map(|last| AuditCursor::from_trailing(last.recorded_at, last.entry_id.clone()))
        } else {
            None
        };
        Ok(AuditListPage { items, next_cursor })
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

        let client = self.checkout().await.map_err(Error::from)?;

        let to_seq_resolved: i64 = match to_sequence {
            Some(n) => {
                if n < from_sequence {
                    return Err(Error::InvalidArgument(format!(
                        "to_sequence ({n}) < from_sequence ({from_sequence})"
                    )));
                }
                n
            }
            None => client
                .query_one(
                    "SELECT COALESCE(MAX(sequence_number), 0) AS tail \
                     FROM cirislens.audit_log WHERE tenant_id = $1",
                    &[&tenant_id],
                )
                .await
                .map_err(|e| map_pg_error(e, "verify_chain tail probe"))?
                .try_get::<_, i64>("tail")
                .map_err(|e| Error::Backend(format!("decode tail: {e}")))?,
        };

        if to_seq_resolved < from_sequence {
            // Empty chain.
            return Ok(ChainVerification {
                tenant_id: tenant_id.to_owned(),
                from_sequence,
                to_sequence: to_seq_resolved,
                entries_walked: 0,
                outcome: ChainVerifyOutcome::Ok,
            });
        }

        let rows = client
            .query(
                "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                        action_type, subject_kind, subject_id, payload, \
                        prev_hash, entry_hash, recorded_at, signature \
                 FROM cirislens.audit_log \
                 WHERE tenant_id = $1 \
                   AND sequence_number BETWEEN $2 AND $3 \
                 ORDER BY sequence_number ASC",
                &[&tenant_id, &from_sequence, &to_seq_resolved],
            )
            .await
            .map_err(|e| map_pg_error(e, "verify_chain scan"))?;
        // v62.0.0 (F0-cp8) — the walk verifies each entry's signature through
        // the directory, which checks out its own connection: this one goes
        // back to the pool first.
        drop(client);

        let mut prior_hash: Option<Vec<u8>> = None;
        let mut prior_seq: Option<i64> = None;
        let mut walked = 0usize;
        for row in &rows {
            let entry = decode_entry_row(row)?;
            walked += 1;

            // Sequence continuity check.
            match prior_seq {
                None => {
                    // First row of the walk. If from_sequence == 1
                    // it must be genesis (prev_hash=zeros). Otherwise
                    // we can't check the chain backwards from this
                    // starting point — caller knows.
                    if entry.sequence_number == 1
                        && entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice()
                    {
                        return Ok(ChainVerification {
                            tenant_id: tenant_id.to_owned(),
                            from_sequence,
                            to_sequence: to_seq_resolved,
                            entries_walked: walked,
                            outcome: ChainVerifyOutcome::Break {
                                at_sequence: 1,
                                reason: ChainBreakReason::GenesisPrevHashNotZero,
                                detail: "genesis entry must have prev_hash = all zeros".into(),
                            },
                        });
                    }
                }
                Some(prev_n) => {
                    if entry.sequence_number != prev_n + 1 {
                        return Ok(ChainVerification {
                            tenant_id: tenant_id.to_owned(),
                            from_sequence,
                            to_sequence: to_seq_resolved,
                            entries_walked: walked,
                            outcome: ChainVerifyOutcome::Break {
                                at_sequence: entry.sequence_number,
                                reason: ChainBreakReason::SequenceGap,
                                detail: format!(
                                    "expected {} got {}",
                                    prev_n + 1,
                                    entry.sequence_number
                                ),
                            },
                        });
                    }
                    if let Some(ph) = &prior_hash {
                        if entry.prev_hash.as_slice() != ph.as_slice() {
                            return Ok(ChainVerification {
                                tenant_id: tenant_id.to_owned(),
                                from_sequence,
                                to_sequence: to_seq_resolved,
                                entries_walked: walked,
                                outcome: ChainVerifyOutcome::Break {
                                    at_sequence: entry.sequence_number,
                                    reason: ChainBreakReason::PrevHashMismatch,
                                    detail: format!(
                                        "prev_hash at seq {} did not match prior entry's entry_hash",
                                        entry.sequence_number
                                    ),
                                },
                            });
                        }
                    }
                }
            }

            // Re-derive entry_hash.
            let derived = compute_entry_hash(&entry)?;
            if derived.as_slice() != entry.entry_hash.as_slice() {
                return Ok(ChainVerification {
                    tenant_id: tenant_id.to_owned(),
                    from_sequence,
                    to_sequence: to_seq_resolved,
                    entries_walked: walked,
                    outcome: ChainVerifyOutcome::Break {
                        at_sequence: entry.sequence_number,
                        reason: ChainBreakReason::EntryHashMismatch,
                        detail: format!(
                            "entry_hash at seq {} does not match canonical-bytes derivation",
                            entry.sequence_number
                        ),
                    },
                });
            }

            // Signature verify.
            if let Err(e) =
                verify_entry_signature(self, &entry, stored_entry_instant_ms(&entry)).await
            {
                return Ok(ChainVerification {
                    tenant_id: tenant_id.to_owned(),
                    from_sequence,
                    to_sequence: to_seq_resolved,
                    entries_walked: walked,
                    outcome: ChainVerifyOutcome::Break {
                        at_sequence: entry.sequence_number,
                        reason: ChainBreakReason::SignatureFailure,
                        detail: format!("signature failed at seq {}: {e}", entry.sequence_number),
                    },
                });
            }

            prior_hash = Some(entry.entry_hash.clone());
            prior_seq = Some(entry.sequence_number);
        }

        Ok(ChainVerification {
            tenant_id: tenant_id.to_owned(),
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
        // accessor surfaces into tracing only — actor_id is the
        // cryptographic identity (self-signed model).
        let _ = accessor;

        // Same input gates as record_entry. The first-write path is
        // identical to record_entry; the conflict path short-
        // circuits the chain checks because the EXISTING row was
        // already chain-verified at insert time.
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
        verify_entry_signature(self, &entry, now_ms()).await?;

        let entry_uuid = parse_entry_id(&entry.entry_id)?;
        let content_hash_vec = content_hash.to_vec();

        let mut client = self.checkout().await.map_err(Error::from)?;

        // Fast path: optimistic claim outside of a transaction.
        // PG ON CONFLICT (content_hash) DO NOTHING gives us the
        // atomic insert-or-skip we need; the conflict path falls
        // through to a SELECT below.
        //
        // On clean insert we still need chain-integrity gates. We
        // do those inside a transaction with FOR UPDATE on the
        // tail; if the gates fail, we ROLLBACK.
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;

        // First, check if a row with this content_hash already
        // exists — that's the cheap "already-claimed" path. We do
        // this under the transaction so the result is consistent
        // with the subsequent INSERT attempt.
        let existing = tx
            .query_opt(
                "SELECT entry_id, tenant_id, sequence_number \
                 FROM cirislens.audit_log \
                 WHERE content_hash = $1",
                &[&content_hash_vec],
            )
            .await
            .map_err(|e| map_pg_error(e, "try_claim_event lookup"))?;

        if let Some(row) = existing {
            let existing_uuid: uuid::Uuid = row
                .try_get("entry_id")
                .map_err(|e| Error::Backend(format!("decode entry_id: {e}")))?;
            let reference = AuditEventRef {
                entry_id: existing_uuid.to_string(),
                tenant_id: row
                    .try_get("tenant_id")
                    .map_err(|e| Error::Backend(format!("decode tenant_id: {e}")))?,
                sequence_number: row
                    .try_get("sequence_number")
                    .map_err(|e| Error::Backend(format!("decode seq: {e}")))?,
            };
            tx.commit()
                .await
                .map_err(|e| Error::Backend(format!("commit: {e}")))?;
            return Ok(ClaimResult::AlreadyClaimed(reference));
        }

        // No prior claim — run the same chain gates as record_entry
        // before INSERTing. Tail-read under FOR UPDATE serializes
        // concurrent writers within one tenant.
        let tail = tx
            .query_opt(
                "SELECT sequence_number, entry_hash \
                 FROM cirislens.audit_log \
                 WHERE tenant_id = $1 \
                 ORDER BY sequence_number DESC \
                 LIMIT 1 \
                 FOR UPDATE",
                &[&entry.tenant_id],
            )
            .await
            .map_err(|e| map_pg_error(e, "try_claim_event tail read"))?;

        if let Some(row) = tail {
            let prev_seq: i64 = row
                .try_get("sequence_number")
                .map_err(|e| Error::Backend(format!("decode prev seq: {e}")))?;
            let prev_hash: Vec<u8> = row
                .try_get("entry_hash")
                .map_err(|e| Error::Backend(format!("decode prev hash: {e}")))?;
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
            // v1.5.4 — non-zero prev_hash on sequence_number=1 is a
            // bridge entry per docs/AUDIT_CHAIN_BRIDGE.md §1. The
            // verifier (`AuditService::verify_chain`) surfaces it as
            // `ChainBreakReason::GenesisPrevHashNotZero` so downstream
            // consumers can distinguish clean genesis from bridged-
            // from-legacy chain. Write path permits + logs.
            if entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice() {
                tracing::info!(
                    tenant_id = %entry.tenant_id,
                    prev_hash_hex = %hex::encode(&entry.prev_hash),
                    "audit chain bridge entry — non-zero prev_hash on sequence_number=1"
                );
            }
        }

        // Atomic insert. Between the lookup above and this INSERT
        // another transaction could have committed the same
        // content_hash — ON CONFLICT DO NOTHING handles that
        // gracefully (the SELECT below recovers the reference).
        let inserted = tx
            .query_opt(
                "INSERT INTO cirislens.audit_log (\
                    entry_id, sequence_number, tenant_id, actor_id, \
                    action_type, subject_kind, subject_id, payload, \
                    prev_hash, entry_hash, recorded_at, \
                    signature, signing_key_id, signature_verified, persist_row_hash, \
                    content_hash\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, TRUE, $14, $15) \
                 ON CONFLICT (content_hash) DO NOTHING \
                 RETURNING entry_id, tenant_id, sequence_number",
                &[
                    &entry_uuid,
                    &entry.sequence_number,
                    &entry.tenant_id,
                    &entry.actor_id,
                    &entry.action_type,
                    &entry.subject_kind,
                    &entry.subject_id,
                    &entry.payload,
                    &entry.prev_hash,
                    &entry.entry_hash,
                    &entry.recorded_at,
                    &entry.signature,
                    &entry.actor_id,
                    &entry.signature,
                    &content_hash_vec,
                ],
            )
            .await
            .map_err(|e| map_pg_error(e, "try_claim_event insert"))?;

        let result = if let Some(row) = inserted {
            let returned_uuid: uuid::Uuid = row
                .try_get("entry_id")
                .map_err(|e| Error::Backend(format!("decode entry_id: {e}")))?;
            ClaimResult::Stored(AuditEventRef {
                entry_id: returned_uuid.to_string(),
                tenant_id: row
                    .try_get("tenant_id")
                    .map_err(|e| Error::Backend(format!("decode tenant_id: {e}")))?,
                sequence_number: row
                    .try_get("sequence_number")
                    .map_err(|e| Error::Backend(format!("decode seq: {e}")))?,
            })
        } else {
            // Race-loss: another tx committed the same content_hash
            // between our SELECT and INSERT. Recover the existing
            // reference via a second SELECT.
            let row = tx
                .query_one(
                    "SELECT entry_id, tenant_id, sequence_number \
                     FROM cirislens.audit_log \
                     WHERE content_hash = $1",
                    &[&content_hash_vec],
                )
                .await
                .map_err(|e| map_pg_error(e, "try_claim_event conflict-recovery"))?;
            let returned_uuid: uuid::Uuid = row
                .try_get("entry_id")
                .map_err(|e| Error::Backend(format!("decode entry_id: {e}")))?;
            ClaimResult::AlreadyClaimed(AuditEventRef {
                entry_id: returned_uuid.to_string(),
                tenant_id: row
                    .try_get("tenant_id")
                    .map_err(|e| Error::Backend(format!("decode tenant_id: {e}")))?,
                sequence_number: row
                    .try_get("sequence_number")
                    .map_err(|e| Error::Backend(format!("decode seq: {e}")))?,
            })
        };

        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit: {e}")))?;
        // v59.1.2 — release the client before the hooks (see `record_entry`).
        drop(client);

        // v1.5.0 Phase C — Merkle hook on the newly-stored path only.
        // `AlreadyClaimed` returns a reference to a row inserted by a
        // prior call whose Merkle hook already ran (or didn't, if the
        // prior call lacked a signer). Re-running here would
        // double-append.
        if let ClaimResult::Stored(_) = &result {
            merkle_hook_pg(self, &entry, entry.sequence_number).await?;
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
            // Empty correlation_id is a defined no-op: returning rows
            // would either be all-rows-with-the-key (high cost) or
            // rows-where-the-key-is-empty-string (caller bug bait).
            // Empty Vec is the unambiguous answer.
            return Ok(Vec::new());
        }
        let limit = filter.limit.clamp(1, CORRELATION_QUERY_MAX_LIMIT) as i64;

        // payload @> jsonb_build_object('correlation_id', $2::text)
        // is the index-friendly containment query — a GIN index on
        // (payload jsonb_path_ops) would accelerate it. None exists
        // on V014 yet; if this query lands on the hot path, add one
        // in a follow-up migration.
        let needle = serde_json::json!({"correlation_id": correlation_id});

        let client = self.checkout().await.map_err(Error::from)?;
        let rows = client
            .query(
                "SELECT entry_id, sequence_number, tenant_id, actor_id, \
                        action_type, subject_kind, subject_id, payload, \
                        prev_hash, entry_hash, recorded_at, signature \
                 FROM cirislens.audit_log \
                 WHERE tenant_id = $1 \
                   AND payload @> $2::jsonb \
                   AND ($3::timestamptz IS NULL OR recorded_at >= $3) \
                   AND ($4::timestamptz IS NULL OR recorded_at <= $4) \
                 ORDER BY recorded_at DESC, sequence_number DESC \
                 LIMIT $5",
                &[
                    &tenant_id,
                    &needle,
                    &filter.time_window_start,
                    &filter.time_window_end,
                    &limit,
                ],
            )
            .await
            .map_err(|e| map_pg_error(e, "query_by_correlation_id"))?;

        let mut items: Vec<AuditEntry> = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_entry_row(row)?);
        }
        Ok(items)
    }

    async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<super::service::ChainPosition, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        let client = self.checkout().await.map_err(Error::from)?;
        let row_opt = client
            .query_opt(
                "SELECT sequence_number, entry_hash \
                 FROM cirislens.audit_log \
                 WHERE tenant_id = $1 \
                 ORDER BY sequence_number DESC \
                 LIMIT 1",
                &[&tenant_id],
            )
            .await
            .map_err(|e| map_pg_error(e, "next_chain_position tail probe"))?;
        if let Some(row) = row_opt {
            let prev_seq: i64 = row
                .try_get("sequence_number")
                .map_err(|e| Error::Backend(format!("decode prev seq: {e}")))?;
            let prev_hash_bytes: Vec<u8> = row
                .try_get("entry_hash")
                .map_err(|e| Error::Backend(format!("decode prev hash: {e}")))?;
            let prev_hash: [u8; 32] = prev_hash_bytes.as_slice().try_into().map_err(|_| {
                Error::Backend(format!(
                    "entry_hash column expected 32 bytes, got {}",
                    prev_hash_bytes.len()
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
    }

    async fn current_sth(&self, tenant_id: &str) -> Result<Option<SignedTreeHead>, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        // v62.0.0 (P8) — a tenant-scoped async store, awaited in place.
        let store = PgMerkleStore::from_backend(self, tenant_id.to_owned());
        let res = store
            .latest_sth()
            .await
            .map_err(|e| Error::Merkle(format!("latest_sth: {e}")))?;
        Ok(res)
    }
}
