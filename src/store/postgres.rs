//! Postgres backend (Phase 1 default for the lens).
//!
//! # Mission alignment (MISSION.md §2 — `store/`)
//!
//! Same Backend trait surface as the in-memory and (Phase 2) SQLite
//! backends. Postgres-specific bits — `ON CONFLICT DO NOTHING` on the
//! dedup index, `BIGSERIAL` returns the inserted PK for parent-FK linkage
//! — live behind the trait, not through it. (CIRISPersist#222: the
//! substrate is fully backend-agnostic — plain PostgreSQL + SQLite, ZERO
//! TimescaleDB. The §E scoring rollup is a plain table on both backends.)
//!
//! Implementation notes:
//!
//! - **Pool**: `deadpool-postgres`. The lens runs the ingest server on
//!   a multi-threaded tokio runtime; pooled connections per FSD §3.4
//!   robustness primitive #1 (single persister consumer of the bounded
//!   queue, but the queue may dispatch across multiple connection
//!   handles for batch parallelism within one consumer).
//! - **Migrations**: `refinery` against the `migrations/postgres/lens/`
//!   directory.
//! - **Batch insert**: Phase 1 uses parameterized `INSERT ... VALUES
//!   (...), (...), ... ON CONFLICT DO NOTHING`. The FSD §3.3 step 5
//!   names `COPY ... FROM STDIN BINARY` as the long-term shape; for
//!   the agent's default `batch_size=10` (TRACE_WIRE_FORMAT.md §1)
//!   the `INSERT VALUES` path is faster *and* supports `ON CONFLICT`
//!   natively. Pattern (2) — copy-to-temp-then-insert — is the
//!   optimization we'll switch to when batches routinely exceed ~100
//!   rows.
//! - **Idempotency**: the sharded `trace_events_dedup_sharded` UNIQUE index
//!   in `V094__trace_events_dedup_shard.sql` (CIRISPersist#226 — it retired
//!   the single hot `trace_events_dedup` of V001) is the conflict target for
//!   `ON CONFLICT (shard_key, agent_id_hash, trace_id, thought_id,
//!   event_type, attempt_index, ts) DO NOTHING` (mission category §4
//!   "Idempotency"). `shard_key` is a pure function of the other key
//!   columns, so it dedups exactly the same rows the V001 index did while
//!   spreading concurrent inserts across shards.

use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
use postgres_types::ToSql;
use tokio_postgres::NoTls;

use super::backend::{Backend, InsertReport, KeepBlobWhere};
use super::types::{TraceEventRow, TraceLlmCallRow};
use super::Error;
use crate::schema::ReasoningEventType;

/// The postgres backend's test-only helpers (v62.0.0 C2-fix3: the block is
/// `cfg(test)` as a whole, so a non-test build carries no empty `impl`).
#[cfg(test)]
impl PostgresBackend {
    /// v50.0.0 (PR #921 review) — the test-only hook table (see
    /// [`crate::store::test_hooks`]).
    #[cfg(test)]
    pub(crate) fn test_hooks(&self) -> &crate::store::test_hooks::TestHooks {
        &self.test_hooks
    }

    /// v61 (CIRISPersist#991) — test-only: one integer a SQL statement
    /// selects, read straight off the database (the from-disk count a rehome
    /// witness checks, independent of the executor it witnesses).
    #[cfg(test)]
    pub(crate) async fn test_count(&self, sql: &str) -> i64 {
        let client = self.get_client().await.expect("test_count client");
        client
            .query_one(sql, &[])
            .await
            .expect("test_count")
            .try_get::<_, i64>(0)
            .expect("test_count: an integer")
    }

    /// v57.0.0 (CIRISPersist#988, I960/I961) — run raw SQL: the projection
    /// witnesses tamper with a live table to prove the gate red.
    #[cfg(test)]
    pub(crate) async fn test_execute(&self, sql: &str) {
        let client = self.get_client().await.expect("test_execute client");
        client.batch_execute(sql).await.expect("test_execute");
    }

    /// v54.0.0 (Codex round 2 on PR #1050) — [`Self::connect`] with a pool of
    /// `max_size` connections. The one-connection witnesses
    /// (`store::one_connection_pool_invariants`) run every door on a pool where
    /// a second checkout while one is held can never be served: a nested
    /// checkout hangs there instead of passing by luck on a roomy pool.
    /// (`deadpool`'s `Pool::resize` cannot stand in: shrinking a pool that has
    /// not yet opened its connections leaves every semaphore permit in place.)
    #[cfg(test)]
    pub(crate) async fn connect_with_max_size_for_test(
        dsn: &str,
        max_size: usize,
    ) -> Result<Self, Error> {
        Self::connect_sized(dsn, Some(max_size), POOL_WAIT_TIMEOUT).await
    }

    /// v59.1.2 — [`Self::connect_with_max_size_for_test`] with a short
    /// checkout wait, so a starved pool answers
    /// [`Error::PoolExhausted`] inside a test's budget.
    #[cfg(test)]
    pub(crate) async fn connect_with_pool_for_test(
        dsn: &str,
        max_size: usize,
        wait: std::time::Duration,
    ) -> Result<Self, Error> {
        Self::connect_sized(dsn, Some(max_size), wait).await
    }

    /// The pool's configured `max_size` (the one-connection witnesses assert
    /// their own premise with it).
    #[cfg(test)]
    pub(crate) fn pool_max_size_for_test(&self) -> usize {
        self.pool.status().max_size
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — a shared plan's rendered binds as
/// postgres parameters.
fn pg_params(
    binds: Vec<crate::federation::attestation_query::Bind>,
) -> Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> {
    use crate::federation::attestation_query::Bind;
    binds
        .into_iter()
        .map(|b| -> Box<dyn tokio_postgres::types::ToSql + Sync + Send> {
            match b {
                Bind::Text(t) => Box::new(t),
                Bind::Time(t) => Box::new(t),
                Bind::Int(n) => Box::new(n),
            }
        })
        .collect()
}

/// Run one rendered statement and return its rows.
async fn pg_query_statement<C>(
    client: &C,
    stmt: crate::federation::attestation_query::Statement,
) -> Result<Vec<tokio_postgres::Row>, tokio_postgres::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    let params = pg_params(stmt.binds);
    let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
        params.iter().map(|p| p.as_ref() as _).collect();
    client.query(&stmt.sql, &params_ref[..]).await
}

/// v61 (CIRISPersist#991) — the primary-key predicate of a group-plane
/// projection row, from bind position `first`.
fn pg_group_link_where(
    link: &crate::federation::group_plane::GroupRowLink,
    first: usize,
) -> (
    String,
    Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
) {
    use crate::federation::group_plane::GroupPlaneTable as T;
    let group = match link.table.kind() {
        crate::federation::group_plane::GroupKind::Family => "family_key_id",
        crate::federation::group_plane::GroupKind::Community => "community_key_id",
    };
    let member = match link.table {
        T::Families | T::Communities => None,
        T::FamilyRevocations | T::CommunityRevocations => Some("removed_identity_key_id"),
        T::FamilyWidenings | T::CommunityWidenings => Some("member_key_id"),
    };
    let mut binds: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
        vec![Box::new(link.group_key_id.clone())];
    let mut sql = format!("{group} = ${first}");
    if let (Some(col), Some(m), Some(at)) = (member, &link.member_key_id, link.effective_at) {
        sql.push_str(&format!(
            " AND {col} = ${} AND effective_at = ${}",
            first + 1,
            first + 2
        ));
        binds.push(Box::new(m.clone()));
        binds.push(Box::new(at));
    }
    (sql, binds)
}

/// v61 (CIRISPersist#991) — the group plane's executor on postgres.
/// Storage only: the row is `group_plane::plan_group_row`'s.
#[async_trait::async_trait]
impl crate::federation::group_plane::GroupPlaneStore for PostgresBackend {
    async fn group_plane_present(&self) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT 1 FROM information_schema.columns \
                  WHERE table_schema = 'cirislens' AND table_name = 'federation_families' \
                    AND column_name = 'attestation_id'",
                &[],
            )
            .await
            .map(|r| r.is_some())
            .map_err(|e| {
                crate::federation::Error::Backend(format!("group plane schema probe: {e}"))
            })
    }

    async fn drop_group_projection_row(
        &self,
        link: crate::federation::group_plane::GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let (pk, binds) = pg_group_link_where(&link, 2);
        let mut refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&attestation_id];
        refs.extend(
            binds
                .iter()
                .map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)),
        );
        client
            .execute(
                &format!(
                    "DELETE FROM cirislens.{} WHERE {pk} AND attestation_id = $1",
                    link.table.as_str()
                ),
                &refs,
            )
            .await
            .map_err(|e| Error::Backend(format!("drop group projection row: {e}")))?;
        Ok(())
    }

    async fn read_group_plane(
        &self,
        table: crate::federation::group_plane::GroupPlaneTable,
    ) -> Result<crate::federation::group_plane::GroupPlaneRead, crate::federation::Error> {
        use crate::federation::group_plane::{GroupPlaneTable as T, GroupSigned as G};
        use crate::federation::Error;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                &format!(
                    "SELECT * FROM cirislens.{} \
                     WHERE authority_key_id IS NOT NULL AND authority_key_id <> ''",
                    table.as_str()
                ),
                &[],
            )
            .await
            .map_err(|e| Error::Backend(format!("read group plane: {e}")))?;
        let mut live = Vec::with_capacity(rows.len());
        for r in rows {
            let attestation_id: Option<String> = r
                .try_get("attestation_id")
                .map_err(|e| Error::Backend(format!("read group plane: attestation_id: {e}")))?;
            let signed = match table {
                T::Families => G::Family(pg_row_to_signed_family(r)?),
                T::Communities => G::Community(pg_row_to_signed_community(r)?),
                T::FamilyRevocations => {
                    G::FamilyRevocation(pg_row_to_signed_family_membership_revocation(r)?)
                }
                T::CommunityRevocations => {
                    G::CommunityRevocation(pg_row_to_signed_community_membership_revocation(r)?)
                }
                T::FamilyWidenings => {
                    G::FamilyWidening(pg_row_to_signed_family_membership_widening(r)?)
                }
                T::CommunityWidenings => {
                    G::CommunityWidening(pg_row_to_signed_community_membership_widening(r)?)
                }
            };
            live.push((signed, attestation_id));
        }
        let dimensions: Vec<String> = table
            .families()
            .iter()
            .map(|f| f.dimension().to_owned())
            .collect();
        let plane = client
            .query(
                &format!(
                    "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
                     WHERE attestation_type = 'scores' \
                       AND (dimension COLLATE \"C\") = ANY($1) ORDER BY attestation_id"
                ),
                &[&dimensions],
            )
            .await
            .map_err(|e| Error::Backend(format!("read group plane rows: {e}")))?;
        let rows = plane
            .into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(crate::federation::group_plane::GroupPlaneRead { live, rows })
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — the room leg's executor on postgres:
/// the read, the shared selection and the delete in one transaction.
#[async_trait::async_trait]
impl crate::federation::sweep_plan::RoomEvictionStore for PostgresBackend {
    async fn evict_selected_room_epochs(
        &self,
        eviction: crate::federation::sweep_plan::RoomChunkEviction,
    ) -> Result<u64, crate::federation::BlobError> {
        use crate::federation::sweep_plan::RoomEpochRow;
        let be = |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("stream_dek_evict_room_chunks: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(be)?;
        // `FOR UPDATE OF d`: a concurrent sweep of the same minter waits here
        // rather than reading the same epochs as not yet evicted.
        let rows: Vec<RoomEpochRow> = tx
            .query(
                "SELECT d.stream_id, d.epoch, d.cohort_scope, d.room_epoch, \
                        d.terminated_at IS NOT NULL AS terminated, \
                        d.evicted_at IS NOT NULL AS evicted, \
                        EXISTS (SELECT 1 FROM cirislens.federation_stream_chunks c2 \
                                 JOIN cirislens.federation_dag_chunks dc \
                                   ON dc.chunk_sha256 = c2.chunk_sha \
                                 JOIN cirislens.federation_blobs m \
                                   ON m.sha256 = dc.manifest_sha256 \
                                WHERE c2.stream_id = d.stream_id AND c2.epoch = d.epoch) \
                          AS manifest_held \
                   FROM cirislens.federation_stream_deks d \
                  WHERE d.group_key_id = $1 AND d.owner_key_id = $2 \
                  FOR UPDATE OF d",
                &[&eviction.community_key_id, &eviction.minter_key_id],
            )
            .await
            .map_err(be)?
            .into_iter()
            .map(|r| {
                Ok(RoomEpochRow {
                    stream_id: r.try_get("stream_id")?,
                    epoch: r.try_get("epoch")?,
                    cohort_scope: r.try_get("cohort_scope")?,
                    room_epoch: r.try_get("room_epoch")?,
                    terminated: r.try_get("terminated")?,
                    evicted: r.try_get("evicted")?,
                    manifest_held: r.try_get("manifest_held")?,
                })
            })
            .collect::<Result<_, tokio_postgres::Error>>()
            .map_err(be)?;
        let mut deleted = 0u64;
        for row in rows.iter().filter(|r| eviction.selects(r)) {
            deleted += tx
                .execute(
                    "DELETE FROM cirislens.federation_blobs WHERE sha256 IN ( \
                        SELECT chunk_sha FROM cirislens.federation_stream_chunks \
                         WHERE stream_id = $1 AND epoch = $2)",
                    &[&row.stream_id, &row.epoch],
                )
                .await
                .map_err(be)?;
            tx.execute(
                "UPDATE cirislens.federation_stream_deks SET evicted_at = $3 \
                  WHERE stream_id = $1 AND epoch = $2",
                &[&row.stream_id, &row.epoch, &eviction.now],
            )
            .await
            .map_err(be)?;
        }
        tx.commit().await.map_err(be)?;
        Ok(deleted)
    }
}

/// v61 (CIRISPersist#934) — the `Backend` doors' executor on postgres: one
/// erasure transaction, one content transaction. Storage only: the decisions
/// are `store::backend_plan`'s.
#[async_trait::async_trait]
impl super::backend_plan::BackendStore for PostgresBackend {
    async fn store_planned_fountain_content(
        &self,
        planned: super::backend_plan::PlannedFountainContent<'_>,
    ) -> Result<(), Error> {
        let manifest = planned.manifest;
        let manifest_version = i32::from(manifest.manifest_version);
        let n_source = i64::from(manifest.n_source);
        let k_repair = i64::from(manifest.k_repair);
        let symbol_size = i64::from(manifest.symbol_size);
        let min_viable = i64::from(manifest.min_viable_symbols);
        let mut client = self.get_client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin fountain tx: {e}")))?;
        // The manifest: idempotent on the (content_id, corpus_kind) PK. Never
        // evicted. `admitted_at` is the door's receipt instant, as on sqlite.
        tx.execute(
            "INSERT INTO cirislens.content_manifest \
             (content_id, corpus_kind, manifest_version, n_source, k_repair, \
              symbol_size, original_content_length, min_viable_symbols, \
              symbol_hashes, envelope, signature, signature_ml_dsa_65, pqc_key_id, \
              admitted_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
             ON CONFLICT (content_id, corpus_kind) DO NOTHING",
            &[
                &manifest.content_id,
                &manifest.corpus_kind,
                &manifest_version,
                &n_source,
                &k_repair,
                &symbol_size,
                &planned.original_content_length,
                &min_viable,
                &planned.symbol_hashes,
                &manifest.envelope,
                &manifest.signature,
                &manifest.signature_ml_dsa_65,
                &manifest.pqc_key_id,
                &planned.admitted_at,
            ],
        )
        .await
        .map_err(|e| Error::Backend(format!("insert content_manifest: {e}")))?;
        // Symbols: upsert by (content_id, symbol_id).
        for sym in planned.symbols {
            let symbol_id = i64::from(sym.symbol_id);
            let retention_priority = i16::from(sym.retention_priority);
            tx.execute(
                "INSERT INTO cirislens.content_symbols \
                 (content_id, symbol_id, retention_priority, symbol_bytes) \
                 VALUES ($1,$2,$3,$4) \
                 ON CONFLICT (content_id, symbol_id) DO UPDATE SET \
                   retention_priority = EXCLUDED.retention_priority, \
                   symbol_bytes = EXCLUDED.symbol_bytes",
                &[
                    &sym.content_id,
                    &symbol_id,
                    &retention_priority,
                    &sym.symbol_bytes,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("insert content_symbols: {e}")))?;
        }
        // An aggregated tier's provenance row (opaque aggregation_meta).
        if let Some(a) = &planned.aggregation {
            let agg_meta: &[u8] = &a.agg.aggregation_meta;
            tx.execute(
                "INSERT INTO cirislens.content_aggregation \
                 (aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                  member_commitment, aggregation_meta, aggregated_at_unix_ms) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7) \
                 ON CONFLICT (aggregate_content_id) DO NOTHING",
                &[
                    &a.agg.aggregate_content_id,
                    &a.agg.source_corpus_kind,
                    &a.aggregation_level,
                    &a.fan_in,
                    &a.agg.member_commitment,
                    &agg_meta,
                    &a.aggregated_at_unix_ms,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("insert content_aggregation: {e}")))?;
        }
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit fountain tx: {e}")))
    }
}

impl PostgresBackend {
    /// v61 (CIRISPersist#934) — run one attestation SELECT and map its rows,
    /// with the envelope bytes decoded (`op` names it in the error).
    async fn query_attestations(
        &self,
        op: &'static str,
        sql: &str,
        params: &[Box<dyn tokio_postgres::types::ToSql + Sync + Send>],
    ) -> Result<(Vec<crate::federation::Attestation>, u64), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(sql, &params_ref[..])
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("{op}: {e}")))?;
        let bytes = pg_envelope_bytes(&rows);
        let items = rows
            .into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, bytes))
    }
}

/// v61 (CIRISPersist#934) — the directory executor on postgres (the peer add,
/// the known-hash sighting, the purge write). Storage only: the decisions are
/// `federation::directory_admit`'s.
#[async_trait::async_trait]
impl crate::federation::directory_admit::DirectoryStore for PostgresBackend {
    async fn store_planned_peer_record(
        &self,
        planned: crate::federation::directory_admit::PlannedPeerRecord,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::directory_admit::{HeldPeerMeta, PeerMetaWrite};
        use crate::federation::Error;
        let (key, meta) = (&planned.key, &planned.meta);
        let roles_param: Option<&Vec<String>> = None;
        // v13.0.0 (CIRISPersist#365) — wire None ⇔ stored 'unregistered'.
        let consent_role_stored =
            crate::federation::types::consent_role::stored_from_wire(key.consent_role.as_deref());
        // v31.0.0 (#644) — registration_envelope is TEXT since V122.
        let registration_envelope_text =
            pg_envelope_text(&key.registration_envelope, "registration_envelope")?;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
        // v31.4.0 (CIRISPersist#682) — THIS node's admission position (V126),
        // read through `tx`, so the MAX and the INSERT are one snapshot.
        let admitted_at = self.next_key_serve_position(&tx).await?;
        tx.execute(
            "INSERT INTO cirislens.federation_keys (\
                key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                attestation_evidence, consent_role, admitted_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                       $17, $18, $19, $20) \
             ON CONFLICT (key_id) DO NOTHING",
            &[
                &key.key_id,
                &key.pubkey_ed25519_base64,
                &key.pubkey_ml_dsa_65_base64,
                &key.algorithm,
                &key.identity_type,
                &key.identity_ref,
                &key.valid_from,
                &key.valid_until,
                &registration_envelope_text,
                &planned.original_content_hash,
                &key.scrub_signature_classical,
                &key.scrub_signature_pqc,
                &key.scrub_key_id,
                &key.scrub_timestamp,
                &key.pqc_completed_at,
                &key.persist_row_hash,
                &roles_param,
                &key.attestation_evidence,
                &consent_role_stored,
                &admitted_at,
            ],
        )
        .await
        .map_err(|e| Error::Backend(format!("add_peer_record federation_keys: {e}")))?;
        let held_pubkey: Option<String> = tx
            .query_opt(
                "SELECT pubkey_ed25519_base64 FROM cirislens.federation_keys WHERE key_id = $1",
                &[&key.key_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("add_peer_record held pubkey: {e}")))?
            .map(|r| r.safe_get_with(0, Error::Backend))
            .transpose()?;
        let held_meta = match tx
            .query_opt(
                "SELECT transport_identity, removed_at \
                 FROM cirislens.federation_peer_metadata WHERE key_id = $1",
                &[&key.key_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("add_peer_record held peer_metadata: {e}")))?
        {
            Some(row) => Some(HeldPeerMeta {
                transport_identity: row.safe_get_with(0, Error::Backend)?,
                removed: row
                    .safe_get_with::<Option<chrono::DateTime<chrono::Utc>>, _, _, _>(
                        1,
                        Error::Backend,
                    )?
                    .is_some(),
            }),
            None => None,
        };
        let write = crate::federation::directory_admit::peer_record_held_verdict(
            &planned,
            held_pubkey.as_deref(),
            held_meta.as_ref(),
        )?;
        let sql = match write {
            PeerMetaWrite::Keep => None,
            PeerMetaWrite::ReAdd => Some(
                "UPDATE cirislens.federation_peer_metadata SET \
                    alias = NULL, trust = 'untrusted', notes = NULL, \
                    policy_blob = NULL, transport_identity = $2, \
                    removed_at = NULL, inserted_at = $3, updated_at = $3, \
                    persist_row_hash = $4 \
                 WHERE key_id = $1",
            ),
            PeerMetaWrite::Insert => Some(
                "INSERT INTO cirislens.federation_peer_metadata (\
                    key_id, alias, trust, notes, policy_blob, \
                    transport_identity, removed_at, inserted_at, updated_at, persist_row_hash\
                 ) VALUES ($1, NULL, 'untrusted', NULL, NULL, $2, NULL, $3, $3, $4)",
            ),
        };
        if let Some(sql) = sql {
            tx.execute(
                sql,
                &[
                    &key.key_id,
                    &meta.transport_identity,
                    &meta.inserted_at,
                    &meta.persist_row_hash,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("add_peer_record peer_metadata: {e}")))?;
        }
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit tx: {e}")))
    }

    async fn store_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // Upsert: the same hash arrives on every wrap of edge's re-sweep, and
        // the bump is what makes the eviction floor meaningful (#776).
        // MONOTONIC: execution order is not observation order, so an older
        // sighting applied late must not move the column back.
        client
            .execute(
                "INSERT INTO cirislens.known_wire_hashes \
                     (kind, content_hash, last_advertised_at, advertised_by) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (kind, content_hash) DO UPDATE SET \
                     last_advertised_at = EXCLUDED.last_advertised_at, \
                     advertised_by = EXCLUDED.advertised_by \
                 WHERE EXCLUDED.last_advertised_at \
                       > cirislens.known_wire_hashes.last_advertised_at",
                &[&kind, &content_hash, &now, &advertised_by],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("insert_known_wire_hash: {e}"))
            })?;
        Ok(())
    }

    async fn store_purge_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        // v62.0.3 (restored from the v61 line) — the header and every tombstone
        // are ONE transaction (Codex on PR #1057), the bytes-plane records
        // under the EXCLUSIVE lock every byte write takes shared from its
        // in-transaction tombstone read to its commit (#1070 item 3).
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;
        pg_lock_bytes_tombstones_exclusive(&tx, tombstones).await?;
        let e = execution;
        let record_count = i64::try_from(e.record_count).unwrap_or(i64::MAX);
        let n = tx
            .execute(
                "INSERT INTO cirislens.purge_executions (notice_id, selection_digest, \
                    claimant_key_id, record_count, notice_jcs, cosignatures_json, executed_by, \
                    origin, executed_at, admitted_at, finalized_at, legal_basis) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, clock_timestamp(), NULL, $10) \
                 ON CONFLICT (notice_id) DO NOTHING",
                &[
                    &e.notice_id,
                    &e.selection_digest,
                    &e.claimant_key_id,
                    &record_count,
                    &e.notice_jcs,
                    &e.cosignatures_json,
                    &e.executed_by,
                    &e.origin,
                    &e.executed_at,
                    &e.legal_basis,
                ],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_put_execution: {e}")))?;
        let stmt = tx
            .prepare(
                "INSERT INTO cirislens.purge_tombstones \
                    (notice_id, plane, record_ref, ordinal, derived_from) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (notice_id, plane, record_ref) DO NOTHING",
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge tombstone: {e}")))?;
        let mut inserted = Vec::with_capacity(tombstones.len());
        for t in tombstones {
            let ordinal = i64::try_from(t.ordinal).unwrap_or(i64::MAX);
            let k = tx
                .execute(
                    &stmt,
                    &[
                        &t.notice_id,
                        &t.plane.as_str(),
                        &t.record_ref,
                        &ordinal,
                        &t.derived_from,
                    ],
                )
                .await
                .map_err(|e| crate::federation::Error::Backend(format!("purge tombstone: {e}")))?;
            inserted.push(k > 0);
        }
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_put_execution: {e}")))?;
        Ok(crate::federation::steward_purge::PurgePutOutcome {
            header_inserted: n > 0,
            tombstones_inserted: inserted,
        })
    }
}

/// v61 (CIRISPersist#934) — the blob plane's executor on postgres (the chunk
/// floor's transaction, the stream plane's records). Storage only: the
/// decisions are `federation::blob_admit`'s.
#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobFloorStore for PostgresBackend {
    fn tombstone_plane_present(&self) -> bool {
        // v62.0.0 (slice E2b) — every store is the edition-2 baseline, which
        // carries the bytes-plane tombstone table: there is no schema without
        // it to answer for.
        true
    }

    #[cfg(test)]
    async fn pause_after_tombstone_precheck(&self) {
        self.test_hooks()
            .pause_if_armed(crate::store::test_hooks::BYTES_AFTER_TOMBSTONE_PRECHECK)
            .await;
    }

    async fn store_planned_chunk_batch(
        &self,
        batch: crate::federation::blob_admit::PlannedChunkBatch,
    ) -> Result<
        Vec<(usize, crate::federation::blob_admit::ItemAppended)>,
        crate::federation::BlobError,
    > {
        use crate::federation::blob_admit::{HeldStream, ItemAppended, StreamClaimWrite};
        use crate::federation::BlobError;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| {
                BlobError::Backend(format!("put_blob_chunk {what}: {e}"))
            }
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let mut tx = client.transaction().await.map_err(be("begin tx"))?;
        // §11.4 / I27 — a community bind runs under the community's
        // serialization boundary, like every other epoch-state operation.
        if let Some(b) = &batch.binding {
            lock_community_tx(&tx, &b.community_key_id).await?;
        }
        // v60.1.0 (#1070) — every item's tombstone lock, sorted, for the whole
        // batch; each item reads its tombstone again under it.
        let shas: Vec<[u8; 32]> = batch.rows.iter().map(|r| r.sha256).collect();
        pg_lock_bytes_tombstones(&tx, &shas, batch.tombstones.plane()).await?;
        // #837 (§12.9 / I41) — the STREAM's row, insert-if-absent in this
        // transaction, then judged. ON CONFLICT DO NOTHING waits on a
        // concurrent first append's transaction, and the SELECT that follows
        // is a new statement under READ COMMITTED, so the loser compares
        // against the winner's row.
        tx.execute(
            "INSERT INTO cirislens.federation_streams \
                (stream_id, cohort_scope, community_key_id, owner_key_id) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (stream_id) DO NOTHING",
            &[
                &batch.stream_id,
                &batch.cohort_scope,
                &batch.claim.community_key_id,
                &batch.claim.owner_key_id,
            ],
        )
        .await
        .map_err(be("stream row"))?;
        let head = tx
            .query_one(
                "SELECT cohort_scope, community_key_id, owner_key_id, \
                        (abandoned_at IS NOT NULL) AS abandoned \
                   FROM cirislens.federation_streams WHERE stream_id = $1",
                &[&batch.stream_id],
            )
            .await
            .map_err(be("stream head"))?;
        let held = HeldStream {
            cohort_scope: head.safe_get_with("cohort_scope", BlobError::Backend)?,
            community_key_id: head.safe_get_with("community_key_id", BlobError::Backend)?,
            owner_key_id: head.safe_get_with("owner_key_id", BlobError::Backend)?,
            abandoned: head.safe_get_with("abandoned", BlobError::Backend)?,
        };
        // A refusal drops `tx`, which rolls it back: nothing stored.
        if crate::federation::blob_admit::stream_claim_verdict(&batch, &held)?
            == StreamClaimWrite::Adopt
        {
            // The predicate makes two adopters resolve to one.
            let n = tx
                .execute(
                    "UPDATE cirislens.federation_streams SET owner_key_id = $2 \
                      WHERE stream_id = $1 AND owner_key_id IS NULL",
                    &[&batch.stream_id, &batch.claim.owner_key_id],
                )
                .await
                .map_err(be("stream adopt"))?;
            if n == 0 {
                return Err(crate::federation::blob_admit::foreign_stream(&batch, &held));
            }
        }
        let ctx = PgChunkTx {
            stream_id: &batch.stream_id,
            epoch_i64: batch.epoch_i64,
            scope: &batch.cohort_scope,
            tier: &batch.tier,
            owner_key_id: batch.claim.owner_key_id.as_deref(),
            group_key_id: batch.claim.community_key_id.as_deref(),
            binding: batch.binding.as_ref(),
            bind_as_declared: batch.bind_as_declared,
            stream_key: batch.claim.stream_key,
            tombstones: &batch.tombstones,
        };
        let mut appended = Vec::with_capacity(batch.rows.len());
        for row in &batch.rows {
            let sp = tx.savepoint("chunk_item").await.map_err(be("savepoint"))?;
            let got = pg_append_chunk_item(&sp, &ctx, row).await?;
            if matches!(got, ItemAppended::Ok) {
                sp.commit().await.map_err(be("release"))?;
            } else {
                // No blob row, no index row, no counter step, no binding.
                sp.rollback().await.map_err(be("rollback to savepoint"))?;
            }
            appended.push((row.slot, got));
        }
        // Nothing landed ⇒ nothing is written, the stream row either.
        if appended.iter().any(|(_, a)| matches!(a, ItemAppended::Ok)) {
            tx.commit().await.map_err(be("commit"))?;
        } else {
            let _ = tx.rollback().await;
        }
        Ok(appended)
    }

    async fn read_stream_chunk_hashes(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        pg_load_stream_chunk_hashes(&client, stream_id).await
    }

    async fn stream_manifests(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT DISTINCT manifest_sha256 FROM cirislens.federation_dag_chunks \
                  WHERE stream_id = $1 ORDER BY manifest_sha256",
                &[&stream_id],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("stream_manifests: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let m: Vec<u8> = r.safe_get_with("manifest_sha256", BlobError::Backend)?;
            out.push(<[u8; 32]>::try_from(m.as_slice()).map_err(|_| {
                BlobError::Backend("stream_manifests: a 32-byte manifest address".into())
            })?);
        }
        Ok(out)
    }

    async fn streams_of_manifest(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let be = |e: String| BlobError::Backend(format!("streams_of_manifest: {e}"));
        let client = self.get_client().await.map_err(|e| be(e.to_string()))?;
        client
            .query(
                "SELECT DISTINCT stream_id FROM cirislens.federation_dag_chunks \
                  WHERE manifest_sha256 = $1 ORDER BY stream_id",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| be(e.to_string()))?
            .iter()
            .map(|r| r.safe_get_with("stream_id", BlobError::Backend))
            .collect()
    }

    async fn stream_producer(
        &self,
        stream_id: &str,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let be = |e: String| BlobError::Backend(format!("stream_producer: {e}"));
        let client = self.get_client().await.map_err(|e| be(e.to_string()))?;
        client
            .query_opt(
                "SELECT producer_key_id FROM cirislens.federation_stream_sth \
                  WHERE stream_id = $1 ORDER BY tree_size DESC LIMIT 1",
                &[&stream_id],
            )
            .await
            .map_err(|e| be(e.to_string()))?
            .map(|r| r.safe_get_with("producer_key_id", BlobError::Backend))
            .transpose()
    }

    async fn store_stream_sth(
        &self,
        sth: crate::federation::blob_admit::PlannedSth<'_>,
    ) -> Result<Option<Vec<u8>>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let witness_value: serde_json::Value = serde_json::from_str(&sth.witness_json)
            .map_err(|e| BlobError::Backend(format!("put_stream_sth witness json: {e}")))?;
        let epoch_i64 = 0i64;
        let root = sth.sth.root_hash.to_vec();
        // v62.0.0 (PIN-fix2) — Verify's instant, back as the column's.
        let signed_at = crate::verify::utc::from_verify(sth.sth.timestamp)
            .map_err(|e| BlobError::Backend(format!("put_stream_sth: {e}")))?;
        let client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let inserted = client
            .execute(
                "INSERT INTO cirislens.federation_stream_sth (\
                    stream_id, tree_size, epoch, root_hash, signed_at, \
                    producer_key_id, signature_blob, witness_signatures\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (stream_id, tree_size) DO NOTHING",
                &[
                    &sth.stream_id,
                    &sth.tree_size_i64,
                    &epoch_i64,
                    &root,
                    &signed_at,
                    &sth.producer_key_id,
                    &sth.signature_blob,
                    &witness_value,
                ],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("put_stream_sth insert: {e}")))?;
        if inserted > 0 {
            return Ok(None);
        }
        client
            .query_one(
                "SELECT root_hash FROM cirislens.federation_stream_sth \
                  WHERE stream_id = $1 AND tree_size = $2",
                &[&sth.stream_id, &sth.tree_size_i64],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("put_stream_sth conflict re-read: {e}")))?
            .safe_get_with("root_hash", BlobError::Backend)
            .map(Some)
    }

    async fn store_delivery_receipt(
        &self,
        planned: crate::federation::blob_admit::PlannedReceipt<'_>,
    ) -> Result<crate::federation::blob_admit::ReceiptWrite, crate::federation::BlobError> {
        use crate::federation::blob_admit::ReceiptWrite;
        use crate::federation::BlobError;
        let be =
            |e: tokio_postgres::Error| BlobError::Backend(format!("put_delivery_receipt: {e}"));
        let r = planned.receipt;
        let root = r.chunk_root.to_vec();
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(be)?;
        let published: i64 = tx
            .query_one(
                "SELECT COUNT(*) AS n FROM cirislens.federation_stream_sth \
                  WHERE stream_id = $1 AND root_hash = $2 AND tree_size >= $3",
                &[&r.stream_id, &root, &planned.k_i64],
            )
            .await
            .map_err(be)?
            .safe_get_with("n", BlobError::Backend)?;
        if published == 0 {
            return Ok(ReceiptWrite::Unpublished);
        }
        let inserted = tx
            .execute(
                "INSERT INTO cirislens.federation_stream_delivery_receipts (\
                    stream_id, subscriber_key_id, epoch, k, chunk_root, \
                    signature_blob, received_at\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (stream_id, subscriber_key_id, k) DO NOTHING",
                &[
                    &r.stream_id,
                    &r.subscriber_key_id,
                    &planned.epoch_i64,
                    &planned.k_i64,
                    &root,
                    &planned.signature_blob,
                    &planned.received_at,
                ],
            )
            .await
            .map_err(be)?;
        if inserted == 0 {
            let held: Vec<u8> = tx
                .query_one(
                    "SELECT chunk_root FROM cirislens.federation_stream_delivery_receipts \
                      WHERE stream_id = $1 AND subscriber_key_id = $2 AND k = $3",
                    &[&r.stream_id, &r.subscriber_key_id, &planned.k_i64],
                )
                .await
                .map_err(be)?
                .safe_get_with("chunk_root", BlobError::Backend)?;
            return Ok(ReceiptWrite::Held(held));
        }
        tx.commit().await.map_err(be)?;
        Ok(ReceiptWrite::Inserted)
    }

    async fn store_stream_dek(
        &self,
        record: &crate::federation::StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("stream_dek_insert: {e}"))
        };
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        client
            .execute(
                "INSERT INTO cirislens.federation_stream_deks \
                    (stream_id, epoch, owner_key_id, cohort_scope, group_key_id, \
                     self_retention_wrap, supplied, room_epoch) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (stream_id, epoch) DO NOTHING",
                &[
                    &record.stream_id,
                    &epoch_i64,
                    &record.owner_key_id,
                    &record.cohort_scope,
                    &record.group_key_id,
                    &record.self_retention_wrap,
                    &record.supplied,
                    &record
                        .room_epoch
                        .map(|e| i64::try_from(e).unwrap_or(i64::MAX)),
                ],
            )
            .await
            .map_err(be)?;
        let row = client
            .query_one(
                &format!("{PG_STREAM_DEK_SELECT} WHERE d.stream_id = $1 AND d.epoch = $2"),
                &[&record.stream_id, &epoch_i64],
            )
            .await
            .map_err(be)?;
        pg_stream_dek_row(&row)
    }

    async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("stream_dek_put_grants: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let tx = client.transaction().await.map_err(be)?;
        let mut inserted = 0usize;
        for w in wraps {
            inserted += tx
                .execute(
                    "INSERT INTO cirislens.federation_stream_dek_grants (\
                        stream_id, epoch, sealer_key_id, recipient_key_id, wrap_algorithm, \
                        wrapped_dek, cohort_scope\
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                     ON CONFLICT (stream_id, epoch, sealer_key_id, recipient_key_id) DO NOTHING",
                    &[
                        &stream_id,
                        &ep,
                        &sealer_key_id,
                        &w.recipient_key_id,
                        &w.wrap_algorithm,
                        &w.wrapped_dek,
                        &cohort_scope,
                    ],
                )
                .await
                .map_err(be)? as usize;
        }
        tx.commit().await.map_err(be)?;
        Ok(inserted)
    }
}

/// v61 (CIRISPersist#934) — the blob writes' half of the blob plane's
/// executor on postgres.
#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobWriteStore for PostgresBackend {
    fn blob_admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        self.admission_gate()
    }

    async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        // v62.0.0 (wave T2) — the reap of a refused edition-2 claim's bytes.
        Self::delete_blob_unless_claimed(self, sha256).await
    }

    async fn store_planned_blob(
        &self,
        planned: crate::federation::blob_admit::PlannedBlob,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobError;
        let door = planned.door;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| BlobError::Backend(format!("{door} {what}: {e}"))
        };
        #[cfg(test)]
        let inject_association_fault = self
            .test_hooks()
            .fail_if_armed("store_blob_local_association")
            .is_err();
        let r = &planned.row;
        let sha_vec = r.sha256.to_vec();
        {
            let mut client = self
                .get_client()
                .await
                .map_err(|e| BlobError::Backend(e.to_string()))?;
            let tx = client.transaction().await.map_err(be("begin tx"))?;
            // §11.4 / I27 — a community bind runs under the community's
            // serialization boundary.
            if let Some(b) = &planned.binding {
                lock_community_tx(&tx, &b.community_key_id).await?;
            }
            // v60.1.0 (#1070) — the tombstone again, under the write.
            pg_refuse_tombstoned_at_write(&tx, &[r.sha256], &planned.tombstones).await?;
            #[cfg(test)]
            self.test_hooks()
                .pause_if_armed(crate::store::test_hooks::BYTES_INSIDE_THE_WRITE)
                .await;
            // #846 (§5) / #984 (V177) — the row records its author and group;
            // first write wins on the address.
            tx.execute(
                "INSERT INTO cirislens.federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                    cohort_scope, crypto_tier, author_key_id, group_key_id\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (sha256) DO NOTHING",
                &[
                    &sha_vec,
                    &r.storage_kind,
                    &r.bytes_inline,
                    &r.external_ref,
                    &r.size_bytes,
                    &r.media_type,
                    &r.cohort_scope,
                    &r.tier,
                    &r.author_key_id,
                    &r.group_key_id,
                ],
            )
            .await
            .map_err(be("insert"))?;
            if planned.associate {
                #[cfg(test)]
                if inject_association_fault {
                    return Err(BlobError::Backend(
                        "store_blob_local association: injected fault".into(),
                    ));
                }
                tx.execute(
                    "INSERT INTO cirislens.federation_blob_associations \
                        (sha256, cohort_scope, group_key_id) VALUES ($1, $2, COALESCE($3, '')) \
                     ON CONFLICT DO NOTHING",
                    &[&sha_vec, &r.cohort_scope, &r.group_key_id],
                )
                .await
                .map_err(be("association"))?;
            }
            if let Some(b) = &planned.binding {
                let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
                // #848 — the minter is the AUTHOR, as declared (§11).
                tx.execute(
                    "INSERT INTO cirislens.federation_community_blob_epoch \
                        (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (at_rest_sha256) DO NOTHING",
                    &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
                )
                .await
                .map_err(be("bind"))?;
            }
            // v62.0.0 (T2-fix11; CC 6.1.3) — no claim row here: a holding
            // claim is the composite edition-2 statement the door admits
            // after this commits (`blob_admit::put_blob_planned`).
            tx.commit().await.map_err(be("commit"))?;
        }
        Ok(())
    }

    async fn store_planned_announcement(
        &self,
        planned: crate::federation::blob_admit::PlannedAnnouncement,
    ) -> Result<bool, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let sha_vec = planned.sha256.to_vec();
        {
            let mut client = self
                .get_client()
                .await
                .map_err(|e| BlobError::Backend(e.to_string()))?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| BlobError::Backend(format!("begin tx: {e}")))?;
            if planned.needs_binding {
                // #833 — an evicted binding is an eviction RECORD, not a bound
                // row; a bound row's community is locked for the announce.
                let bound = tx
                    .query_opt(
                        "SELECT community_key_id FROM cirislens.federation_community_blob_epoch \
                          WHERE at_rest_sha256 = $1 AND evicted_at IS NULL",
                        &[&sha_vec],
                    )
                    .await
                    .map_err(|e| BlobError::Backend(format!("announce: {e}")))?;
                let Some(row) = bound else {
                    let _ = tx.rollback().await;
                    return Ok(false);
                };
                let community: String =
                    row.safe_get_with("community_key_id", BlobError::Backend)?;
                lock_community_tx(&tx, &community).await?;
            }
            // §11.5 / I28 — an announcement never stores.
            let held: bool = tx
                .query_one(
                    "SELECT (EXISTS(SELECT 1 FROM cirislens.federation_blobs WHERE sha256 = $1) \
                        AND ($2 OR EXISTS(SELECT 1 FROM cirislens.federation_community_blob_epoch \
                                           WHERE at_rest_sha256 = $1 AND evicted_at IS NULL))) AS h",
                    &[&sha_vec, &(!planned.needs_binding)],
                )
                .await
                .map_err(|e| BlobError::Backend(format!("announce: {e}")))?
                .safe_get_with("h", BlobError::Backend)?;
            if !held {
                let _ = tx.rollback().await;
                return Ok(false);
            }
            // #846 (§5) — a row the cascade could not attribute takes the
            // announcer's key; a recorded author is never overwritten.
            tx.execute(
                "UPDATE cirislens.federation_blobs SET author_key_id = $2 \
                  WHERE sha256 = $1 AND author_key_id IS NULL",
                &[&sha_vec, &planned.author_key_id],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("announce author: {e}")))?;
            // v62.0.0 (E8-fix2; T2-fix11) — no claim row: the claim is a
            // `custody` statement admitted after this commits.
            tx.commit()
                .await
                .map_err(|e| BlobError::Backend(format!("commit blob+attestation: {e}")))?;
        }
        Ok(true)
    }

    async fn store_planned_dag(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobError;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| {
                BlobError::Backend(format!("put_blob_chunks {what}: {e}"))
            }
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(be("begin tx"))?;
        // v60.1.0 (#1070) — every row's tombstone again, under the write.
        let shas: Vec<[u8; 32]> = planned.rows.iter().map(|r| r.sha256).collect();
        pg_refuse_tombstoned_at_write(&tx, &shas, &planned.tombstones).await?;
        let media_type_null: Option<String> = None;
        for row in &planned.rows {
            tx.execute(
                "INSERT INTO cirislens.federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type\
                 ) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (sha256) DO NOTHING",
                &[
                    &row.sha256.to_vec(),
                    &row.storage_kind,
                    &row.bytes_inline,
                    &row.external_ref,
                    &row.size_bytes,
                    &media_type_null,
                ],
            )
            .await
            .map_err(be("insert"))?;
        }
        pg_insert_dag_links(&tx, &planned).await?;
        tx.commit().await.map_err(be("commit"))
    }

    async fn store_planned_dag_over_held(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobError;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| {
                BlobError::Backend(format!("put_dag_manifest_over_held {what}: {e}"))
            }
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(be("begin"))?;
        for (idx, (chunk_sha, size)) in planned.held_chunks.iter().enumerate() {
            // FOR SHARE: a chunk row cannot leave under the finalize.
            let held = tx
                .query_opt(
                    "SELECT storage_kind, crypto_tier, size_bytes \
                     FROM cirislens.federation_blobs WHERE sha256 = $1 FOR SHARE",
                    &[&chunk_sha.to_vec()],
                )
                .await
                .map_err(be("read chunk"))?
                .map(|r| -> Result<(String, String, i64), BlobError> {
                    Ok((
                        r.safe_get_with("storage_kind", BlobError::Backend)?,
                        r.safe_get_with("crypto_tier", BlobError::Backend)?,
                        r.safe_get_with("size_bytes", BlobError::Backend)?,
                    ))
                })
                .transpose()?;
            crate::federation::blob_admit::held_dag_chunk_verdict(idx, chunk_sha, *size, held)?;
        }
        // v60.1.0 (#1070) — the tombstones again, under the write: the
        // manifest's own and every chunk's.
        let shas: Vec<[u8; 32]> = planned
            .rows
            .iter()
            .map(|r| r.sha256)
            .chain(planned.held_chunks.iter().map(|(c, _)| *c))
            .collect();
        pg_refuse_tombstoned_at_write(&tx, &shas, &planned.tombstones).await?;
        let media_type_null: Option<String> = None;
        for row in &planned.rows {
            tx.execute(
                "INSERT INTO cirislens.federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type\
                 ) VALUES ($1, $2, $3, NULL, $4, $5) \
                 ON CONFLICT (sha256) DO NOTHING",
                &[
                    &row.sha256.to_vec(),
                    &row.storage_kind,
                    &row.bytes_inline,
                    &row.size_bytes,
                    &media_type_null,
                ],
            )
            .await
            .map_err(be("insert"))?;
        }
        pg_insert_dag_links(&tx, &planned).await?;
        tx.commit().await.map_err(be("commit"))
    }

    async fn store_planned_seal(
        &self,
        planned: crate::federation::blob_admit::PlannedSeal,
    ) -> Result<crate::federation::blob_admit::SealWrite, crate::federation::BlobError> {
        use crate::federation::blob_admit::SealWrite;
        use crate::federation::BlobError;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| {
                BlobError::Backend(format!("seal_stream_with_scope {what}: {e}"))
            }
        };
        let p = &planned;
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let tx = client.transaction().await.map_err(be("begin tx"))?;
        if let Some(b) = &p.binding {
            lock_community_tx(&tx, &b.community_key_id).await?;
        }
        // #954 — an abandoned stream is never sealed.
        let abandoned = tx
            .query_opt(
                "SELECT (abandoned_at IS NOT NULL) AS a FROM cirislens.federation_streams \
                  WHERE stream_id = $1",
                &[&p.stream_id],
            )
            .await
            .map_err(be("head"))?
            .map(|r| r.safe_get_with::<bool, _, _, _>("a", BlobError::Backend))
            .transpose()?
            .unwrap_or(false);
        if abandoned {
            let _ = tx.rollback().await;
            return Ok(SealWrite::Abandoned);
        }
        // §12.3 — the stream must still hold the chunks the manifest was
        // built over.
        let count: i64 = tx
            .query_one(
                "SELECT COUNT(*) AS n FROM cirislens.federation_stream_chunks WHERE stream_id = $1",
                &[&p.stream_id],
            )
            .await
            .map_err(be("count"))?
            .safe_get_with("n", BlobError::Backend)?;
        if count != p.expected_chunks {
            let _ = tx.rollback().await;
            return Ok(SealWrite::StreamMoved(count));
        }
        let sha_vec = p.spec.sha256.to_vec();
        let group = &p.spec.group_key_id;
        // #846 (§5) — the manifest's author is the stream's owner, read in
        // this transaction (NULL for an unclaimed stream).
        tx.execute(
            "INSERT INTO cirislens.federation_blobs (\
                sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                cohort_scope, crypto_tier, author_key_id, group_key_id\
             ) VALUES ($1, 'chunk_dag', $2, NULL, $3, $4, $5, $6, \
                       (SELECT owner_key_id FROM cirislens.federation_streams WHERE stream_id = $7), \
                       $8) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                &sha_vec,
                &p.spec.body,
                &p.size_bytes,
                &p.media_type,
                &p.cohort_scope,
                &p.tier,
                &p.stream_id,
                group,
            ],
        )
        .await
        .map_err(be("manifest insert"))?;
        if let Some(b) = &p.binding {
            let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
            // #848 — current-and-enabled against the MINTER's own state.
            let n = tx
                .execute(
                    "INSERT INTO cirislens.federation_community_blob_epoch \
                        (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                     SELECT $1, $2, $3, $4 \
                      WHERE EXISTS (SELECT 1 FROM cirislens.federation_community_dek \
                                     WHERE community_key_id = $2 AND minter_key_id = $3 AND epoch = $4 \
                                       AND key_state = 'enabled') \
                        AND $4 = COALESCE((SELECT epoch FROM cirislens.federation_community_dek_epoch \
                                            WHERE community_key_id = $2 AND minter_key_id = $3), 0) \
                     ON CONFLICT (at_rest_sha256) DO NOTHING",
                    &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
                )
                .await
                .map_err(be("bind"))?;
            let already: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM cirislens.federation_community_blob_epoch \
                                    WHERE at_rest_sha256 = $1 AND community_key_id = $2 \
                                      AND minter_key_id = $3 AND epoch = $4) AS b",
                    &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
                )
                .await
                .map_err(be("bind check"))?
                .safe_get_with("b", BlobError::Backend)?;
            if n == 0 && !already {
                let _ = tx.rollback().await;
                return Ok(SealWrite::EpochMoved);
            }
        }
        // #954 — a v3 root's children, one transaction with the root.
        for c in &p.spec.children {
            let child_sha = c.sha256.to_vec();
            let len = i64::try_from(c.body.len()).unwrap_or(i64::MAX);
            let idx = i64::try_from(c.index).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO cirislens.federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                    cohort_scope, crypto_tier, author_key_id, group_key_id\
                 ) VALUES ($1, 'inline', $2, NULL, $3, NULL, $4, $5, \
                           (SELECT owner_key_id FROM cirislens.federation_streams WHERE stream_id = $6), \
                           $7) \
                 ON CONFLICT (sha256) DO NOTHING",
                &[
                    &child_sha,
                    &c.body,
                    &len,
                    &p.cohort_scope,
                    &p.tier,
                    &p.stream_id,
                    group,
                ],
            )
            .await
            .map_err(be("child insert"))?;
            if let Some(b) = &p.binding {
                let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
                tx.execute(
                    "INSERT INTO cirislens.federation_community_blob_epoch \
                        (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (at_rest_sha256) DO NOTHING",
                    &[&child_sha, &b.community_key_id, &b.minter_key_id, &ep],
                )
                .await
                .map_err(be("child bind"))?;
            }
            tx.execute(
                "INSERT INTO cirislens.federation_manifest_children \
                    (root_sha256, child_index, child_sha256) VALUES ($1, $2, $3) \
                 ON CONFLICT (root_sha256, child_index) DO NOTHING",
                &[&sha_vec, &idx, &child_sha],
            )
            .await
            .map_err(be("child relation"))?;
        }
        // v53.1.0 (#979) — the manifest's chunks, from the stream's own rows.
        tx.execute(
            "INSERT INTO cirislens.federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
             SELECT $1, seq, chunk_sha, stream_id FROM cirislens.federation_stream_chunks \
             WHERE stream_id = $2 ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
            &[&sha_vec, &p.stream_id],
        )
        .await
        .map_err(be("dag chunk links"))?;
        tx.execute(
            "UPDATE cirislens.federation_stream_chunks SET sealed_at = NOW() WHERE stream_id = $1",
            &[&p.stream_id],
        )
        .await
        .map_err(be("sealed_at"))?;
        tx.commit().await.map_err(be("commit"))?;
        Ok(SealWrite::Sealed)
    }
}

/// v61 (CIRISPersist#934) — Codex r2 on #1065: a DAG manifest's chunk
/// relation, written in its row's transaction.
async fn pg_insert_dag_links(
    tx: &tokio_postgres::Transaction<'_>,
    planned: &crate::federation::blob_admit::PlannedDag,
) -> Result<(), crate::federation::BlobError> {
    if let Some(m) = planned.manifest_sha() {
        let m = m.to_vec();
        for (seq, chunk) in &planned.links {
            tx.execute(
                "INSERT INTO cirislens.federation_dag_chunks \
                     (manifest_sha256, seq, chunk_sha256, stream_id) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
                &[&m, seq, chunk, &planned.link_stream],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("dag chunk link: {e}")))?;
        }
    }
    Ok(())
}

/// v61 (CIRISPersist#934, S4b) — the transport-destination executor on
/// postgres. Storage only: the decisions are `federation::transport_admit`'s.
#[async_trait::async_trait]
impl crate::federation::transport_admit::TransportStore for PostgresBackend {
    async fn store_planned_destination(
        &self,
        planned: crate::federation::transport_admit::PlannedDestination<'_>,
    ) -> Result<(), crate::federation::Error> {
        let destination = planned.destination;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // #443 route-table put: keyed on (occ, kind) — `destination` is
        // payload — and GUARDED monotonic on (epoch, asserted_at)
        // lexicographic. A stale assertion is a silent no-op.
        //
        // v21.4.0 (CIRISPersist#515) — SIGNED WINS THE SHARED KEY: an
        // unsigned writer never demotes a signed row (signature columns
        // preserved unconditionally; a content-CHANGING unsigned write
        // against a signed row is a silent no-op). See the sqlite twin's
        // comment for the full rationale.
        // v21.17.1 (CIRISPersist#541) — the preserve set must equal the
        // VERIFIED set: `verify_signed_transport_destination` checks nine
        // fields, so on a signed row an unsigned writer may advance only
        // `last_seen_at`. See the sqlite guard for the full rationale.
        let provenance_token = destination.binding_provenance.as_str();
        let epoch = planned.epoch_i64;
        // v36.0.0 (#668) — serve position (V130). The unsigned door stamps it
        // on INSERT and re-stamps only through the `signature IS NULL` arm:
        // on a SIGNED row this door may advance ONLY `last_seen_at` (advisory
        // liveness, outside the verifier's nine fields), and re-serving the
        // signed stream on every liveness ping would churn it for content no
        // verifier covers.
        let admitted_at = self
            .next_plane_position(&client, "transport_destinations")
            .await?;
        client
            .execute(
                "INSERT INTO cirislens.transport_destinations \
                    (occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                     transport_ed25519_pubkey_base64, transport_x25519_pubkey_base64, \
                     binding_provenance, epoch, retired_at, \
                     attesting_key_id, signed_envelope, signature, admitted_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, NULL, NULL, $11) \
                 ON CONFLICT (occurrence_key_id, transport_kind) \
                 DO UPDATE SET destination = \
                        CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.destination \
                        ELSE cirislens.transport_destinations.destination END, \
                    asserted_at = \
                        CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.asserted_at \
                        ELSE cirislens.transport_destinations.asserted_at END, \
                    last_seen_at = EXCLUDED.last_seen_at, \
                    transport_ed25519_pubkey_base64 = \
                        CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.transport_ed25519_pubkey_base64 \
                        ELSE cirislens.transport_destinations.transport_ed25519_pubkey_base64 END, \
                    transport_x25519_pubkey_base64 = \
                        CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.transport_x25519_pubkey_base64 \
                        ELSE cirislens.transport_destinations.transport_x25519_pubkey_base64 END, \
                    binding_provenance = \
                        CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.binding_provenance \
                        ELSE cirislens.transport_destinations.binding_provenance END, \
                    epoch = CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.epoch ELSE cirislens.transport_destinations.epoch END, \
                    retired_at = CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.retired_at \
                        ELSE cirislens.transport_destinations.retired_at END, \
                    admitted_at = CASE WHEN cirislens.transport_destinations.signature IS NULL \
                        THEN EXCLUDED.admitted_at \
                        ELSE cirislens.transport_destinations.admitted_at END, \
                    attesting_key_id = cirislens.transport_destinations.attesting_key_id, \
                    signed_envelope = cirislens.transport_destinations.signed_envelope, \
                    signature = cirislens.transport_destinations.signature \
                 WHERE (EXCLUDED.epoch > cirislens.transport_destinations.epoch \
                    OR (EXCLUDED.epoch = cirislens.transport_destinations.epoch \
                        AND EXCLUDED.asserted_at > cirislens.transport_destinations.asserted_at)) \
                   AND (cirislens.transport_destinations.signature IS NULL \
                    OR (EXCLUDED.destination = cirislens.transport_destinations.destination \
                        AND COALESCE(EXCLUDED.transport_ed25519_pubkey_base64, '') \
                            = COALESCE(cirislens.transport_destinations.transport_ed25519_pubkey_base64, '') \
                        AND COALESCE(EXCLUDED.transport_x25519_pubkey_base64, '') \
                            = COALESCE(cirislens.transport_destinations.transport_x25519_pubkey_base64, '')))",
                &[
                    &destination.occurrence_key_id,
                    &destination.transport_kind,
                    &destination.destination,
                    &destination.asserted_at,
                    &destination.last_seen_at,
                    &destination.transport_ed25519_pubkey_base64,
                    &destination.transport_x25519_pubkey_base64,
                    &provenance_token,
                    &epoch,
                    &destination.retired_at,
                    &admitted_at,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("put_transport_destination: {e}"))
            })?;
        Ok(())
    }
}

/// v61 (CIRISPersist#934, S4b) — the identity-occurrence executor on
/// postgres. Storage only: the decisions are `federation::occurrence_admit`'s.
#[async_trait::async_trait]
impl crate::federation::occurrence_admit::OccurrenceStore for PostgresBackend {
    async fn store_planned_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<crate::federation::occurrence_admit::OccurrenceWrite, crate::federation::Error>
    {
        let crate::federation::occurrence_admit::PlannedOccurrence {
            row,
            enc_x25519,
            enc_ml_kem,
            transport_binding_json,
            signed,
            roster_row: _,
        } = planned;
        let signed = signed.ok_or_else(|| {
            crate::federation::Error::Backend("store_planned_occurrence: no signature".into())
        })?;
        let signed_envelope_text = pg_envelope_text(&signed.signed_envelope, "signed_envelope")?;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(|e| {
            crate::federation::Error::Backend(format!("put_identity_occurrence tx: {e}"))
        })?;
        // v36.0.0 (#668) — THIS node's serve position (V130), read through
        // `tx`; v52.0.0 (#930) — the history row in the same statement,
        // whether or not the last-signed-wins upsert takes the record.
        let admitted_at = self
            .next_plane_position(&tx, "federation_identity_occurrences")
            .await?;
        let applied: i64 = tx
            .query_one(
                "WITH hist AS (\
                    INSERT INTO cirislens.federation_identity_occurrence_history (\
                        identity_key_id, occurrence_key_id, asserted_at, valid_until, \
                        attesting_key_id, signed_envelope, signature\
                    ) VALUES ($1, $2, $5, $6, $10, $11, $12) ON CONFLICT DO NOTHING\
                 ), up AS (\
                 INSERT INTO cirislens.federation_identity_occurrences (\
                    identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, \
                    attesting_key_id, signed_envelope, signature, transport_binding, \
                    admitted_at\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
                 ON CONFLICT (identity_key_id, occurrence_key_id) DO UPDATE SET \
                    device_class = EXCLUDED.device_class, \
                    hardware_attestation = EXCLUDED.hardware_attestation, \
                    asserted_at = EXCLUDED.asserted_at, \
                    valid_until = EXCLUDED.valid_until, \
                    persist_row_hash = EXCLUDED.persist_row_hash, \
                    pubkey_x25519_base64 = EXCLUDED.pubkey_x25519_base64, \
                    pubkey_ml_kem_768_base64 = EXCLUDED.pubkey_ml_kem_768_base64, \
                    attesting_key_id = EXCLUDED.attesting_key_id, \
                    signed_envelope = EXCLUDED.signed_envelope, \
                    signature = EXCLUDED.signature, \
                    transport_binding = EXCLUDED.transport_binding, \
                    admitted_at = EXCLUDED.admitted_at \
                 WHERE EXCLUDED.asserted_at > cirislens.federation_identity_occurrences.asserted_at \
                 RETURNING 1) SELECT COUNT(*) FROM up",
                &[
                    &row.identity_key_id,
                    &row.occurrence_key_id,
                    &row.device_class,
                    &row.hardware_attestation,
                    &row.asserted_at,
                    &row.valid_until,
                    &row.persist_row_hash,
                    &enc_x25519,
                    &enc_ml_kem,
                    &signed.attesting_key_id,
                    &signed_envelope_text,
                    &signed.signature_json,
                    &transport_binding_json,
                    &admitted_at,
                ],
            )
            .await
            .and_then(|r| r.try_get::<_, i64>(0))
            .map_err(|e| {
                // v62.0.0 (wave GC4) — SQLSTATE, not the "db error" text; a
                // parent not held waits (`pg_fk_link_unheld`).
                pg_fk_link_unheld(
                    &e,
                    "identity_occurrence",
                    &[
                        row.identity_key_id.as_str(),
                        row.occurrence_key_id.as_str(),
                        signed.attesting_key_id.as_str(),
                    ],
                )
                .unwrap_or_else(|| {
                    crate::federation::Error::Backend(format!(
                        "insert identity_occurrence: {}",
                        pg_error_detail(&e)
                    ))
                })
            })?;
        // v58.0.0 (#991) — the pair's `identity:occurrence:v1` row follows the
        // current signed occurrence, in this transaction.
        pg_sync_occurrence_row(&tx, &row.identity_key_id, &row.occurrence_key_id).await?;
        tx.commit().await.map_err(|e| {
            crate::federation::Error::Backend(format!("put_identity_occurrence commit: {e}"))
        })?;
        let row_id: Option<String> = if applied == 0 || !pg_key_plane_present(&**client).await? {
            None
        } else {
            match client
                .query_opt(
                    "SELECT attestation_id FROM cirislens.federation_identity_occurrences \
                      WHERE identity_key_id = $1 AND occurrence_key_id = $2",
                    &[&row.identity_key_id, &row.occurrence_key_id],
                )
                .await
                .map_err(|e| {
                    crate::federation::Error::Backend(format!("occurrence row pointer: {e}"))
                })? {
                Some(r) => r.safe_get_with(0, crate::federation::Error::Backend)?,
                None => None,
            }
        };
        Ok(crate::federation::occurrence_admit::OccurrenceWrite {
            applied: applied > 0,
            row_id,
        })
    }
}

impl PostgresBackend {
    /// v62.0.0 (wave O1; C1's atomic genesis import) — **the edition-2
    /// bind's writes, inside the caller's transaction** `tx`: the
    /// last-signed-wins upsert (strictly newer `asserted_at` only, at a
    /// fresh serve position; `signature` NULL, the statements in
    /// `signed_envelope`) and its #930 history row whether or not it
    /// applied. No transaction of its own, no commit, nothing after: the
    /// caller runs `occurrence_admit::after_edition2_occurrence` once its
    /// transaction commits. Returns whether the upsert took the record.
    ///
    /// # Errors
    /// No author in `planned`; the envelope's encoding; storage faults (an
    /// FK miss is `InvalidArgument`).
    pub(crate) async fn pg_store_edition2_occurrence<C>(
        &self,
        tx: &C,
        planned: &crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<bool, crate::federation::Error>
    where
        C: deadpool_postgres::GenericClient + Sync,
    {
        let row = &planned.row;
        let signed = planned.signed.as_ref().ok_or_else(|| {
            crate::federation::Error::Backend("store_edition2_occurrence: no author".into())
        })?;
        let signed_envelope_text = pg_envelope_text(&signed.signed_envelope, "signed_envelope")?;
        let admitted_at = self
            .next_plane_position(tx, "federation_identity_occurrences")
            .await?;
        let applied: i64 = tx
            .query_one(
                "WITH hist AS (\
                    INSERT INTO cirislens.federation_identity_occurrence_history (\
                        identity_key_id, occurrence_key_id, asserted_at, valid_until, \
                        attesting_key_id, signed_envelope, signature\
                    ) VALUES ($1, $2, $5, $6, $10, $11, NULL) ON CONFLICT DO NOTHING\
                 ), up AS (\
                 INSERT INTO cirislens.federation_identity_occurrences (\
                    identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, \
                    attesting_key_id, signed_envelope, signature, transport_binding, \
                    admitted_at\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL, $12, $13) \
                 ON CONFLICT (identity_key_id, occurrence_key_id) DO UPDATE SET \
                    device_class = EXCLUDED.device_class, \
                    hardware_attestation = EXCLUDED.hardware_attestation, \
                    asserted_at = EXCLUDED.asserted_at, \
                    valid_until = EXCLUDED.valid_until, \
                    persist_row_hash = EXCLUDED.persist_row_hash, \
                    pubkey_x25519_base64 = EXCLUDED.pubkey_x25519_base64, \
                    pubkey_ml_kem_768_base64 = EXCLUDED.pubkey_ml_kem_768_base64, \
                    attesting_key_id = EXCLUDED.attesting_key_id, \
                    signed_envelope = EXCLUDED.signed_envelope, \
                    signature = NULL, \
                    transport_binding = EXCLUDED.transport_binding, \
                    admitted_at = EXCLUDED.admitted_at \
                 WHERE EXCLUDED.asserted_at > cirislens.federation_identity_occurrences.asserted_at \
                    OR (EXCLUDED.asserted_at = cirislens.federation_identity_occurrences.asserted_at \
                        AND (EXCLUDED.signed_envelope::jsonb ->> 'edition2_row_id') \
                            < (cirislens.federation_identity_occurrences.signed_envelope::jsonb \
                               ->> 'edition2_row_id')) \
                 RETURNING 1) SELECT COUNT(*) FROM up",
                &[
                    &row.identity_key_id,
                    &row.occurrence_key_id,
                    &row.device_class,
                    &row.hardware_attestation,
                    &row.asserted_at,
                    &row.valid_until,
                    &row.persist_row_hash,
                    &planned.enc_x25519,
                    &planned.enc_ml_kem,
                    &signed.attesting_key_id,
                    &signed_envelope_text,
                    &planned.transport_binding_json,
                    &admitted_at,
                ],
            )
            .await
            .and_then(|r| r.try_get::<_, i64>(0))
            .map_err(|e| {
                // v62.0.0 (wave GC4) — SQLSTATE, not the "db error" text; a
                // parent not held waits (`pg_fk_link_unheld`).
                pg_fk_link_unheld(
                    &e,
                    "identity_occurrence",
                    &[
                        row.identity_key_id.as_str(),
                        row.occurrence_key_id.as_str(),
                        signed.attesting_key_id.as_str(),
                    ],
                )
                .unwrap_or_else(|| {
                    crate::federation::Error::Backend(format!(
                        "insert edition-2 identity_occurrence: {}",
                        pg_error_detail(&e)
                    ))
                })
            })?;
        // v62.0.0 (wave O1; the CC 2.7 ruling) — the bind's roster receipt,
        // landed (the door's landing, or a genesis seat binding: landed by
        // definition). First-seen and first-settled win.
        if let Some((rid, identity)) = &planned.roster_row {
            let at = crate::host::clock::now();
            let backend = |e: tokio_postgres::Error| {
                crate::federation::Error::Backend(format!("edition-2 roster receipt: {e}"))
            };
            tx.execute(
                "INSERT INTO cirislens.ceg_roster_proposals \
                 (row_id, identity_key_id, received_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (row_id) DO NOTHING",
                &[rid, identity, &at],
            )
            .await
            .map_err(backend)?;
            tx.execute(
                "UPDATE cirislens.ceg_roster_proposals \
                    SET settled_at = $2, outcome = 'lands_quorum' \
                  WHERE row_id = $1 AND settled_at IS NULL",
                &[rid, &at],
            )
            .await
            .map_err(backend)?;
        }
        Ok(applied > 0)
    }
}

/// v61 (CIRISPersist#934, S4b) — the group supersede executor on postgres.
/// Storage only: the decisions are `federation::group_supersede_admit`'s.
#[async_trait::async_trait]
impl crate::federation::group_supersede_admit::GroupSupersedeStore for PostgresBackend {}

/// v61 (CIRISPersist#934, S4b) — the family executor on postgres. Storage
/// only: the decisions are `federation::family_admit`'s.
#[async_trait::async_trait]
impl crate::federation::family_admit::FamilyStore for PostgresBackend {
    async fn store_planned_family(
        &self,
        row: crate::federation::types::Family,
    ) -> Result<(), crate::federation::Error> {
        let members_value = serde_json::to_value(&row.members)
            .map_err(|e| crate::federation::Error::Backend(format!("members serialize: {e}")))?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v36.0.0 (#668) — THIS node's serve position (V130).
        let admitted_at = self
            .next_plane_position(&client, "federation_families")
            .await?;
        client
            .execute(
                "INSERT INTO cirislens.federation_families (\
                    family_key_id, family_name, members, founded_at, \
                    consensus_protocol, consensus_protocol_entrenched, persist_row_hash, \
                    admitted_at, dissolved_at, prev_head_digest, charter_digest\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &row.family_key_id,
                    &row.family_name,
                    &members_value,
                    &row.founded_at,
                    &row.consensus_protocol,
                    &row.consensus_protocol_entrenched,
                    &row.persist_row_hash,
                    &admitted_at,
                    &row.dissolved_at,
                    &row.prev_head_digest,
                    &row.charter_digest,
                ],
            )
            .await
            .map_err(|e| {
                // v62.0.0 (wave GC4) — SQLSTATE, not the "db error" text; a
                // parent not held waits (`pg_fk_link_unheld`).
                pg_fk_link_unheld(&e, "family", &[row.family_key_id.as_str()]).unwrap_or_else(
                    || {
                        crate::federation::Error::Backend(format!(
                            "insert family: {}",
                            pg_error_detail(&e)
                        ))
                    },
                )
            })?;
        Ok(())
    }

    async fn store_family_signature(
        &self,
        planned: crate::federation::family_admit::PlannedFamilySignature,
    ) -> Result<(), crate::federation::Error> {
        let supersede_proof_value = pg_supersede_proof_value(planned.supersede_proof.as_ref())?;
        let cosignatures_value = serde_json::to_value(&planned.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v36.0.0 (#668) — attaching the authority signature makes the row
        // VISIBLE to the signed serve cursor: the serve position is re-stamped.
        let admitted_at = self
            .next_plane_position(&client, "federation_families")
            .await?;
        client
            .execute(
                "UPDATE cirislens.federation_families \
                    SET authority_key_id = $2, scrub_signature_classical = $3, \
                        scrub_signature_pqc = $4, admitted_at = $5, supersede_proof = $6, \
                        cosignatures = $7 \
                  WHERE family_key_id = $1",
                &[
                    &planned.family_key_id,
                    &planned.authority_key_id,
                    &planned.scrub_signature_classical,
                    &planned.scrub_signature_pqc,
                    &admitted_at,
                    &supersede_proof_value,
                    &cosignatures_value,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("store family authority signature: {e}"))
            })?;
        Ok(())
    }

    async fn store_planned_family_revocation(
        &self,
        revocation: &crate::federation::SignedFamilyMembershipRevocation,
    ) -> Result<bool, crate::federation::Error> {
        let row = &revocation.family_membership_revocation;
        let witness = serde_json::json!(row.witness_set);
        let cosignatures = serde_json::to_value(&revocation.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures: {e}")))?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v36.0.0 (#668) — THIS node's serve position (V130), computed from
        // `MAX(admitted_at)`, not allocated, so a skipped write leaves nothing.
        let admitted_at = self
            .next_plane_position(&client, "federation_family_membership_revocations")
            .await?;
        // v47.1.0 (#861) / v49.0.0 (#910.1, V154) — IDEMPOTENT on the
        // three-part PK; the unique index arbitrates (race-safe).
        let inserted = client
            .execute(
                "INSERT INTO cirislens.federation_family_membership_revocations (\
                    family_key_id, removed_identity_key_id, removed_at, effective_at, \
                    reason, witness_set, persist_row_hash, \
                    authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                    admitted_at, cosignatures\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                 ON CONFLICT (family_key_id, removed_identity_key_id, effective_at) DO NOTHING",
                &[
                    &row.family_key_id,
                    &row.removed_identity_key_id,
                    &row.removed_at,
                    &row.effective_at,
                    &row.reason,
                    &witness,
                    &row.persist_row_hash,
                    &revocation.authority_key_id,
                    &revocation.scrub_signature_classical,
                    &revocation.scrub_signature_pqc,
                    &admitted_at,
                    &cosignatures,
                ],
            )
            .await
            .map_err(map_revocation_pg_err(
                "family_membership_revocation",
                &[
                    row.family_key_id.as_str(),
                    row.removed_identity_key_id.as_str(),
                ],
            ))?;
        Ok(inserted > 0)
    }

    async fn store_planned_family_widening(
        &self,
        widening: &crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), crate::federation::Error> {
        let row = &widening.family_membership_widening;
        let cosignatures = serde_json::to_value(&widening.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures: {e}")))?;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;
        let admitted_at = self
            .next_plane_position(&tx, "federation_family_membership_widenings")
            .await?;
        tx.execute(
            "INSERT INTO cirislens.federation_family_membership_widenings (\
                family_key_id, member_key_id, joined_at, effective_at, role, \
                persist_row_hash, authority_key_id, scrub_signature_classical, \
                scrub_signature_pqc, admitted_at, cosignatures\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (family_key_id, member_key_id, effective_at) DO NOTHING",
            &[
                &row.family_key_id,
                &row.member_key_id,
                &row.joined_at,
                &row.effective_at,
                &row.role,
                &row.persist_row_hash,
                &widening.authority_key_id,
                &widening.scrub_signature_classical,
                &widening.scrub_signature_pqc,
                &admitted_at,
                &cosignatures,
            ],
        )
        .await
        .map_err(map_revocation_pg_err(
            "family_membership_widening",
            &[row.family_key_id.as_str(), row.member_key_id.as_str()],
        ))?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("commit tx: {e}")))?;
        Ok(())
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — the consent plane's executor on
/// postgres. Storage only: the decisions are `federation::consent_admit`'s.
#[async_trait::async_trait]
impl crate::federation::consent_admit::ConsentStore for PostgresBackend {
    async fn trust_granter(&self, key: &str) -> Result<Option<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT trusted_by FROM cirislens.federation_keys \
                 WHERE key_id = $1 AND trusted_by IS NOT NULL",
                &[&key],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("revoke_trust granter read: {e}"))
            })?
            .map(|r| r.safe_get_with(0, crate::federation::Error::Backend))
            .transpose()
    }

    async fn read_consent_peer_rows(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<Vec<crate::federation::consent_admit::ConsentPeerRow>, crate::federation::Error>
    {
        use crate::federation::consent_admit::{ConsentPeerRow, ConsentRead};
        let sql = match read {
            ConsentRead::Node(_) => {
                "SELECT node_key_id AS author_key_id, peer_key_id FROM cirislens.consent_peer_set \
                 WHERE node_key_id = $1"
            }
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client.query(sql, &[&read.key()]).await.map_err(|e| {
            crate::federation::Error::Backend(format!("read_consent_peer_rows: {e}"))
        })?;
        rows.into_iter()
            .map(|r| {
                let mk_err = crate::federation::Error::Backend;
                Ok(ConsentPeerRow {
                    author_key_id: r.safe_get_with("author_key_id", mk_err)?,
                    peer_key_id: r.safe_get_with("peer_key_id", mk_err)?,
                })
            })
            .collect()
    }

    async fn read_live_consent_grant_candidates(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        use crate::federation::consent_admit::ConsentRead;
        let sql = match read {
            ConsentRead::Node(_) => format!(
                "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations fa \
                 WHERE fa.attesting_key_id = $1 \
                   AND EXISTS (SELECT 1 FROM cirislens.consent_peer_set cps \
                               WHERE cps.source_attestation_id = fa.attestation_id::text)"
            ),
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client.query(&sql, &[&read.key()]).await.map_err(|e| {
            crate::federation::Error::Backend(format!("read_live_consent_grant_candidates: {e}"))
        })?;
        let bytes = pg_envelope_bytes(&rows);
        let rows = rows
            .into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<_, _>>()?;
        Ok(crate::federation::attestation_query::QueryRows {
            rows,
            bytes,
            backend: crate::observe::StoreBackend::Postgres,
        })
    }

    async fn read_consent_revocation_candidates(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // Not tier-filtered: the §10.1.3 promotion-overdue check needs the
        // local-tier rows.
        let base = format!(
            "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
             WHERE (attestation_type = 'withdraws' OR (dimension COLLATE \"C\") LIKE '{rev}%')",
            rev = crate::federation::consent::consent_dimension::STATE_REVOKED_PREFIX,
        );
        let rows = match since {
            Some(s) => {
                client
                    .query(&format!("{base} AND asserted_at >= $1"), &[&s])
                    .await
            }
            None => client.query(&base, &[]).await,
        }
        .map_err(|e| {
            crate::federation::Error::Backend(format!("read_consent_revocation_candidates: {e}"))
        })?;
        rows.into_iter().map(pg_row_to_attestation).collect()
    }
}

/// v58.0.0 (CIRISPersist#991) — the key plane's executor on postgres.
/// Storage only: the decisions are `federation::key_plane`'s plans.
#[async_trait::async_trait]
impl crate::federation::key_plane::KeyPlaneStore for PostgresBackend {
    /// v60.0.0 (CIRISPersist#934 step 3) — the key-record executor: SQL,
    /// row mapping and the transaction only; the decision is
    /// [`plan_key_record_write`](crate::federation::key_plane::plan_key_record_write)'s.
    /// The write's atomic re-assertion is the `WHERE`; a write that matched
    /// nothing rolls back and reports the plan's wording
    /// ([`PlannedKeyRecord::raced`](crate::federation::key_plane::PlannedKeyRecord::raced)).
    /// The serve position (V126 `admitted_at` on an insert, #707
    /// `mutated_at` on a rewrite) is allocated inside the transaction.
    async fn read_key_plane_wire_hashes(
        &self,
        read: crate::federation::key_plane::KeyPlaneHoldingsRead,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self.checkout().await.map_err(|e| {
            crate::federation::Error::Backend(format!("list_key_plane_wire_hashes_since pool: {e}"))
        })?;
        let rows = pg_query_statement(
            &**client,
            read.render(crate::federation::attestation_query::Dialect::Postgres),
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("list_key_plane_wire_hashes_since: {e}"))
        })?;
        rows.iter()
            .map(|r| r.safe_get_with("content_hash", crate::federation::Error::Backend))
            .collect()
    }
}

/// v50.0.0 (CIRISPersist#925/#931, review) — the community record store step,
/// with the door it was reached through: `put_community` is the LOCAL door
/// (the full CC 3.2 infrastructure gate, whoever signed), and
/// `apply_replicated_community` the replicated one (a record authored
/// elsewhere, admitted as data). Every other gate is the same on both.
impl PostgresBackend {
    /// v53.1.0 (#979) — TEST SEAM: drop the V176 relation of a manifest (a
    /// DAG from before V176) or add one row of it (a chunk shared by two DAGs,
    /// which two real streams never produce: each seal encrypts its own bytes).
    #[cfg(test)]
    pub(crate) async fn test_dag_link(
        &self,
        manifest: &[u8; 32],
        add: Option<(u64, [u8; 32], &str)>,
    ) {
        let client = self.checkout().await.expect("pool");
        match add {
            None => {
                client
                    .execute(
                        "DELETE FROM cirislens.federation_dag_chunks WHERE manifest_sha256 = $1",
                        &[&manifest.to_vec()],
                    )
                    .await
                    .expect("unlink");
            }
            Some((seq, chunk, stream)) => {
                client
                    .execute(
                        "INSERT INTO cirislens.federation_dag_chunks \
                         (manifest_sha256, seq, chunk_sha256, stream_id) VALUES ($1, $2, $3, $4)",
                        &[&manifest.to_vec(), &(seq as i64), &chunk.to_vec(), &stream],
                    )
                    .await
                    .expect("link");
            }
        }
    }

    /// v54.0.0 (#994) — TEST SEAM: drop one stream chunk row (a stream that
    /// no longer holds exactly its manifest's chunks).
    #[cfg(test)]
    pub(crate) async fn test_drop_stream_chunk_row(&self, stream_id: &str, seq: u64) {
        let client = self.checkout().await.expect("pool");
        client
            .execute(
                "DELETE FROM cirislens.federation_stream_chunks WHERE stream_id = $1 AND seq = $2",
                &[&stream_id, &(seq as i64)],
            )
            .await
            .expect("drop stream row");
    }

    /// v54.0.0 (Codex on PR #1050) — TEST SEAM: a committed APPEND to a
    /// stream: a new row at `new_seq` repeating row `from_seq`'s chunk (any
    /// committed `(stream_id, seq)` insert, whichever door wrote it).
    #[cfg(test)]
    pub(crate) async fn test_append_stream_chunk_row(
        &self,
        stream_id: &str,
        from_seq: u64,
        new_seq: u64,
    ) {
        let client = self.checkout().await.expect("pool");
        let n = client
            .execute(
                "INSERT INTO cirislens.federation_stream_chunks \
                 (stream_id, seq, chunk_sha, epoch, size_bytes, plaintext_size_bytes) \
                 SELECT stream_id, $3, chunk_sha, epoch, size_bytes, plaintext_size_bytes \
                   FROM cirislens.federation_stream_chunks WHERE stream_id = $1 AND seq = $2",
                &[&stream_id, &(from_seq as i64), &(new_seq as i64)],
            )
            .await
            .expect("append stream row");
        assert_eq!(n, 1, "the appended row landed");
    }
}

/// v57.0.0 (CIRISPersist#934 step 2) — the community plane's executor on
/// postgres. Storage only: the decisions are
/// [`plan_put_community`](crate::federation::community_admit::plan_put_community)
/// and the three roster plans in `federation::community_admit`.
#[async_trait::async_trait]
impl crate::federation::community_admit::CommunityStore for PostgresBackend {
    async fn store_planned_community(
        &self,
        planned: crate::federation::community_admit::CommunityInsert,
    ) -> Result<crate::federation::community_admit::StoredCommunity, crate::federation::Error> {
        let crate::federation::community_admit::CommunityInsert { community } = planned;
        let row = community.community;
        let supersede_proof_value = pg_supersede_proof_value(community.supersede_proof.as_ref())?;
        // v50.0.0 (CIRISPersist#926, V158) — persisted beside the authority
        // signature, so the served row re-derives its quorum and its chain.
        let cosignatures_value = serde_json::to_value(&community.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        let lineage_value = serde_json::to_value(&community.lineage)
            .map_err(|e| crate::federation::Error::Backend(format!("lineage encode: {e}")))?;
        let members_value = serde_json::to_value(&row.members)
            .map_err(|e| crate::federation::Error::Backend(format!("members serialize: {e}")))?;
        let policy_blob_value = row.policy_blob.clone();
        // v21.0.0 (CIRISPersist#502 E4 followup) — persist the verified
        // authority signature.
        let authority_key_id = community.authority_key_id;
        let scrub_signature_classical = community.scrub_signature_classical;
        let scrub_signature_pqc = community.scrub_signature_pqc;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v36.0.0 (#668) — THIS node's serve position (V130).
        let admitted_at = self
            .next_plane_position(&client, "federation_communities")
            .await?;
        // v38.2.0 (CIRISPersist#758) — absorb, then RE-READ the stored hash
        // for the shared door's verdict (`DO NOTHING` alone would silently
        // accept a DIFFERING roster under an occupied id; the #719 shape).
        let inserted = client
            .execute(
                "INSERT INTO cirislens.federation_communities (\
                    community_key_id, community_name, members, founded_at, \
                    consensus_protocol, policy_blob, persist_row_hash, \
                    authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                    admitted_at, supersede_proof, cosignatures, lineage, \
                    prev_head_digest, charter_digest\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
                 ON CONFLICT DO NOTHING",
                &[
                    &row.community_key_id,
                    &row.community_name,
                    &members_value,
                    &row.founded_at,
                    &row.consensus_protocol,
                    &policy_blob_value,
                    &row.persist_row_hash,
                    &authority_key_id,
                    &scrub_signature_classical,
                    &scrub_signature_pqc,
                    &admitted_at,
                    // v49.0.0 (#910.5) — a first copy of an amended version
                    // keeps its proof, so the next peer can apply it.
                    &supersede_proof_value,
                    &cosignatures_value,
                    &lineage_value,
                    &row.prev_head_digest,
                    &row.charter_digest,
                ],
            )
            .await
            .map_err(|e| {
                // v62.0.0 (wave GC4) — SQLSTATE, not the "db error" text; a
                // parent not held waits (`pg_fk_link_unheld`).
                pg_fk_link_unheld(
                    &e,
                    "community",
                    &[row.community_key_id.as_str(), authority_key_id.as_str()],
                )
                .unwrap_or_else(|| {
                    crate::federation::Error::Backend(format!(
                        "insert community: {}",
                        pg_error_detail(&e)
                    ))
                })
            })?;
        if inserted == 0 {
            let stored_persist_row_hash: String = client
                .query_one(
                    "SELECT persist_row_hash FROM cirislens.federation_communities \
                     WHERE community_key_id = $1",
                    &[&row.community_key_id],
                )
                .await
                .map_err(|e| crate::federation::Error::Backend(format!("community re-read: {e}")))?
                .try_get(0)
                .map_err(|e| crate::federation::Error::Backend(e.to_string()))?;
            return Ok(
                crate::federation::community_admit::StoredCommunity::Occupied {
                    stored_persist_row_hash,
                },
            );
        }
        drop(client);
        Ok(crate::federation::community_admit::StoredCommunity::Inserted)
    }

    async fn store_planned_community_revocation(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityRevocation,
    ) -> Result<(), crate::federation::Error> {
        let crate::federation::community_admit::PlannedCommunityRevocation {
            revocation,
            removal_event,
            ..
        } = planned;
        let row = revocation.community_membership_revocation;
        let witness = serde_json::json!(row.witness_set);
        // v21.0.0 (CIRISPersist#502 E4 followup) — persist the verified
        // authority signature.
        let authority_key_id = revocation.authority_key_id;
        let scrub_signature_classical = revocation.scrub_signature_classical;
        let scrub_signature_pqc = revocation.scrub_signature_pqc;
        // v49.0.0 (CIRISPersist#908, V153) — stored so the since-read serves
        // the co-signed row byte-exact.
        let cosignatures = serde_json::to_value(&revocation.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures: {e}")))?;
        // v57.0.0 (CIRISPersist#988 item 2) — the removal's hard_case row is
        // planned inside the transaction; its attester is read here, before it. An
        // observation: a node with no attester records nothing and the
        // removal (and its rotation) still lands.
        let hard_case_attester = crate::federation::attestation_admit::hard_case_attester(self)
            .await
            .map_err(|e| format!("{}: {e}", e.kind()));
        let hard_case_received_at = crate::host::clock::now();
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // SecReview F5 — INSERT + hard_case + epoch bump in ONE transaction:
        // a bump failure after the INSERT must NOT leave a durable un-rotated
        // revocation.
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;
        // v36.0.0 (#668) — THIS node's serve position (V130), allocated
        // inside the same transaction as the write.
        let admitted_at = self
            .next_plane_position(&tx, "federation_community_membership_revocations")
            .await?;
        // v47.1.0 (CIRISPersist#861) — IDEMPOTENT on the PK: the unique index
        // decides (`ON CONFLICT DO NOTHING`; a check-then-insert would race
        // under READ COMMITTED, the #894 class). On a repeat the transaction
        // is ROLLED BACK: no second hard_case event or DEK rotation.
        let inserted = tx
            .execute(
                "INSERT INTO cirislens.federation_community_membership_revocations (\
                community_key_id, removed_identity_key_id, removed_at, effective_at, \
                reason, witness_set, persist_row_hash, \
                authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                admitted_at, cosignatures\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (community_key_id, removed_identity_key_id, effective_at) DO NOTHING",
                &[
                    &row.community_key_id,
                    &row.removed_identity_key_id,
                    &row.removed_at,
                    &row.effective_at,
                    &row.reason,
                    &witness,
                    &row.persist_row_hash,
                    &authority_key_id,
                    &scrub_signature_classical,
                    &scrub_signature_pqc,
                    &admitted_at,
                    &cosignatures,
                ],
            )
            .await
            .map_err(map_revocation_pg_err(
                "community_membership_revocation",
                &[
                    row.community_key_id.as_str(),
                    row.removed_identity_key_id.as_str(),
                ],
            ))?;
        if inserted == 0 {
            tx.rollback()
                .await
                .map_err(|e| crate::federation::Error::Backend(format!("rollback tx: {e}")))?;
            return Ok(());
        }
        // v31.0.0 (CIRISPersist#646) — the wire-index entry is written after
        // `commit()`: deriving the hash from the row AS STORED means reading
        // it back on a pooled connection that cannot see this transaction.
        // Idempotent on event_id (the row id derives from it).
        pg_record_hard_case_in_tx(
            &tx,
            &hard_case_attester,
            crate::federation::attestation_admit::HardCaseEmitter::Observation,
            &removal_event,
            hard_case_received_at,
        )
        .await?;
        // CC 4.4.3.2.2 rotation-on-removal, #848 (§15) PER MINTER: every
        // counter on this node is one THIS node owns, so all of them advance;
        // a minter with a self-retention row but no pointer is materialised at
        // 0 first; this node's own counter advances even before it has minted,
        // when the node key is known.
        let node_key: Option<String> = self.node_key_id.read().expect("node_key_id lock").clone();
        tx.execute(
            "INSERT INTO cirislens.federation_community_dek_epoch \
                (community_key_id, minter_key_id, epoch, rotated_at) \
             SELECT DISTINCT community_key_id, minter_key_id, 0, NOW() \
               FROM cirislens.federation_community_dek WHERE community_key_id = $1 \
             ON CONFLICT (community_key_id, minter_key_id) DO NOTHING",
            &[&row.community_key_id],
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "community DEK rotation-on-removal (pointer): {e}"
            ))
        })?;
        if let Some(node) = &node_key {
            tx.execute(
                "INSERT INTO cirislens.federation_community_dek_epoch \
                    (community_key_id, minter_key_id, epoch, rotated_at) \
                 VALUES ($1, $2, 1, NOW()) \
                 ON CONFLICT (community_key_id, minter_key_id) DO UPDATE SET \
                    epoch = cirislens.federation_community_dek_epoch.epoch + 1, \
                    rotated_at = NOW()",
                &[&row.community_key_id, node],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("community DEK rotation-on-removal: {e}"))
            })?;
        }
        tx.execute(
            "UPDATE cirislens.federation_community_dek_epoch \
                SET epoch = epoch + 1, rotated_at = NOW() \
              WHERE community_key_id = $1 AND ($2::text IS NULL OR minter_key_id <> $2)",
            &[&row.community_key_id, &node_key],
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("community DEK rotation-on-removal: {e}"))
        })?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("commit tx: {e}")))?;
        drop(client);
        Ok(())
    }

    async fn store_planned_community_widening(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityWidening,
    ) -> Result<(), crate::federation::Error> {
        let crate::federation::community_admit::PlannedCommunityWidening { widening, .. } = planned;
        let row = widening.community_membership_widening;
        let authority_key_id = widening.authority_key_id;
        let scrub_signature_classical = widening.scrub_signature_classical;
        let scrub_signature_pqc = widening.scrub_signature_pqc;
        // v49.0.0 (CIRISPersist#908, V153).
        let cosignatures = serde_json::to_value(&widening.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures: {e}")))?;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;
        let admitted_at = self
            .next_plane_position(&tx, "federation_community_membership_widenings")
            .await?;
        tx.execute(
            "INSERT INTO cirislens.federation_community_membership_widenings (\
                community_key_id, member_key_id, joined_at, effective_at, role, \
                persist_row_hash, authority_key_id, scrub_signature_classical, \
                scrub_signature_pqc, admitted_at, cosignatures\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (community_key_id, member_key_id, effective_at) DO NOTHING",
            &[
                &row.community_key_id,
                &row.member_key_id,
                &row.joined_at,
                &row.effective_at,
                &row.role,
                &row.persist_row_hash,
                &authority_key_id,
                &scrub_signature_classical,
                &scrub_signature_pqc,
                &admitted_at,
                &cosignatures,
            ],
        )
        .await
        .map_err(map_revocation_pg_err(
            "community_membership_widening",
            &[row.community_key_id.as_str(), row.member_key_id.as_str()],
        ))?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("commit tx: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod attestation_id_is_text_622 {
    //! v30.6.0 (CIRISPersist#622) — **no attestation id is parsed as a UUID.**
    //!
    //! `federation_attestations.attestation_id` was `uuid`-typed and this file
    //! parsed every id into a `uuid::Uuid` before binding it. The baked genesis
    //! bundle signs SYMBOLIC ids (`genesis-charter`, `genesis-grant:…`,
    //! `genesis-lifecycle`), so every Postgres node failed genesis while every
    //! SQLite node was immune — two production agents crash-looped 151 and 223
    //! times (CIRISServer#381 / CIRISAgent#1020).
    //!
    //! V121 relaxed the columns; that was necessary and NOT sufficient. Ten
    //! Rust sites produced the identical `attestation_id is not a valid UUID`
    //! refusal with the schema already fixed. One of them did not even error:
    //! `get_attestation` had `let Ok(..) else { return Ok(None) }`, so it
    //! answered "no such row" on Postgres and returned the row on SQLite — a
    //! silent divergence.
    //!
    //! This gate keeps the Rust half from regressing. Revocation ids and other
    //! UUID columns are untouched and deliberately still parse.
    //!
    //! SCOPE, stated because it is narrower than it looks: this catches a
    //! `Uuid::parse_str` on an attestation id. It does NOT catch a `Uuid`
    //! CONSTRUCTED elsewhere and bound against the column — two such sites
    //! (`Uuid::new_v4()` handed straight to a query) survived this gate and were
    //! caught by the SUITE instead, as
    //! `WrongType { postgres: Text, rust: "uuid::Uuid" }`. That is the right
    //! division of labour: a type mismatch at a bind is what a driver and a test
    //! are for, and a textual scanner for it would be guesswork.

    /// Scans this file for a UUID parse applied to an attestation id.
    #[test]
    fn no_attestation_id_is_parsed_as_a_uuid() {
        let src = include_str!("postgres.rs");
        let mut offenders = Vec::new();
        for (i, line) in src.lines().enumerate() {
            // SCAN-EXEMPT-SELF-MATCH: this predicate necessarily names the
            // pattern it bans, and the module docs quote it.
            if line.contains("SCAN-EXEMPT-SELF-MATCH") {
                continue;
            }
            let l = line.trim_start();
            if l.starts_with("//") || l.starts_with("///") || l.starts_with("//!") {
                continue;
            }
            // The needle is SPLIT so this predicate cannot match itself. A
            // trailing `SCAN-EXEMPT` marker does not survive here: `cargo fmt`
            // moves a trailing comment off a long line onto its own, and the
            // skip test reads the line's own text — so the marker silently
            // stops exempting anything. `concat!` builds the literal at compile
            // time while keeping it out of the source line.
            let needle = concat!("Uuid::", "parse_str");
            if line.contains(needle) && line.to_lowercase().contains("attestation") {
                offenders.push(format!("{}: {}", i + 1, line.trim()));
            }
        }
        assert!(
            src.len() > 100_000,
            "include_str! read {} bytes — the scan is broken, so this gate proves nothing",
            src.len()
        );
        assert!(
            offenders.is_empty(),
            "an attestation id is being parsed as a UUID again (CIRISPersist#622). The column is \
             TEXT since V121 precisely so the ids the genesis ceremony SIGNED can be stored; a \
             parse here re-breaks every Postgres node's boot:\n{}",
            offenders.join("\n")
        );
    }
}

/// v30.6.0 (CIRISPersist#622) — a stable fingerprint of the embedded migration
/// set: every migration's version, name AND CONTENT CHECKSUM, folded with FNV-1a.
///
/// Exists so the test harness can key its cached template database on the
/// schema it was built from. A fixed template name went STALE the moment a
/// migration was added or edited, and the suite then ran green against a schema
/// the tree no longer described — a silent-wrong-answer that bit in both
/// directions while landing V121.
///
/// Keyed on refinery's own `checksum()` — the SAME value refinery compares when
/// it refuses a migration whose content changed under a fixed version. An
/// earlier draft folded version+name and claimed that "an edited migration that
/// keeps its number still moves the hash". **That was false**: editing V121's
/// body changed neither its version nor its name, the stale template was reused,
/// and refinery rejected it with *"applied migration … is different than
/// filesystem one"*. Content is the only thing that answers the question being
/// asked.
#[cfg(test)]
pub(crate) fn embedded_migration_fingerprint() -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for m in crate::store::migration_runner::postgres_migrations() {
        for b in format!("{}:{}:{}", m.version, m.name, m.checksum).bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

/// v3.11.0 — count of embedded `migrations/postgres/lens/*` scripts
/// the backend ships. Public so the `av26_concurrent_boot_advisory_lock`
/// QA harness can assert on the live migration set instead of a
/// hardcoded number that drifts each release.
///
/// Returns the same count refinery walks at runtime —
/// `migration_runner::postgres_migrations().len()` — and is stable as long
/// as build.rs embeds the same directory.
pub fn embedded_lens_migration_count() -> usize {
    crate::store::migration_runner::postgres_migrations().len()
}

/// Postgres advisory-lock namespace for the migration phase.
///
/// `pg_advisory_lock(bigint)` takes a single int8; the bytes spell
/// `"cirispsr"` in ASCII so the value is greppable in pg_locks /
/// pg_stat_activity. Stable across worker boots so multi-worker
/// boot contention serializes on the *same* lock id (the whole point
/// of the v0.1.5 fix). THREAT_MODEL.md AV-26.
const MIGRATION_LOCK_ID: i64 = 0x6369_7269_7370_7372_i64;

/// CIRISPersist#222 — transaction-scoped advisory lock id serializing
/// concurrent `refresh_factor_rollup` runs (the lazy refresh-on-read for
/// the plain scoring rollup). A `pg_try_advisory_xact_lock` so a reader
/// that loses the race skips the refresh rather than blocking — the rollup
/// is tolerant of being one tail-window stale. Distinct from
/// `MIGRATION_LOCK_ID`; the low bytes spell `"rllup"` for greppability.
const ROLLUP_REFRESH_LOCK_ID: i64 = 0x7263_6972_736c_7570_i64;

/// v54.1.0 (Codex rounds 3 and 4 on PR #1057) — remove the
/// `trace_thought_signatures` row of each of `thought_ids` that no remaining
/// `trace_events` row cites, inside the caller's transaction, AFTER its event
/// delete. Both trace-removal doors run it (the steward purge's trace delete,
/// the DSAR erasure): an orphaned row would hand its signature to a later
/// trace reusing the thought_id (the insert is ON CONFLICT DO NOTHING).
async fn pg_drop_orphaned_thought_signatures(
    tx: &tokio_postgres::Transaction<'_>,
    thought_ids: &[String],
) -> Result<u64, tokio_postgres::Error> {
    if thought_ids.is_empty() {
        return Ok(0);
    }
    tx.execute(
        "DELETE FROM cirislens.trace_thought_signatures \
         WHERE thought_id = ANY($1::text[]) \
           AND NOT EXISTS (SELECT 1 FROM cirislens.trace_events e \
                           WHERE e.thought_id = trace_thought_signatures.thought_id)",
        &[&thought_ids],
    )
    .await
}

/// CIRISPersist#222 — the rollup's whole-bucket recompute: an idempotent
/// UPSERT re-aggregating the `cirislens.trace_events` rows `source_where`
/// selects (a full `WHERE …` clause, which must carry the §10.1.4
/// `cohort_scope NOT IN ('self','family')` filter). `refresh_factor_rollup`
/// passes its re-fold floor; v54.1.0 (Codex on PR #1057) a steward purge
/// passes ONE bucket group, after deleting that group's row, so a group the
/// purge emptied stays gone.
fn pg_factor_rollup_upsert_sql(source_where: &str) -> String {
    format!(
        "INSERT INTO cirislens.trace_events_factor_rollup_1h ( \
            bucket_start, agent_id_hash, deployment_domain, cohort_scope, \
            cohort_target_id, trace_count, \
            csdma_sum, csdma_n, k_eff_sum, k_eff_n, \
            correlation_risk_sum, correlation_risk_n, \
            override_trace_count, fragility_trace_count, \
            conscience_fail_trace_count, entropy_fail_trace_count, \
            coherence_fail_trace_count, optimization_veto_fail_trace_count, \
            epistemic_humility_fail_trace_count, \
            audit_seq_trace_count, audit_sig_trace_count) \
         WITH bucket_agg AS ( \
            SELECT \
               date_trunc('hour', te.ts) AS bucket_start, \
               te.agent_id_hash AS agent_id_hash, \
               te.deployment_domain AS deployment_domain, \
               te.cohort_scope AS cohort_scope, \
               te.cohort_target_id AS cohort_target_id, \
               COUNT(DISTINCT te.trace_id)::bigint AS trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'action_was_overridden')::bool)::bigint \
                   AS override_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE (te.payload->>'idma_fragility_flag')::bool)::bigint \
                   AS fragility_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'conscience_passed')::bool = false)::bigint \
                   AS conscience_fail_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'entropy_passed')::bool = false)::bigint \
                   AS entropy_fail_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'coherence_passed')::bool = false)::bigint \
                   AS coherence_fail_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'optimization_veto_passed')::bool = false)::bigint \
                   AS optimization_veto_fail_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.event_type = 'CONSCIENCE_RESULT' \
                     AND (te.payload->>'epistemic_humility_passed')::bool = false)::bigint \
                   AS epistemic_humility_fail_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.audit_sequence_number IS NOT NULL)::bigint \
                   AS audit_seq_trace_count, \
               COUNT(DISTINCT te.trace_id) FILTER ( \
                   WHERE te.audit_signature IS NOT NULL)::bigint \
                   AS audit_sig_trace_count \
            FROM cirislens.trace_events te \
            {source_where} \
            GROUP BY date_trunc('hour', te.ts), te.agent_id_hash, \
                     te.deployment_domain, te.cohort_scope, te.cohort_target_id \
         ), \
         per_trace_metric AS ( \
            SELECT \
               date_trunc('hour', te.ts) AS bucket_start, \
               te.agent_id_hash AS agent_id_hash, \
               te.deployment_domain AS deployment_domain, \
               te.cohort_scope AS cohort_scope, \
               te.cohort_target_id AS cohort_target_id, \
               AVG((te.payload->>'csdma_plausibility_score')::float8) AS csdma_val, \
               AVG((te.payload->>'idma_k_eff')::float8) AS k_eff_val, \
               AVG((te.payload->>'idma_correlation_risk')::float8) AS corr_val \
            FROM cirislens.trace_events te \
            {source_where} \
            GROUP BY date_trunc('hour', te.ts), te.agent_id_hash, \
                     te.deployment_domain, te.cohort_scope, te.cohort_target_id, \
                     te.trace_id \
         ), \
         metric_agg AS ( \
            SELECT bucket_start, agent_id_hash, deployment_domain, cohort_scope, \
                   cohort_target_id, \
                   COALESCE(SUM(csdma_val), 0)::float8 AS csdma_sum, \
                   COUNT(csdma_val)::bigint AS csdma_n, \
                   COALESCE(SUM(k_eff_val), 0)::float8 AS k_eff_sum, \
                   COUNT(k_eff_val)::bigint AS k_eff_n, \
                   COALESCE(SUM(corr_val), 0)::float8 AS correlation_risk_sum, \
                   COUNT(corr_val)::bigint AS correlation_risk_n \
            FROM per_trace_metric \
            GROUP BY bucket_start, agent_id_hash, deployment_domain, cohort_scope, \
                     cohort_target_id \
         ) \
         SELECT \
            b.bucket_start, b.agent_id_hash, b.deployment_domain, b.cohort_scope, \
            b.cohort_target_id, b.trace_count, \
            COALESCE(m.csdma_sum, 0), COALESCE(m.csdma_n, 0), \
            COALESCE(m.k_eff_sum, 0), COALESCE(m.k_eff_n, 0), \
            COALESCE(m.correlation_risk_sum, 0), COALESCE(m.correlation_risk_n, 0), \
            b.override_trace_count, b.fragility_trace_count, \
            b.conscience_fail_trace_count, b.entropy_fail_trace_count, \
            b.coherence_fail_trace_count, b.optimization_veto_fail_trace_count, \
            b.epistemic_humility_fail_trace_count, \
            b.audit_seq_trace_count, b.audit_sig_trace_count \
         FROM bucket_agg b \
         LEFT JOIN metric_agg m ON \
            b.bucket_start = m.bucket_start \
            AND b.agent_id_hash IS NOT DISTINCT FROM m.agent_id_hash \
            AND b.deployment_domain IS NOT DISTINCT FROM m.deployment_domain \
            AND b.cohort_scope IS NOT DISTINCT FROM m.cohort_scope \
            AND b.cohort_target_id IS NOT DISTINCT FROM m.cohort_target_id \
         ON CONFLICT (bucket_start, COALESCE(agent_id_hash,''), \
                      COALESCE(deployment_domain,''), COALESCE(cohort_scope,''), \
                      COALESCE(cohort_target_id,'')) \
         DO UPDATE SET \
            trace_count = EXCLUDED.trace_count, \
            csdma_sum = EXCLUDED.csdma_sum, csdma_n = EXCLUDED.csdma_n, \
            k_eff_sum = EXCLUDED.k_eff_sum, k_eff_n = EXCLUDED.k_eff_n, \
            correlation_risk_sum = EXCLUDED.correlation_risk_sum, \
            correlation_risk_n = EXCLUDED.correlation_risk_n, \
            override_trace_count = EXCLUDED.override_trace_count, \
            fragility_trace_count = EXCLUDED.fragility_trace_count, \
            conscience_fail_trace_count = EXCLUDED.conscience_fail_trace_count, \
            entropy_fail_trace_count = EXCLUDED.entropy_fail_trace_count, \
            coherence_fail_trace_count = EXCLUDED.coherence_fail_trace_count, \
            optimization_veto_fail_trace_count = EXCLUDED.optimization_veto_fail_trace_count, \
            epistemic_humility_fail_trace_count = EXCLUDED.epistemic_humility_fail_trace_count, \
            audit_seq_trace_count = EXCLUDED.audit_seq_trace_count, \
            audit_sig_trace_count = EXCLUDED.audit_sig_trace_count"
    )
}

/// v24.1.0 (CIRISPersist#559) — **the migration phase runs once per process,
/// per database, and every wait in it is bounded.**
///
/// # The operational story (CIRISAI/CIRISAgent#937)
///
/// Two agents shared one `ciris_db`. Agent A ran a 35-minute
/// `DELETE FROM graph_edges` holding `RowExclusiveLock`. Agent B booted and
/// blocked **15 minutes** on an ungranted `ShareLock`, acquiring it for a
/// `CREATE INDEX IF NOT EXISTS` that was a **no-op — the index already
/// existed**. `IF NOT EXISTS` takes its lock BEFORE the catalog check, so it
/// reads as free and is not. Nothing in that path would ever have timed out:
/// `pg_advisory_lock` blocks forever, and `dedicated_connect` set no GUCs, so
/// every DDL statement refinery ran waited indefinitely too. B recovered only
/// when the unrelated `DELETE` finished.
///
/// That specific DDL was agent-side and is gone. The failure CLASS moved into
/// persist, where it now applies to every consumer of the wheel. This module is
/// the substrate half: three bounds, each closing one link of that chain.
///
/// # Why a once-guard is the biggest of the three
///
/// `Engine(...)` runs `connect + run_migrations + genesis seed` on EVERY
/// construction. Even when refinery applies nothing, each construction took the
/// global lock, ran the shard-key backfill and re-seeded genesis. The cheapest
/// bound available is simply not to do it twice: a process migrates a given
/// database ONCE, and every later construction against the same DSN skips
/// straight past the lock.
///
/// # Scoped to Postgres, deliberately
///
/// SQLite gets no guard and must not: `sqlite::memory:` is one DSN string
/// naming a DIFFERENT database on every open, so a DSN-keyed guard there would
/// make the second in-memory database silently unmigrated. The hazard this
/// closes — many occurrences sharing one live database — is Postgres-shaped.
mod migration_guard {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    /// DSNs this process has already migrated to completion.
    fn migrated() -> &'static Mutex<HashSet<String>> {
        static MIGRATED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        MIGRATED.get_or_init(|| Mutex::new(HashSet::new()))
    }

    /// How many times this process has actually ENTERED the migration phase
    /// (taken the advisory lock and run refinery), as opposed to skipping it.
    ///
    /// The observable the once-guard is tested through: a second Engine
    /// construction against the same DSN must not advance it. A counter rather
    /// than a bool because "ran twice" and "ran once" are the two states the
    /// test needs to tell apart.
    static PHASES_ENTERED: AtomicU64 = AtomicU64::new(0);

    /// Has `dsn` already been migrated by this process?
    ///
    /// `true` ⇒ the caller must run the phase; `false` ⇒ skip it entirely.
    /// Deliberately NOT a claim/lease: two threads racing here both migrate,
    /// and the Postgres advisory lock is what serializes them — the same
    /// v0.1.5 AV-26 protection, unchanged. This guard removes the *steady-state*
    /// repetition; it is not, and must not be mistaken for, the mutual
    /// exclusion.
    pub(super) fn needs_migration(dsn: &str) -> bool {
        !migrated()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(dsn)
    }

    /// Record that `dsn` migrated successfully. Called ONLY on the success
    /// path: a failed migration must be retried by the next construction, not
    /// silently marked done — an unmigrated database that reports itself
    /// migrated is strictly worse than the stampede this guard exists to stop.
    pub(super) fn mark_migrated(dsn: &str) {
        migrated()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(dsn.to_owned());
    }

    /// Test-only: forget `dsn`, so the next `run_migrations` re-enters the
    /// migration phase exactly as a RESTARTED process does.
    ///
    /// #840's witnesses need it: both the break (refinery's divergence
    /// abort) and its repair live INSIDE the phase this guard skips, so a
    /// second call in the same process would prove nothing about a node
    /// coming back up.
    #[cfg(any(test, feature = "test-anchor"))]
    pub(super) fn forget_for_tests(dsn: &str) {
        migrated()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(dsn);
    }

    /// Count one entry into the migration phase.
    pub(super) fn note_phase_entered() {
        PHASES_ENTERED.fetch_add(1, Ordering::Relaxed);
    }

    /// How many migration phases this process has entered. See
    /// [`PHASES_ENTERED`].
    #[must_use]
    pub fn phases_entered() -> u64 {
        PHASES_ENTERED.load(Ordering::Relaxed)
    }

    /// Test-only: forget `dsn`, so the next `run_migrations` re-enters the
    /// phase. Exists so a test can drive BOTH sides of the guard in one
    /// process; production has no reason to un-migrate a database.
    #[cfg(test)]
    pub(super) fn forget(dsn: &str) {
        migrated()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(dsn);
    }
}

pub use migration_guard::phases_entered as migration_phases_entered;

/// v62.8.0 — migration phases that ensured the cluster-wide reader role
/// before the runner (one per phase; a witness reads it).
static ROLE_CREATE_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many `CREATE ROLE` attempts in `ensure_cluster_role` raised an error
/// (the DO block absorbs `duplicate_object` and `unique_violation`, so a
/// healthy race raises none). A witness reads it.
#[doc(hidden)]
pub fn role_create_errors() -> u64 {
    ROLE_CREATE_ERRORS.load(std::sync::atomic::Ordering::Relaxed)
}

static ROLE_ENSURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many migration phases ensured the reader role first
/// ([`ensure_reader_role`]).
#[must_use]
pub fn migration_role_ensures() -> u64 {
    ROLE_ENSURES.load(std::sync::atomic::Ordering::Relaxed)
}

/// The read-only role V300 grants to. A role is cluster-global while the
/// migration advisory lock is per database, so two databases first-migrating
/// in one cluster at the same moment can both reach `CREATE ROLE`; the loser
/// fails on the catalog's unique index (SQLSTATE 23505), which V300's own
/// guard (`duplicate_object` only) does not absorb. The role is ensured here,
/// before the runner, tolerating both, and V300's guard then finds it.
const READER_ROLE: &str = "cirislens_reader";

/// Whether V300 is applied in THIS database (the history table exists and
/// holds version 300). No table yet is "unapplied".
async fn v300_applied(client: &tokio_postgres::Client) -> Result<bool, Error> {
    let table = crate::store::migration_runner::POSTGRES_HISTORY_TABLE;
    let r = client
        .query_one("SELECT to_regclass($1)::text IS NOT NULL", &[&table])
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
    if !r.safe_get_with::<bool, _, _, _>(0, Error::Backend)? {
        return Ok(false);
    }
    let r = client
        .query_one(
            &format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE version = 300)"),
            &[],
        )
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
    r.safe_get_with::<bool, _, _, _>(0, Error::Backend)
}

/// The reader role V300 grants to, ensured ONLY while V300 is unapplied in
/// this database: a database restored onto a new cluster, or run by a user
/// without CREATEROLE, with V300 already applied, must keep booting.
async fn ensure_reader_role(client: &tokio_postgres::Client) -> Result<(), Error> {
    if v300_applied(client).await? {
        return Ok(());
    }
    ROLE_ENSURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ensure_cluster_role(client, READER_ROLE).await
}

/// Ensure the cluster-wide role `role` exists (`NOLOGIN`), tolerating a
/// concurrent creator in another database (`duplicate_object` and
/// `unique_violation`). Without the `unique_violation` arm two sessions
/// creating the same role at once fail intermittently. An
/// `insufficient_privilege` (42501) is NOT retried: it surfaces as the
/// failure V300 itself would have given, naming the missing privilege.
///
/// # Errors
/// [`Error::Migration`] with SQLSTATE 42501 where the role is missing and
/// the connecting role may not create it; [`Error::Backend`] for any other
/// failure after a few retries.
#[doc(hidden)]
pub async fn ensure_cluster_role(client: &tokio_postgres::Client, role: &str) -> Result<(), Error> {
    if role.is_empty()
        || !role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::Backend(format!(
            "role name {role:?} is not a plain identifier"
        )));
    }
    async fn exists(client: &tokio_postgres::Client, role: &str) -> Result<bool, Error> {
        let r = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
                &[&role],
            )
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        r.safe_get_with::<bool, _, _, _>(0, Error::Backend)
    }
    let mut last: Option<tokio_postgres::Error> = None;
    for attempt in 0..6u64 {
        if exists(client, role).await? {
            return Ok(());
        }
        let made = client
            .batch_execute(&format!(
                "DO $$ BEGIN CREATE ROLE {role} NOLOGIN; \
                 EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
            ))
            .await;
        if let Err(e) = made {
            ROLE_CREATE_ERRORS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if e.code() == Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE) {
                return Err(Error::Migration {
                    sqlstate: Some("42501".to_owned()),
                    detail: format!(
                        "[42501] role {role} does not exist and this connection lacks the \
                         CREATEROLE privilege to create it (V300 needs it): {e}"
                    ),
                });
            }
            last = Some(e);
        }
        if exists(client, role).await? {
            return Ok(());
        }
        crate::host::rt::sleep(std::time::Duration::from_millis(50 * (attempt + 1))).await;
    }
    Err(Error::Backend(format!(
        "ensuring role {role}: {}",
        last.map_or_else(|| "it was not created".to_owned(), |e| e.to_string())
    )))
}

/// v24.1.0 (CIRISPersist#559) — how long a single migration STATEMENT may wait
/// for a table lock before erroring with SQLSTATE 55P03 (`lock_not_available`),
/// which `migration_error` / `extract_sqlstate` already surface distinctly.
///
/// This is the bound on "a DDL statement waiting on a FOREIGN tenant's lock" —
/// the #937 shape, where the blocker had nothing to do with the booting node.
/// Two minutes is generous for real DDL on a live database and still finite,
/// which is the entire difference from the previous value (none).
///
/// Override with `CIRIS_PERSIST_MIGRATION_LOCK_TIMEOUT` (a Postgres interval
/// string, e.g. `"30s"`, `"5min"`; `"0"` restores the unbounded pre-#559
/// behaviour for an operator who knowingly wants it).
const DEFAULT_MIGRATION_LOCK_TIMEOUT: &str = "120s";

/// v24.1.0 (CIRISPersist#559) — how long this process waits to ACQUIRE the
/// global migration advisory lock before refusing with
/// [`Error::MigrationLockTimeout`].
///
/// Deliberately far more patient than [`DEFAULT_MIGRATION_LOCK_TIMEOUT`], and
/// that asymmetry is the point (#559 suggestion 2): a follower waiting on a
/// legitimate cold-start migration by a sibling occurrence should wait a long
/// time — the leader really is doing necessary work — while a DDL statement
/// waiting on an unrelated tenant's lock should not. One budget could not
/// express both.
///
/// Override with `CIRIS_PERSIST_MIGRATION_LOCK_WAIT_SECS` (`0` ⇒ wait forever,
/// the pre-#559 behaviour).
const DEFAULT_MIGRATION_LOCK_WAIT_SECS: u64 = 600;

/// How often the follower logs that it is still waiting. A boot that "did not
/// advance by a single line for 15 minutes" (#937) is indistinguishable from a
/// hang; saying WHY it is waiting, periodically, is the difference.
const MIGRATION_LOCK_PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_secs(15);

/// Read a `u64` env override, falling back to `default` when unset or
/// unparseable (a typo must not silently disable a bound).
fn env_u64(var: &str, default: u64) -> u64 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

/// v59.1.2 — the floor under a default pool's `max_size`. deadpool's own
/// default is `2 × CPUs`: a pool of 2 on a 1-vCPU node, where two doors that
/// each hold a client and want a second wait on each other forever (the field
/// wedge: `setup/root`, `setup/status` and agent memory init never returned).
pub(crate) const POOL_MAX_SIZE_FLOOR: usize = 16;
/// v59.1.2 — how long a checkout waits for a free connection before it is
/// [`Error::PoolExhausted`]. Generous for real load; finite, so starvation
/// is a typed error an operator can see instead of a hang. It bounds the
/// whole checkout, a new connection's create included.
pub(crate) const POOL_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// v59.1.2 — the pool configuration [`PostgresBackend::connect`] builds:
/// the caller's `max_size` when given, else deadpool's `2 × cpus` raised to
/// [`POOL_MAX_SIZE_FLOOR`].
///
/// **No deadpool timeouts, on purpose.** deadpool applies its wait, create
/// and recycle timeouts with a tokio timer on the thread that polls
/// `pool.get()`. Edge polls persist's pool from its own tokio copy (#705),
/// where persist's tokio has no reactor, and the timer panics there: an
/// abort across the two `.so`s (I320 went red on it). The wait bound lives in
/// [`PostgresBackend::checkout`] instead, which runs the timer on persist's
/// runtime when the polling thread has none.
pub(crate) fn pool_config(max_size: Option<usize>, cpus: usize) -> deadpool_postgres::PoolConfig {
    deadpool_postgres::PoolConfig::new(
        max_size.unwrap_or_else(|| cpus.saturating_mul(2).max(POOL_MAX_SIZE_FLOOR)),
    )
}

/// The CPU count the pool's default size derives from (1 when unknown).
fn available_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// v61 (CIRISPersist#1166) — **the one pooled checkout**: `pool`'s next
/// connection, waiting at most `wait`. Every Postgres checkout in the crate
/// runs through here ([`PostgresBackend::checkout`], or this function for a
/// holder of the bare pool such as the audit Merkle store); a bare
/// `pool.get()` anywhere else is refused from disk
/// (`store::pool_checkout_gate`), because it waits without a bound and a
/// starved pool hangs it instead of answering [`CheckoutError::Exhausted`].
///
/// The timer runs where persist's tokio has a reactor: inline on a runtime
/// thread, else on `persist_timer`, raced against the checkout polled here (a
/// waker, no reactor needed: the #705 shape, where Edge polls this pool from
/// its own tokio copy).
///
/// v61.1.0 (CIRISPersist#1231): `persist_timer` is a trait object, never a
/// raw `tokio::runtime::Handle`. A foreign crate that links persist as an
/// rlib compiles its own copy of this function against its own tokio. That
/// copy may only reach persist's runtime through the vtable persist's `.so`
/// wrote ([`PersistRuntimeTimer`](super::postgres_runtime_connect::PersistRuntimeTimer)).
/// It must never spawn on a `Handle` that a different tokio built. The
/// from-disk gate `store::foreign_runtime_1231_invariants` refuses a
/// `Handle` here.
pub(crate) async fn checkout_bounded(
    pool: &Pool,
    wait: std::time::Duration,
    persist_timer: Option<&dyn super::postgres_runtime_connect::PersistRuntimeTimer>,
) -> Result<deadpool_postgres::Object, CheckoutError> {
    let got = match (tokio::runtime::Handle::try_current(), persist_timer) {
        (Ok(_), _) => tokio::time::timeout(wait, pool.get()).await.ok(),
        (Err(_), Some(timer)) => {
            // Started on persist's runtime by persist's own code. Dropping it
            // (below, when the checkout wins) aborts the timer task there.
            let mut fired = timer.sleep(wait);
            let raced = tokio::select! {
                biased;
                r = pool.get() => Some(r),
                _ = &mut fired => None,
            };
            drop(fired);
            raced
        }
        // No persist runtime anywhere: nothing can run a timer.
        (Err(_), None) => Some(pool.get().await),
    };
    match got {
        None => Err(CheckoutError::Exhausted { waited: wait }),
        Some(Ok(client)) => Ok(client),
        Some(Err(e)) => Err(CheckoutError::Failed(e.to_string())),
    }
}

/// v59.1.2 — why a pooled checkout failed.
#[derive(Debug)]
pub(crate) enum CheckoutError {
    /// No connection was checked out within the backend's checkout wait.
    Exhausted {
        /// The wait the backend was built with.
        waited: std::time::Duration,
    },
    /// Any other failure: a connect error, a closed pool. deadpool's own
    /// text.
    Failed(String),
}

/// v61 (CIRISPersist#1166) — the text a family without a typed
/// `PoolExhausted` arm carries: an exhausted pool names itself and its wait.
impl std::fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exhausted { waited } => write!(
                f,
                "pool exhausted: no connection was free within {waited:?}"
            ),
            Self::Failed(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(feature = "cirisaudit")]
impl From<CheckoutError> for crate::audit::Error {
    fn from(e: CheckoutError) -> Self {
        match e {
            CheckoutError::Exhausted { waited } => Self::PoolExhausted { waited },
            CheckoutError::Failed(e) => Self::Backend(format!("pool: {e}")),
        }
    }
}

#[cfg(feature = "secrets")]
impl From<CheckoutError> for crate::secrets::SecretsError {
    fn from(e: CheckoutError) -> Self {
        match e {
            CheckoutError::Exhausted { waited } => Self::PoolExhausted { waited },
            CheckoutError::Failed(e) => Self::Backend(format!("pool: {e}")),
        }
    }
}

/// v52.0.2 (CIRISServer#705) — the pool every [`PostgresBackend::connect`]
/// builds: deadpool's connector wrapped in
/// [`PersistRuntimeConnect`](super::postgres_runtime_connect::PersistRuntimeConnect),
/// so a connection created from a thread with no persist runtime is made on
/// persist's own. Both TLS arms build through this one function.
fn persist_runtime_pool<T>(cfg: &Config, tls: T) -> Result<Pool, String>
where
    T: tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as tokio_postgres::tls::TlsConnect<tokio_postgres::Socket>>::Future: Send,
{
    let pg_config = cfg.get_pg_config().map_err(|e| e.to_string())?;
    let manager = deadpool_postgres::Manager::from_connect(
        pg_config,
        super::postgres_runtime_connect::PersistRuntimeConnect::new(
            deadpool_postgres::ConfigConnectImpl { tls },
        ),
        cfg.get_manager_config(),
    );
    Pool::builder(manager)
        .config(cfg.get_pool_config())
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|e| e.to_string())
}

/// Postgres-backed [`Backend`] impl.
pub struct PostgresBackend {
    pool: Pool,
    /// Original DSN, retained for the migration phase's dedicated
    /// connection. The pool can't be used for the advisory-lock
    /// holder: if a session-scoped `pg_advisory_lock` is taken on a
    /// pooled connection and that connection is recycled into the
    /// pool, the next user inherits the lock until the session ends.
    /// The migration path uses a one-shot non-pooled connection so
    /// the lock auto-releases when the connection drops — including
    /// the panic-mid-migration case.
    dsn: String,
    /// Optional local signer for the v1.5.0 Merkle transparency
    /// hook (`AuditService::record_entry` ingest path). When
    /// configured, every committed audit entry is appended to the
    /// tenant's `TransparencyLog<AuditLeaf>` and an STH is signed +
    /// stored. When `None`, the Merkle hook is a no-op — preserves
    /// behavior for deployments without a local identity loaded
    /// (CIRIS-RED hot-path peers, tests, etc.).
    ///
    /// Wired by the Engine layer at construction (Phase G/H); Phase
    /// C only adds the field + setter.
    #[cfg(feature = "cirisaudit")]
    merkle_signer: std::sync::RwLock<Option<std::sync::Arc<crate::signing::LocalSigner>>>,
    /// v2.3 (CIRISPersist#103) — inline-byte cap for the BlobStorage
    /// trait's `put_blob`. Defaults to
    /// [`crate::federation::DEFAULT_INLINE_BYTES_CAP`]; an Engine
    /// builder may override via [`PostgresBackend::with_inline_bytes_cap`].
    inline_bytes_cap: std::sync::atomic::AtomicUsize,
    /// v2.5.0 (CIRISPersist#102 Ask 4) — per-axis envelope-schema
    /// resolver. The default is
    /// [`crate::federation::NoOpSchemaResolver`], which makes the
    /// admission hook a no-op (existing `put_attestation` callers
    /// don't break). Override via
    /// [`PostgresBackend::with_schema_resolver`].
    schema_resolver: std::sync::RwLock<std::sync::Arc<dyn crate::federation::SchemaResolver>>,
    /// v30.2.0 (CIRISPersist#607) — this node's own federation key id, set by
    /// the host via `set_node_key_id`. `None` until told, and gates that need
    /// it MUST fail secure rather than invent one.
    node_key_id: std::sync::RwLock<Option<String>>,
    /// v50.0.0 (CIRISPersist#928, review H2) — the delegation depth this
    /// node's `withdraws` write gate walks: the CC 4.1.1 default (5) unless
    /// the host opts in, up to the 16 ceiling (`set_withdraws_delegation_depth`).
    withdraws_delegation_depth: std::sync::atomic::AtomicUsize,
    /// #848 (I66) — set once [`Self::repair_minter_sentinel`] has run to
    /// completion on this backend; an `Engine` built over a shared backend
    /// (`from_shared*`) resolves lazily at its first DEK-plane door when
    /// this is still false (CIRISPersist#850 review).
    minter_sentinel_resolved: std::sync::atomic::AtomicBool,
    /// v62.0.0 (slice E2b) — what this backend's open found of an earlier
    /// store and did about it ([`crate::store::edition_upgrade`]).
    edition_upgrade_report: std::sync::Mutex<Option<crate::store::edition_upgrade::UpgradeReport>>,
    /// v3.4.0 (CIRISPersist#123) — trust-weighted admission gate.
    /// `None` = no trust gate is installed (bootstrap-permissive — the
    /// historical pre-#123 behavior). Set via
    /// [`PostgresBackend::set_admission_gate`].
    admission_gate: std::sync::RwLock<Option<crate::federation::AdmissionGate>>,
    /// v22.0.0 (CIRISPersist#543 / AV-77) — this node's OWN federation key_id,
    /// installed by the host at open time. It is the only thing that lets the
    /// substrate tell "a de-admission I authored" from "a de-admission someone
    /// else authored about a third party" — de-admission is scoped to the
    /// emitting node's own corpus, so without knowing which rows are ours the
    /// set is empty and the gate is vacuous (correct, not fail-open: a node
    /// that has not declared an identity has authored no de-admissions).
    self_key_id: std::sync::RwLock<Option<String>>,
    /// v22.0.0 (CIRISPersist#543 finding 4, AV-76) — per-peer attestation
    /// write quota. Scoped to *this* backend instance (the
    /// [`Self::repo_stats_cache`] precedent) rather than a process global:
    /// the quota is node-local admission state, and a global would leak
    /// one engine's traffic into another's budget. Always on — the limit
    /// is a substrate constant, not an operator knob. Identical wiring to
    /// the SQLite backend.
    peer_write_quota: crate::federation::replication::admission::PeerWriteQuota,
    /// v3.6.0 (CIRISPersist#134) — perceptual-hash matcher for the
    /// `put_blob_signing` admission hook. `None` = no hook (default).
    perceptual_hash_matcher: std::sync::RwLock<Option<crate::federation::SharedMatcher>>,
    /// v4.0 (CIRISConformance#11 round 2) — per-backend-instance
    /// repository-statistics cache (§7.1). Scoped to *this* backend so a
    /// Postgres engine never serves an entry a prior SQLite engine wrote
    /// (cross-backend poisoning) and `reset_engine` drops it with the
    /// backend. `Arc` so the engine layer / FFI `cache_stats()` can hold
    /// a handle to the same cache.
    repo_stats_cache: std::sync::Arc<crate::ceg::aggregates::repository::RepositoryStatsCache>,
    /// v5.3.0 (CIRISPersist#195) — per-backend-instance scoring-factors
    /// cache (§7.1), at parity with [`Self::repo_stats_cache`]. Scoped to
    /// *this* backend so a Postgres engine never serves an entry a prior
    /// SQLite engine wrote and `reset_engine` drops it with the backend.
    scoring_factors_cache: std::sync::Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache>,
    /// v59.1.2 — how long [`Self::checkout`] waits for a connection.
    checkout_wait: std::time::Duration,
    /// v59.1.2: persist's runtime, captured where the backend was built.
    /// The checkout's timer runs there when the polling thread has none of
    /// persist's (Edge's thread, #705). v61.1.0 (#1231): it is held as a
    /// trait object that persist's `.so` built, never as a raw `Handle`,
    /// because a foreign copy of [`checkout_bounded`] reads this field.
    persist_timer: Option<super::postgres_runtime_connect::PersistTimer>,
    /// v54.0.0 (Codex on PR #1050) — the per-record stripe a
    /// `signed_wire_index` re-index holds from its read of the stored bytes
    /// through the replacement ([`crate::store::record_locks`]).
    wire_index_locks: crate::store::record_locks::RecordLocks,
    /// v50.0.0 (PR #921 review) — test-only hooks inside this backend's doors.
    #[cfg(test)]
    test_hooks: crate::store::test_hooks::TestHooks,
}

/// v61 (CIRISPersist#934) — the chunk floor's row and per-item answer are
/// the shared plan's (`federation::blob_admit`).
type PgChunkRow = crate::federation::blob_admit::ChunkFloorRow;
type PgItemAppended = crate::federation::blob_admit::ItemAppended;

/// v53.0.0 (CIRISPersist#969) — the `federation_stream_deks` projection
/// every stream-DEK read shares, joined to the epoch's V165 count.
const PG_STREAM_DEK_SELECT: &str = "SELECT d.stream_id, d.epoch, d.owner_key_id, \
    d.cohort_scope, d.group_key_id, d.self_retention_wrap, \
    COALESCE(c.chunk_count, 0)::BIGINT AS chunk_count, \
    (d.closed_at IS NOT NULL) AS closed, (d.terminated_at IS NOT NULL) AS terminated, \
    d.supplied, d.room_epoch \
    FROM cirislens.federation_stream_deks d \
    LEFT JOIN cirislens.federation_stream_epoch_counts c \
      ON c.stream_id = d.stream_id AND c.epoch = d.epoch";

fn pg_stream_dek_row(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
    use crate::federation::BlobError::Backend as B;
    let epoch: i64 = r.safe_get_with("epoch", B)?;
    let count: i64 = r.safe_get_with("chunk_count", B)?;
    Ok(crate::federation::StreamDekRecord {
        stream_id: r.safe_get_with("stream_id", B)?,
        epoch: u64::try_from(epoch).unwrap_or_default(),
        owner_key_id: r.safe_get_with("owner_key_id", B)?,
        cohort_scope: r.safe_get_with("cohort_scope", B)?,
        group_key_id: r.safe_get_with("group_key_id", B)?,
        self_retention_wrap: r.safe_get_with("self_retention_wrap", B)?,
        chunk_count: u64::try_from(count).unwrap_or_default(),
        closed: r.safe_get_with("closed", B)?,
        terminated: r.safe_get_with("terminated", B)?,
        supplied: r.safe_get_with("supplied", B)?,
        room_epoch: r
            .safe_get_with::<Option<i64>, _, _, _>("room_epoch", B)?
            .map(|e| u64::try_from(e).unwrap_or_default()),
    })
}

/// v60.1.0 (CIRISPersist#1070 item 3) — take, inside the caller's write
/// transaction, the SHARED advisory lock on each address's bytes-plane
/// tombstone ([`bytes_tombstone_lock_key`](crate::federation::steward_purge::bytes_tombstone_lock_key)),
/// in sorted order so two writers and a tombstone writer can never deadlock.
/// Held to commit: a tombstone write (which takes it EXCLUSIVE) waits for this
/// write to commit, or this write waits for the tombstone and then reads it.
/// `purge_plane` is `false` only on a test schema below V187.
async fn pg_lock_bytes_tombstones(
    tx: &tokio_postgres::Transaction<'_>,
    shas: &[[u8; 32]],
    purge_plane: bool,
) -> Result<(), crate::federation::BlobError> {
    if !purge_plane {
        return Ok(());
    }
    let mut keys: Vec<String> = shas
        .iter()
        .map(|s| crate::federation::steward_purge::bytes_tombstone_lock_key(&hex::encode(s)))
        .collect();
    keys.sort();
    keys.dedup();
    for k in &keys {
        tx.execute(
            "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))",
            &[k],
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("bytes tombstone lock: {e}")))?;
    }
    Ok(())
}

/// v60.1.0 (CIRISPersist#1070 item 3) — the tombstone write's side of
/// [`pg_lock_bytes_tombstones`]: the EXCLUSIVE lock on every bytes-plane
/// record among `tombstones`, sorted, taken in the tombstone's own transaction
/// before it is written.
async fn pg_lock_bytes_tombstones_exclusive(
    tx: &tokio_postgres::Transaction<'_>,
    tombstones: &[crate::federation::steward_purge::PurgeTombstone],
) -> Result<(), crate::federation::Error> {
    let mut keys: Vec<String> = tombstones
        .iter()
        .filter(|t| t.plane == crate::federation::steward_purge::PurgePlane::Blob)
        .map(|t| crate::federation::steward_purge::bytes_tombstone_lock_key(&t.record_ref))
        .collect();
    keys.sort();
    keys.dedup();
    for k in &keys {
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[k],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("bytes tombstone lock: {e}")))?;
    }
    Ok(())
}

/// v60.1.0 (CIRISPersist#1070 item 3) — every notice whose bytes-plane
/// tombstone names `sha256`, sorted, read inside the caller's transaction
/// AFTER [`pg_lock_bytes_tombstones`] took its lock
/// ([`refuse_tombstoned_at_write`](crate::federation::steward_purge::refuse_tombstoned_at_write)
/// decides which of them, if any, still stands). Empty on a test schema
/// below V187.
async fn pg_tombstone_at_write(
    tx: &tokio_postgres::Transaction<'_>,
    sha256: &[u8; 32],
    tombstones: &crate::federation::steward_purge::TombstoneFloor,
) -> Result<Vec<String>, crate::federation::BlobError> {
    if !tombstones.plane() {
        return Ok(Vec::new());
    }
    tx.query(
        "SELECT DISTINCT notice_id FROM cirislens.purge_tombstones \
          WHERE plane = $1 AND record_ref = $2 ORDER BY notice_id",
        &[
            &crate::federation::steward_purge::PurgePlane::Blob.as_str(),
            &hex::encode(sha256),
        ],
    )
    .await
    .map_err(|e| crate::federation::BlobError::Backend(format!("bytes tombstone read: {e}")))?
    .iter()
    .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::BlobError::Backend))
    .collect()
}

/// Both: lock every address, then refuse the first one a standing tombstone
/// names ([`refuse_tombstoned_at_write`](crate::federation::steward_purge::refuse_tombstoned_at_write)).
async fn pg_refuse_tombstoned_at_write(
    tx: &tokio_postgres::Transaction<'_>,
    shas: &[[u8; 32]],
    tombstones: &crate::federation::steward_purge::TombstoneFloor,
) -> Result<(), crate::federation::BlobError> {
    pg_lock_bytes_tombstones(tx, shas, tombstones.plane()).await?;
    for sha in shas {
        crate::federation::steward_purge::refuse_tombstoned_at_write(
            sha,
            pg_tombstone_at_write(tx, sha, tombstones).await?,
            tombstones,
        )?;
    }
    Ok(())
}

/// #957 — the batch's per-item constants.
struct PgChunkTx<'a> {
    stream_id: &'a str,
    epoch_i64: i64,
    scope: &'a str,
    tier: &'a str,
    owner_key_id: Option<&'a str>,
    /// #984 (V177) — the group the append named (the claim's
    /// `community_key_id`: owner, family or community), on each chunk row.
    group_key_id: Option<&'a str>,
    binding: Option<&'a crate::federation::EpochBinding>,
    bind_as_declared: bool,
    /// #969 — the STREAM-nonce slot a stream-keyed chunk was sealed at.
    stream_key: Option<crate::federation::StreamKeySlot>,
    /// v60.1.0 (#1070, #1113) — the in-transaction tombstone look's inputs.
    tombstones: &'a crate::federation::steward_purge::TombstoneFloor,
}

/// #957 — one item's append inside its savepoint: the blob row, the nonce
/// cap by the counter, the index row, the binding. Anything but `Ok` means
/// the caller rolls the savepoint back.
async fn pg_append_chunk_item(
    tx: &tokio_postgres::Transaction<'_>,
    c: &PgChunkTx<'_>,
    row: &PgChunkRow,
) -> Result<PgItemAppended, crate::federation::BlobError> {
    let be = |what: &'static str| {
        move |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("put_blob_chunk {what}: {e}"))
        }
    };
    let sha_vec = row.sha256.to_vec();
    // 0. v53.0.0 (CIRISEdge#763) — REPAIR. An eviction removes a chunk's
    //    bytes and keeps its stream position; re-adopting the IDENTICAL
    //    `(seq, chunk_sha)` brings the bytes back at that position and counts
    //    nothing (the position was counted when it was first stored). A
    //    DIFFERENT sha at a held position is still a conflict. Adoption only:
    //    a producer append never re-uses a position.
    let repair = if c.bind_as_declared {
        let held = tx
            .query_opt(
                "SELECT chunk_sha, epoch FROM cirislens.federation_stream_chunks \
                  WHERE stream_id = $1 AND seq = $2",
                &[&c.stream_id, &row.seq_i64],
            )
            .await
            .map_err(be("held position"))?;
        match held {
            None => false,
            Some(r) => {
                let held_sha: Vec<u8> =
                    r.safe_get_with("chunk_sha", crate::federation::BlobError::Backend)?;
                let held_epoch: i64 =
                    r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
                if held_sha != sha_vec || held_epoch != c.epoch_i64 {
                    return Ok(PgItemAppended::SeqConflict);
                }
                true
            }
        }
    } else {
        false
    };
    // v60.1.0 (#1070) — the tombstone again, under the write (the batch took
    // every item's lock when its transaction began).
    if let Err(t) = crate::federation::steward_purge::refuse_tombstoned_at_write(
        &row.sha256,
        pg_tombstone_at_write(tx, &row.sha256, c.tombstones).await?,
        c.tombstones,
    ) {
        return Ok(PgItemAppended::Purged(t.notice_id));
    }
    // 1. The chunk's bytes land as a normal federation_blobs row.
    //    Content-addressed + idempotent. Carries the cohort and the tier the
    //    door resolved (§11.1 / §12.1). #846 (§5) — the chunk's author is the
    //    claimed owner.
    let media_type_null: Option<String> = None;
    tx.execute(
        "INSERT INTO cirislens.federation_blobs (\
            sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
            cohort_scope, crypto_tier, author_key_id, group_key_id\
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (sha256) DO NOTHING",
        &[
            &sha_vec,
            &row.storage_kind,
            &row.bytes_inline,
            &row.external_ref,
            &row.size_bytes,
            &media_type_null,
            &c.scope,
            &c.tier,
            &c.owner_key_id,
            &c.group_key_id,
        ],
    )
    .await
    .map_err(be("blob insert"))?;
    if repair {
        // The position and its count stand; only the binding (removed with
        // the bytes) comes back, as declared.
        if let Some(b) = c.binding {
            let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO cirislens.federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
            )
            .await
            .map_err(be("repair bind"))?;
        }
        return Ok(PgItemAppended::Ok);
    }

    // 2. Nonce-safety cap (CEG §10.5.2/§10.5.3, Cut C3b). v52.0.0 (#957):
    //    the V165 counter, stepped and read back in one statement — a
    //    primary-key upsert that also row-locks the (stream, epoch) counter
    //    until commit, where it was a COUNT(*) over the stream's index range
    //    (quadratic per stream, and not serialized under READ COMMITTED).
    let counted: i64 = tx
        .query_one(
            "INSERT INTO cirislens.federation_stream_epoch_counts (stream_id, epoch, chunk_count) \
             VALUES ($1, $2, 1) \
             ON CONFLICT (stream_id, epoch) DO UPDATE \
               SET chunk_count = cirislens.federation_stream_epoch_counts.chunk_count + 1 \
             RETURNING chunk_count",
            &[&c.stream_id, &c.epoch_i64],
        )
        .await
        .map_err(be("epoch counter"))?
        .safe_get_with(0usize, crate::federation::BlobError::Backend)?;
    if crate::federation::blobs::epoch_chunk_cap_reached(u64::try_from(counted - 1).unwrap_or(0)) {
        return Ok(PgItemAppended::CapReached);
    }
    // 2b. v53.0.0 (#969, CC 5.3.3.1) — the stream-keyed slot: the counter is
    //     the count BEFORE this insert (the counter row is locked until
    //     commit), the epoch's DEK row is unterminated (and open, for a data
    //     chunk), and a `last` chunk stamps it terminated in this transaction.
    if let Some(slot) = c.stream_key {
        if counted - 1 != i64::from(slot.counter) {
            return Ok(PgItemAppended::StreamCounterMoved);
        }
        let open = if slot.last {
            tx.execute(
                "UPDATE cirislens.federation_stream_deks \
                    SET terminated_at = NOW(), closed_at = COALESCE(closed_at, NOW()) \
                  WHERE stream_id = $1 AND epoch = $2 AND terminated_at IS NULL",
                &[&c.stream_id, &c.epoch_i64],
            )
            .await
            .map_err(be("stream epoch terminate"))?
                == 1
        } else {
            tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM cirislens.federation_stream_deks \
                                WHERE stream_id = $1 AND epoch = $2 \
                                  AND closed_at IS NULL AND terminated_at IS NULL) AS b",
                &[&c.stream_id, &c.epoch_i64],
            )
            .await
            .map_err(be("stream epoch open"))?
            .safe_get_with("b", crate::federation::BlobError::Backend)?
        };
        if !open {
            return Ok(PgItemAppended::StreamEpochClosed);
        }
    }

    // 3. The stream-index row. The (stream_id, seq) PK enforces
    //    monotonicity — a re-used seq is a PK conflict (NOT idempotent: the
    //    append-only rule). V142: the chunk's PLAINTEXT size beside its
    //    stored size.
    let inserted = tx
        .execute(
            "INSERT INTO cirislens.federation_stream_chunks (\
                stream_id, seq, chunk_sha, epoch, size_bytes, plaintext_size_bytes\
             ) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (stream_id, seq) DO NOTHING",
            &[
                &c.stream_id,
                &row.seq_i64,
                &sha_vec,
                &c.epoch_i64,
                &row.size_bytes,
                &row.plaintext_i64,
            ],
        )
        .await
        .map_err(be("index insert"))?;
    if inserted == 0 {
        return Ok(PgItemAppended::SeqConflict);
    }

    // 4. #832 (§12.3 / I17) — the epoch binding, IN THIS TRANSACTION,
    //    conditional on the epoch still being the community's current enabled
    //    one. Refused ⇒ the item rolls back.
    if let Some(b) = c.binding {
        let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
        // #846 (§3) — an ADOPT records the binding as the author's fact, with
        // no key-state precondition; a WRITE binds the current enabled epoch
        // (I17). #848 — every chunk binds `(community, minter, epoch)`.
        let bind_sql = if c.bind_as_declared {
            "INSERT INTO cirislens.federation_community_blob_epoch \
                (at_rest_sha256, community_key_id, minter_key_id, epoch) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (at_rest_sha256) DO NOTHING"
        } else {
            "INSERT INTO cirislens.federation_community_blob_epoch \
                (at_rest_sha256, community_key_id, minter_key_id, epoch) \
             SELECT $1, $2, $3, $4 \
              WHERE EXISTS (SELECT 1 FROM cirislens.federation_community_dek \
                             WHERE community_key_id = $2 AND minter_key_id = $3 AND epoch = $4 \
                               AND key_state = 'enabled') \
                AND $4 = COALESCE((SELECT epoch FROM cirislens.federation_community_dek_epoch \
                                    WHERE community_key_id = $2 AND minter_key_id = $3), 0) \
             ON CONFLICT (at_rest_sha256) DO NOTHING"
        };
        let n = tx
            .execute(
                bind_sql,
                &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
            )
            .await
            .map_err(be("bind"))?;
        let already: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM cirislens.federation_community_blob_epoch \
                                WHERE at_rest_sha256 = $1 AND community_key_id = $2 \
                                  AND minter_key_id = $3 AND epoch = $4) AS b",
                &[&sha_vec, &b.community_key_id, &b.minter_key_id, &ep],
            )
            .await
            .map_err(be("bind check"))?
            .safe_get_with("b", crate::federation::BlobError::Backend)?;
        if n == 0 && !already {
            return Ok(PgItemAppended::EpochMoved);
        }
    }
    Ok(PgItemAppended::Ok)
}

async fn lock_community_tx(
    tx: &tokio_postgres::Transaction<'_>,
    community_key_id: &str,
) -> Result<(), crate::federation::BlobError> {
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtext('community_dek'), hashtext($1))",
        &[&community_key_id],
    )
    .await
    .map(|_| ())
    .map_err(|e| {
        crate::federation::BlobError::Backend(format!("community lock {community_key_id:?}: {e}"))
    })
}

impl PostgresBackend {
    /// Test-only: make the next `run_migrations` behave like a fresh process
    /// boot. See [`migration_guard::forget_for_tests`].
    ///
    /// `pub` under the same cfg as `run_migrations_through` and for the same
    /// reason: CI lints with `--all-features` on the LIB alone, where a
    /// `pub(crate)` test helper has no caller and reads as dead code.
    #[cfg(any(test, feature = "test-anchor"))]
    pub fn forget_migration_guard_for_tests(&self) {
        migration_guard::forget_for_tests(&self.dsn);
    }

    /// #848 (`BLOB_REPLICATION.md` §16, I66) — resolve the V145 minter
    /// sentinel to this node's own key. Postgres twin of the sqlite repair;
    /// see it for the reasoning. One transaction; a surviving sentinel aborts
    /// the boot. Returns the rows resolved.
    ///
    /// `node_key_id = None` — nothing is resolved, a surviving sentinel still
    /// aborts (see the sqlite twin).
    pub(crate) async fn repair_minter_sentinel(
        &self,
        node_key_id: Option<&str>,
    ) -> Result<usize, Error> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(|e| Error::Migration {
            sqlstate: None,
            detail: format!("postgres minter-sentinel resolution (#848): begin: {e}"),
        })?;
        let sentinel = crate::federation::key_grant::MINTER_SENTINEL;
        let mut n = 0usize;
        if let Some(node) = node_key_id {
            for table in [
                "cirislens.federation_community_dek_epoch",
                "cirislens.federation_community_dek",
                "cirislens.federation_community_dek_member_grants",
                "cirislens.federation_community_blob_epoch",
            ] {
                n += tx
                    .execute(
                        &format!("UPDATE {table} SET minter_key_id = $1 WHERE minter_key_id = $2"),
                        &[&node, &sentinel],
                    )
                    .await
                    .map_err(|e| Error::Migration {
                        sqlstate: None,
                        detail: format!("postgres minter-sentinel resolution (#848): {table}: {e}"),
                    })? as usize;
            }
        }
        let row = tx
            .query_one(
                "SELECT ((SELECT COUNT(*) FROM cirislens.federation_community_dek_epoch WHERE minter_key_id = $1) \
                       + (SELECT COUNT(*) FROM cirislens.federation_community_dek WHERE minter_key_id = $1) \
                       + (SELECT COUNT(*) FROM cirislens.federation_community_dek_member_grants WHERE minter_key_id = $1) \
                       + (SELECT COUNT(*) FROM cirislens.federation_community_blob_epoch WHERE minter_key_id = $1))::bigint AS n",
                &[&sentinel],
            )
            .await
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("postgres minter-sentinel resolution (#848): count: {e}"),
            })?;
        let remaining: i64 = row.safe_get_with("n", |detail| Error::Migration {
            sqlstate: None,
            detail,
        })?;
        if remaining != 0 {
            let _ = tx.rollback().await;
            return Err(Error::Migration {
                sqlstate: None,
                detail: format!(
                    "{remaining} community-DEK row(s) still carry the V145 minter sentinel after \
                     resolution to {node_key_id:?}; a minter of nobody cannot be served \
                     (CIRISPersist#848, BLOB_REPLICATION.md §16)"
                ),
            });
        }
        tx.commit().await.map_err(|e| Error::Migration {
            sqlstate: None,
            detail: format!("postgres minter-sentinel resolution (#848): commit: {e}"),
        })?;
        self.minter_sentinel_resolved
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(n)
    }

    /// v61 (the canonical's read storm) — **planner statistics at open**, the
    /// sqlite twin's postgres half. A table postgres has never analyzed (a
    /// fresh restore before autovacuum's first pass: `pg_stat_user_tables`
    /// has neither `last_analyze` nor `last_autoanalyze`) is planned without
    /// statistics, and the unpinned Live listing then bitmap-ANDs every
    /// visible row and sorts it (measured: 12,319 buffers for one page over
    /// a 2,002-row history, 13 once analyzed). This runs `ANALYZE` on
    /// `federation_attestations` once in that state; postgres samples a
    /// bounded number of rows (`default_statistics_target`), whatever the
    /// table's size. A failure is logged and the open proceeds.
    pub(crate) async fn plan_statistics_at_open(&self) {
        let r: Result<bool, String> = async {
            let client = self.get_client().await.map_err(|e| e.to_string())?;
            let row = client
                .query_opt(
                    "SELECT (last_analyze IS NULL AND last_autoanalyze IS NULL) \
                     FROM pg_stat_user_tables \
                     WHERE schemaname = 'cirislens' AND relname = 'federation_attestations'",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            let never = match row {
                Some(row) => row.try_get::<_, bool>(0).map_err(|e| e.to_string())?,
                None => false,
            };
            if never {
                client
                    .batch_execute("ANALYZE cirislens.federation_attestations")
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(never)
        }
        .await;
        match r {
            Ok(true) => tracing::info!("postgres: first ANALYZE of federation_attestations ran"),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "postgres: planner statistics at open failed; open proceeds")
            }
        }
    }

    /// #226 (V094) — assign `shard_key` to legacy `trace_events` rows that
    /// predate the sharded dedup index (their `shard_key` is `NULL`).
    ///
    /// Computes the byte-identical FNV shard the insert path binds
    /// ([`super::decompose::trace_dedup_shard_key_parts`]) so a
    /// post-migration re-ingest of the same trace still collides on the
    /// V094 `trace_events_dedup_sharded` UNIQUE index — dedup semantics are
    /// preserved across the migration, not just for new rows.
    ///
    /// Idempotent + batched. The V094 `trace_events_shard_backfill` partial
    /// index makes the `WHERE shard_key IS NULL` probe O(1) and empties as
    /// this runs; every new insert writes a non-`NULL` shard, so after the
    /// one-time backfill this is a near-free empty-index probe on each boot.
    /// Runs inside `run_migrations`, BEFORE the engine serves any write.
    /// v62.7.0 (V309; CIRISPersist#1330) — read every statement held before
    /// the V309 columns for them and for its attached-head name
    /// ([`crate::federation::edition2::index_reads::backfill_postgres`]).
    /// Idempotent and safe under a second worker; one empty partial-index
    /// probe once done. Runs on every open, as the shard-key backfill does,
    /// before the engine serves a read.
    pub async fn backfill_scan_columns(&self) -> Result<(), Error> {
        let mut client = self.get_client().await?;
        crate::federation::edition2::index_reads::backfill_postgres(&mut client)
            .await
            .map(|_| ())
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("V309 scan-column backfill: {e}"),
            })
    }

    /// v63.7.0 (V318) — index the rooms' membership records held before it
    /// ([`crate::federation::edition2::index_reads::fill_room_rows_postgres`]).
    async fn fill_room_rows(&self) -> Result<(), Error> {
        let mut client = self.get_client().await?;
        crate::federation::edition2::index_reads::fill_room_rows_postgres(&mut client)
            .await
            .map(|_| ())
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("V318 room-row fill: {e}"),
            })
    }

    async fn backfill_trace_dedup_shard_keys(&self) -> Result<(), Error> {
        const BATCH: i64 = 5_000;
        loop {
            let mut client = self.get_client().await?;
            let rows = client
                .query(
                    "SELECT event_id, ts, agent_id_hash, trace_id, thought_id, \
                     event_type, attempt_index \
                     FROM cirislens.trace_events WHERE shard_key IS NULL LIMIT $1",
                    &[&BATCH],
                )
                .await
                .map_err(|e| Error::Backend(format!("backfill select: {e}")))?;
            if rows.is_empty() {
                break;
            }
            let tx = client
                .transaction()
                .await
                .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
            for row in &rows {
                let event_id: i64 = row.safe_get_with(0, Error::Backend)?;
                let ts: chrono::DateTime<chrono::Utc> = row.safe_get_with(1, Error::Backend)?;
                let agent_id_hash: Option<String> = row.safe_get_with(2, Error::Backend)?;
                let trace_id: String = row.safe_get_with(3, Error::Backend)?;
                let thought_id: String = row.safe_get_with(4, Error::Backend)?;
                let event_type: String = row.safe_get_with(5, Error::Backend)?;
                let attempt_index: i32 = row.safe_get_with(6, Error::Backend)?;
                let shard: i16 = super::decompose::trace_dedup_shard_key_parts(
                    agent_id_hash.as_deref().unwrap_or(""),
                    &trace_id,
                    &thought_id,
                    &event_type,
                    u32::try_from(attempt_index).unwrap_or(0),
                );
                tx.execute(
                    "UPDATE cirislens.trace_events SET shard_key = $1 \
                     WHERE event_id = $2 AND ts = $3",
                    &[&shard, &event_id, &ts],
                )
                .await
                .map_err(|e| Error::Backend(format!("backfill update: {e}")))?;
            }
            tx.commit()
                .await
                .map_err(|e| Error::Backend(format!("commit: {e}")))?;
        }
        Ok(())
    }

    /// Connect via libpq-style connection string and return a backend
    /// with a configured connection pool.
    ///
    /// `dsn` examples:
    /// - `postgres://user:pass@host:5432/dbname`
    /// - `host=db user=lens password=… dbname=cirislens`
    pub async fn connect(dsn: &str) -> Result<Self, Error> {
        Self::connect_sized(dsn, None, POOL_WAIT_TIMEOUT).await
    }

    /// [`Self::connect`], with the pool's `max_size` set when `Some` (else
    /// [`pool_config`]'s floored default) and a checkout that waits at most
    /// `wait` for a free connection.
    async fn connect_sized(
        dsn: &str,
        max_size: Option<usize>,
        wait: std::time::Duration,
    ) -> Result<Self, Error> {
        let pg_config: tokio_postgres::Config = dsn
            .parse()
            .map_err(|e: tokio_postgres::Error| Error::Backend(format!("dsn parse: {e}")))?;

        let mgr_config = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        let mut cfg = Config::new();
        cfg.host = pg_config.get_hosts().first().map(|h| match h {
            tokio_postgres::config::Host::Tcp(s) => s.clone(),
            // CIRISPersist#200 — `Host::Unix` is `#[cfg(unix)]` in
            // tokio-postgres (Unix-domain socket addresses don't exist on
            // Windows). The arm is unreachable on Windows by construction;
            // the gate keeps the match exhaustive across both targets.
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(p) => p.to_string_lossy().into_owned(),
        });
        cfg.port = pg_config.get_ports().first().copied();
        cfg.user = pg_config.get_user().map(str::to_owned);
        cfg.password = pg_config
            .get_password()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        cfg.dbname = pg_config.get_dbname().map(str::to_owned);
        cfg.manager = Some(mgr_config);
        // v59.1.2 — never deadpool's bare default: a CPU-derived size with no
        // timeouts wedged 1-vCPU nodes for good (see `pool_config`).
        cfg.pool = Some(pool_config(max_size, available_cpus()));

        let pool = persist_runtime_pool(&cfg, NoTls)
            .map_err(|e| Error::Backend(format!("pool create: {e}")))?;

        Ok(Self {
            pool,
            dsn: dsn.to_owned(),
            #[cfg(feature = "cirisaudit")]
            merkle_signer: std::sync::RwLock::new(None),
            inline_bytes_cap: std::sync::atomic::AtomicUsize::new(
                crate::federation::DEFAULT_INLINE_BYTES_CAP,
            ),
            schema_resolver: std::sync::RwLock::new(std::sync::Arc::new(
                crate::federation::NoOpSchemaResolver,
            )),
            node_key_id: std::sync::RwLock::new(None),
            withdraws_delegation_depth: std::sync::atomic::AtomicUsize::new(
                crate::federation::topology::DEFAULT_DELEGATION_DEPTH,
            ),
            minter_sentinel_resolved: std::sync::atomic::AtomicBool::new(false),
            edition_upgrade_report: std::sync::Mutex::new(None),
            checkout_wait: wait,
            persist_timer: super::postgres_runtime_connect::capture_persist_timer(),
            admission_gate: std::sync::RwLock::new(None),
            self_key_id: std::sync::RwLock::new(None),
            peer_write_quota: crate::federation::replication::admission::PeerWriteQuota::new(),
            perceptual_hash_matcher: std::sync::RwLock::new(None),
            repo_stats_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            scoring_factors_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            wire_index_locks: Default::default(),
            #[cfg(test)]
            test_hooks: Default::default(),
        })
    }

    /// v2.3 (CIRISPersist#103) — override the default inline-byte cap
    /// for the [`crate::federation::BlobStorage`] trait's `put_blob`.
    /// Callers larger than the cap on the `Inline` arm receive
    /// [`crate::federation::BlobError::InlineSizeExceeded`].
    pub fn with_inline_bytes_cap(self, cap: usize) -> Self {
        self.inline_bytes_cap
            .store(cap, std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// v52.0.0 (#954) — set the inline cap on a SHARED backend (an Engine's
    /// `Arc`), which [`Self::with_inline_bytes_cap`] cannot reach.
    pub fn set_inline_bytes_cap(&self, cap: usize) {
        self.inline_bytes_cap
            .store(cap, std::sync::atomic::Ordering::Relaxed);
    }

    /// Construct from an already-built deadpool. For tests / advanced
    /// embeddings (e.g. lens binary that wants to share a pool with
    /// other queries).
    ///
    /// `dsn` is required so the migration phase (v0.1.5+) can spin up
    /// a dedicated single-use connection to hold the advisory lock —
    /// see [`run_migrations`](Backend::run_migrations) and the
    /// `MIGRATION_LOCK_ID` doc.
    pub fn from_pool(pool: Pool, dsn: impl Into<String>) -> Self {
        Self {
            pool,
            dsn: dsn.into(),
            #[cfg(feature = "cirisaudit")]
            merkle_signer: std::sync::RwLock::new(None),
            inline_bytes_cap: std::sync::atomic::AtomicUsize::new(
                crate::federation::DEFAULT_INLINE_BYTES_CAP,
            ),
            schema_resolver: std::sync::RwLock::new(std::sync::Arc::new(
                crate::federation::NoOpSchemaResolver,
            )),
            node_key_id: std::sync::RwLock::new(None),
            withdraws_delegation_depth: std::sync::atomic::AtomicUsize::new(
                crate::federation::topology::DEFAULT_DELEGATION_DEPTH,
            ),
            minter_sentinel_resolved: std::sync::atomic::AtomicBool::new(false),
            edition_upgrade_report: std::sync::Mutex::new(None),
            checkout_wait: POOL_WAIT_TIMEOUT,
            persist_timer: super::postgres_runtime_connect::capture_persist_timer(),
            admission_gate: std::sync::RwLock::new(None),
            self_key_id: std::sync::RwLock::new(None),
            peer_write_quota: crate::federation::replication::admission::PeerWriteQuota::new(),
            perceptual_hash_matcher: std::sync::RwLock::new(None),
            repo_stats_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            scoring_factors_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            wire_index_locks: Default::default(),
            #[cfg(test)]
            test_hooks: Default::default(),
        }
    }

    /// v4.0 (CIRISConformance#11 round 2) — this backend's
    /// repository-statistics cache (§7.1). The engine / FFI
    /// `cache_stats()` accessor reads from here so observability reports
    /// *this* backend's cache, not a process global.
    pub fn repo_stats_cache(
        &self,
    ) -> &std::sync::Arc<crate::ceg::aggregates::repository::RepositoryStatsCache> {
        &self.repo_stats_cache
    }

    /// v5.3.0 (CIRISPersist#195) — this backend's scoring-factors cache
    /// (§7.1). The engine / FFI `cache_stats()` accessor reads from here
    /// so observability reports *this* backend's cache, not a process
    /// global. Parity with [`Self::repo_stats_cache`].
    pub fn scoring_factors_cache(
        &self,
    ) -> &std::sync::Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache> {
        &self.scoring_factors_cache
    }

    /// v3.4.0 (CIRISPersist#123) — install the trust-weighted
    /// [`AdmissionGate`](crate::federation::AdmissionGate). Passing
    /// `None` clears the gate (bootstrap-permissive). The four write
    /// paths (`put_blob`, `put_attestation`, `put_revocation`,
    /// `put_contribution`) consult the gate BEFORE any DB work; an
    /// unauthorized writer learns nothing about FK / schema /
    /// signature state past the gate's verdict.
    pub fn set_admission_gate(&self, gate: Option<crate::federation::AdmissionGate>) {
        *self
            .admission_gate
            .write()
            .unwrap_or_else(|p| p.into_inner()) = gate;
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — declare this node's own federation
    /// key_id, enabling the de-admission gate ([`crate::federation::admission::check_peer_deadmission`]).
    /// Mirrors [`Self::set_admission_gate`]'s install-at-open shape.
    pub fn set_self_key_id(&self, key_id: Option<String>) {
        *self.self_key_id.write().expect("self_key_id lock") = key_id;
    }

    /// This node's declared own key_id, if the host installed one.
    pub fn self_key_id(&self) -> Option<String> {
        self.self_key_id.read().expect("self_key_id lock").clone()
    }

    /// Snapshot of the currently-installed admission gate, if any.
    pub fn admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        self.admission_gate
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// v3.6.0 (CIRISPersist#134) — install the perceptual-hash matcher
    /// consulted by `put_blob_signing` for inline-body writes. `None`
    /// removes the hook (the default state).
    pub fn set_perceptual_hash_matcher(&self, matcher: Option<crate::federation::SharedMatcher>) {
        *self
            .perceptual_hash_matcher
            .write()
            .unwrap_or_else(|p| p.into_inner()) = matcher;
    }

    /// v2.5.0 (CIRISPersist#102 Ask 4) — install a per-axis
    /// envelope-schema resolver for the `put_attestation` admission
    /// hook. Defaults to [`crate::federation::NoOpSchemaResolver`];
    /// override here for deployments that want envelope validation
    /// against per-axis JSON Schemas (FSD-002 §4.9.1).
    pub fn set_schema_resolver(
        &self,
        resolver: std::sync::Arc<dyn crate::federation::SchemaResolver>,
    ) {
        *self
            .schema_resolver
            .write()
            .unwrap_or_else(|p| p.into_inner()) = resolver;
    }

    /// Snapshot the currently-installed schema resolver. Returns the
    /// default no-op resolver when nothing's been wired.
    pub fn schema_resolver(&self) -> std::sync::Arc<dyn crate::federation::SchemaResolver> {
        self.schema_resolver
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// v50.0.0 (CIRISPersist#928, review H2) — the host's explicit opt-in to
    /// a deeper `withdraws` proxy walk (CC 4.1.1 "configurable"), clamped at
    /// the 16 ceiling. The depth is recorded with every `withdraws` admitted
    /// under it, and the read-time re-derivation walks at the ROW's depth.
    pub fn set_withdraws_delegation_depth(&self, depth: usize) {
        self.withdraws_delegation_depth.store(
            crate::federation::effective_delegation_depth(Some(depth)),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// v30.2.0 (CIRISPersist#607) — tell this backend which federation key IS
    /// this node.
    ///
    /// Required before any reserved-prefix rule carrying a
    /// `required_delegation_scope` can admit: resolving "does THIS NODE trust
    /// the root that conferred the emitter's role" needs an identity to ask on
    /// behalf of, and asking on behalf of the ATTESTER is answered by rows the
    /// attester signs itself.
    ///
    /// Set by the host (`Engine`), never inferred here. A backend that guesses
    /// its own identity is a backend that can be told the wrong one.
    pub fn set_node_key_id(&self, key_id: impl Into<String>) {
        *self.node_key_id.write().expect("node_key_id lock") = Some(key_id.into());
    }

    /// Test seam (#984 row 9) — a handle no Engine has told its key: what a
    /// host's own handle looks like under a signer that answers asynchronously.
    #[cfg(test)]
    pub(crate) fn forget_node_key_id(&self) {
        *self.node_key_id.write().expect("node_key_id lock") = None;
    }

    /// v62.0.0 (slice E2b) — [`crate::store::edition_upgrade::delete_earlier_store`]
    /// on this database. `DryRun` finds, guards and counts on a connection of
    /// its own and changes nothing. `Delete` is this backend's migration
    /// phase (the upgrade runs inside its advisory lock, then the baseline);
    /// a process that already migrated this database reports what it finds.
    pub async fn edition_upgrade(
        &self,
        mode: crate::store::edition_upgrade::UpgradeMode,
    ) -> Result<crate::store::edition_upgrade::UpgradeReport, Error> {
        use crate::store::edition_upgrade as eu;
        if mode == eu::UpgradeMode::Delete {
            self.run_migrations().await?;
            if let Some(r) = self.last_edition_upgrade() {
                return Ok(r);
            }
        }
        let mut client = self.dedicated_connect().await?;
        let (report, _) =
            eu::postgres::upgrade_locked(&mut client, eu::UpgradeMode::DryRun).await?;
        Ok(eu::UpgradeReport { mode, ..report })
    }

    /// v62.0.0 (slice E2b) — what this backend's open found of an earlier
    /// (edition-1) store and did about it; `None` when the open did not look
    /// (an in-memory store, a view over another backend's handles).
    pub fn last_edition_upgrade(&self) -> Option<crate::store::edition_upgrade::UpgradeReport> {
        self.edition_upgrade_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// #848 — has [`Self::repair_minter_sentinel`] completed on this backend?
    pub fn minter_sentinel_resolved(&self) -> bool {
        self.minter_sentinel_resolved
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Install the Merkle-hook signer for v1.5.0 audit-service
    /// transparency. Engine layer wires this in at construction with
    /// `Arc::clone(&self.local_signer)`. Passing `None` disables
    /// the hook (no-op path). Idempotent — calling twice replaces
    /// the prior signer.
    ///
    /// # Phase C scope
    ///
    /// Only the field + setter are added in Phase C; Engine-layer
    /// wiring lands in Phase G/H.
    #[cfg(feature = "cirisaudit")]
    pub fn set_merkle_signer(&self, signer: Option<std::sync::Arc<crate::signing::LocalSigner>>) {
        // RwLock write — set-once at startup, but rwlock keeps the
        // surface flexible for live reconfigures (e.g. key rotation).
        let mut guard = self
            .merkle_signer
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *guard = signer;
    }

    /// Snapshot the currently-installed Merkle signer (Phase C
    /// ingest path uses this to gate the hook).
    #[cfg(feature = "cirisaudit")]
    pub fn merkle_signer(&self) -> Option<std::sync::Arc<crate::signing::LocalSigner>> {
        let guard = self.merkle_signer.read().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }

    /// Borrow the underlying pool. Phase 2's `peer-replicate` channel
    /// uses this to share connections for `LISTEN`/`NOTIFY`.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// v61 (CIRISPersist#1166) — how long this backend's checkout waits for
    /// a connection before the pool is exhausted (for a holder of the bare
    /// pool that checks out through [`checkout_bounded`]).
    #[cfg(feature = "cirisaudit")]
    pub(crate) fn checkout_wait(&self) -> std::time::Duration {
        self.checkout_wait
    }

    /// v59.1.2 — check out one pooled connection, waiting at most the
    /// backend's checkout wait ([`POOL_WAIT_TIMEOUT`] unless a test set
    /// one). The one place a starved pool becomes
    /// [`CheckoutError::Exhausted`]; [`Self::get_client`] and the audit and
    /// secrets doors map it into their own typed `PoolExhausted`.
    ///
    /// The timer runs where persist's tokio has a reactor: inline on a
    /// persist runtime thread, else on the runtime captured at construction,
    /// raced against the checkout polled here (a waker, no reactor needed:
    /// the #705 shape, where Edge polls this pool from its own tokio copy).
    pub(crate) async fn checkout(&self) -> Result<deadpool_postgres::Object, CheckoutError> {
        checkout_bounded(
            &self.pool,
            self.checkout_wait,
            self.persist_timer.as_deref(),
        )
        .await
    }

    /// Acquire a pooled connection, with a **bounded retry on transient
    /// acquisition failure** (CIRISPersist#200 follow-on).
    ///
    /// Connection *acquisition* is idempotent — no query has run yet — so a
    /// retry here can never duplicate a write; it only smooths a momentary DB
    /// unavailability (restart / brief overload / failover, or a CI service-
    /// container blip — the class behind the rare `nextest` exit-102 flake
    /// that had no reproducible failing test). The happy path takes one
    /// iteration (no added cost); a hard-down DB still surfaces the real error
    /// after a short, bounded backoff (50 + 100 + 150 ms).
    ///
    /// v59.1.2 — a pool that stayed exhausted for its whole wait is NOT
    /// retried: it is [`Error::PoolExhausted`] at once (a retry would only
    /// multiply the wait by the attempt count).
    pub(crate) async fn get_client(&self) -> Result<deadpool_postgres::Object, Error> {
        const MAX_ATTEMPTS: u32 = 4;
        let mut last_err = None;
        for attempt in 1..=MAX_ATTEMPTS {
            match self.checkout().await {
                Ok(client) => return Ok(client),
                Err(CheckoutError::Exhausted { waited }) => {
                    return Err(Error::PoolExhausted { waited });
                }
                Err(CheckoutError::Failed(e)) => {
                    last_err = Some(e);
                    if attempt < MAX_ATTEMPTS {
                        // v61.1.0 (#1231): off-runtime this pauses on
                        // persist's timer; `tokio::time::sleep` panicked there.
                        super::postgres_runtime_connect::pause(
                            std::time::Duration::from_millis(u64::from(attempt) * 50),
                            self.persist_timer.as_deref(),
                        )
                        .await;
                    }
                }
            }
        }
        Err(Error::Backend(format!(
            "pool get (after {MAX_ATTEMPTS} attempts): {}",
            last_err.expect("loop ran at least once")
        )))
    }

    /// v4.7.0 (CIRISPersist#177) — register an `accord_public_keys`
    /// pubkey and return a typed [`KeyRegistrationOutcome`] instead of a
    /// bare `Ok(())` that hid insert-vs-match-vs-rotation. Inserts
    /// `ON CONFLICT (key_id) DO NOTHING`; on a no-op (conflict) it reads
    /// the stored pubkey on the same client and classifies via the
    /// shared [`crate::store::classify_key_registration`]. The idempotent
    /// boot path stays non-throwing — a `RotationCollision` is a normal
    /// return value (the trust signal CIRISAgent#809 surfaces), not an
    /// error.
    pub async fn register_accord_public_key(
        &self,
        key_id: &str,
        public_key_base64: &str,
        algorithm: &str,
        description: Option<&str>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        added_by: Option<&str>,
    ) -> Result<crate::store::KeyRegistrationOutcome, Error> {
        let client = self.get_client().await?;
        let inserted = client
            .execute(
                "INSERT INTO cirislens.accord_public_keys \
                    (key_id, public_key_base64, algorithm, description, expires_at, added_by) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (key_id) DO NOTHING",
                &[
                    &key_id,
                    &public_key_base64,
                    &algorithm,
                    &description,
                    &expires_at,
                    &added_by,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("register insert: {e}")))?;
        if inserted == 1 {
            return Ok(crate::store::KeyRegistrationOutcome::Registered);
        }
        // Conflict — read the stored pubkey on the same client to classify.
        let existing: Option<String> = client
            .query_opt(
                "SELECT public_key_base64 FROM cirislens.accord_public_keys WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("register read: {e}")))?
            .map(|r| r.try_get::<_, String>(0))
            .transpose()
            .map_err(|e| Error::Backend(format!("register read col: {e}")))?;
        Ok(crate::store::classify_key_registration(
            false,
            existing.as_deref(),
            public_key_base64,
        ))
    }

    /// v24.1.0 (CIRISPersist#559) — give the migration session a `lock_timeout`
    /// if, and only if, it does not already have one.
    ///
    /// `SHOW lock_timeout` returns `"0"` when disabled, which is what the
    /// pre-#559 session always had. A non-`"0"` value means the DSN's
    /// `options=-c lock_timeout=…` reached this session (the CIRISAgent 2.9.7
    /// workaround), and it WINS: a first-class default that clobbered the seam
    /// a consumer is already reaching through would break the very deployment
    /// this issue came from.
    ///
    /// The chosen value converts an unbounded hang into a SQLSTATE-carrying
    /// `55P03` that `extract_sqlstate` already surfaces distinctly.
    async fn apply_migration_lock_timeout(
        &self,
        client: &tokio_postgres::Client,
    ) -> Result<(), Error> {
        let current: String = client
            .query_one("SHOW lock_timeout", &[])
            .await
            .map_err(|e| migration_error("read lock_timeout", e))?
            .try_get(0)
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("read lock_timeout column: {e}"),
            })?;
        if current.trim() != "0" {
            tracing::info!(
                lock_timeout = %current,
                "ciris-persist: migration session inherited lock_timeout from the DSN — honoured"
            );
            return Ok(());
        }
        let configured = std::env::var("CIRIS_PERSIST_MIGRATION_LOCK_TIMEOUT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MIGRATION_LOCK_TIMEOUT.to_owned());
        if configured.trim() == "0" {
            tracing::warn!(
                "ciris-persist: migration lock_timeout explicitly disabled — DDL will wait \
                 indefinitely for table locks (the pre-CIRISPersist#559 behaviour)"
            );
            return Ok(());
        }
        // The value is an operator-supplied interval, so it is bound as a
        // PARAMETER through `set_config` rather than interpolated into SQL —
        // `SET` does not take parameters, and building the statement by
        // formatting would put an env var into a query string.
        client
            .execute(
                "SELECT set_config('lock_timeout', $1, false)",
                &[&configured],
            )
            .await
            .map_err(|e| migration_error("set lock_timeout", e))?;
        tracing::info!(
            lock_timeout = %configured,
            "ciris-persist: migration session lock_timeout set (CIRISPersist#559)"
        );
        Ok(())
    }

    /// v24.1.0 (CIRISPersist#559) — acquire [`MIGRATION_LOCK_ID`] with a
    /// deadline and a progress signal, instead of blocking forever.
    ///
    /// `pg_try_advisory_lock` in a loop rather than `pg_advisory_lock`, for two
    /// reasons the issue names: a follower gets to bound its OWN wait, and it
    /// gets to say what it is waiting FOR. #937's report reads "the log did not
    /// advance by a single line for 15 minutes" — a boot that is legitimately
    /// waiting on a sibling's cold-start migration is indistinguishable from a
    /// hang unless it says so.
    ///
    /// The budget is separate from (and far more generous than) the statement
    /// `lock_timeout`: waiting on a peer doing necessary work and waiting on a
    /// foreign tenant's `DELETE` deserve different patience.
    async fn acquire_migration_lock(&self, client: &tokio_postgres::Client) -> Result<(), Error> {
        let budget_secs = env_u64(
            "CIRIS_PERSIST_MIGRATION_LOCK_WAIT_SECS",
            DEFAULT_MIGRATION_LOCK_WAIT_SECS,
        );
        let started = crate::host::clock::monotonic_now();
        let mut last_progress = started;
        loop {
            let acquired: bool = client
                .query_one("SELECT pg_try_advisory_lock($1)", &[&MIGRATION_LOCK_ID])
                .await
                .map_err(|e| migration_error("acquire advisory lock", e))?
                .try_get(0)
                .map_err(|e| Error::Migration {
                    sqlstate: None,
                    detail: format!("read pg_try_advisory_lock result: {e}"),
                })?;
            if acquired {
                return Ok(());
            }
            let waited = started.elapsed();
            // `0` means the operator asked for the pre-#559 unbounded wait.
            if budget_secs > 0 && waited.as_secs() >= budget_secs {
                return Err(Error::MigrationLockTimeout {
                    lock_id: MIGRATION_LOCK_ID,
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    lock_id_low: MIGRATION_LOCK_ID as u32,
                    waited_secs: waited.as_secs(),
                });
            }
            if last_progress.elapsed() >= MIGRATION_LOCK_PROGRESS_EVERY {
                last_progress = crate::host::clock::monotonic_now();
                tracing::info!(
                    lock_id = MIGRATION_LOCK_ID,
                    waited_secs = waited.as_secs(),
                    budget_secs,
                    "ciris-persist: waiting for the migration advisory lock — another \
                     occurrence is migrating this database"
                );
            }
            crate::host::rt::sleep(std::time::Duration::from_millis(250)).await;
        }
    }

    /// Open a one-shot non-pooled connection. Used by
    /// [`Backend::run_migrations`] to hold the session-scoped
    /// advisory lock. When the returned client drops, the
    /// connection task observes EOF and the session ends — the lock
    /// auto-releases. Includes the panic-mid-migration case.
    async fn dedicated_connect(&self) -> Result<tokio_postgres::Client, Error> {
        dedicated_connect_to(&self.dsn).await
    }
}

/// A one-shot, non-pooled connection to `dsn` (see
/// [`PostgresBackend::dedicated_connect`]); also the genesis scratch's admin
/// connection (CIRISPersist#1002).
pub(crate) async fn dedicated_connect_to(dsn: &str) -> Result<tokio_postgres::Client, Error> {
    let (client, connection) =
        tokio_postgres::connect(dsn, NoTls)
            .await
            .map_err(|e| Error::Migration {
                sqlstate: extract_sqlstate(&e),
                detail: format!("dedicated connect: {e}"),
            })?;
    // Detached: the connection task ends when the client drops.
    drop(crate::host::rt::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!(error = %e, "migration-lock connection terminated");
        }
    }));
    Ok(client)
}

// v62.0.0 (json-cut C5): the PostgreSQL genesis scratch (the throwaway
// database a bundle/1 ceremony replay ran on, its reaper and its DSN rewrite)
// is deleted with the ceremony.

/// Walk the std::error::Error source chain; if a tokio-postgres
/// error is found, return its SQLSTATE class+code as a stable string.
///
/// Used by [`Backend::run_migrations`] to surface 42P07 / 40P01 /
/// 08006 distinctly to the lens. Every fallible Postgres path goes
/// through `tokio_postgres::Error` somewhere in the source chain;
/// refinery wraps it but doesn't strip it.
fn extract_sqlstate(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(pg_err) = e.downcast_ref::<tokio_postgres::Error>() {
            return pg_err.code().map(|c| c.code().to_owned());
        }
        cur = e.source();
    }
    None
}

/// Format a migration-phase error with the SQLSTATE prepended
/// (when available) so the Display string is greppable in lens
/// logs without separate field-extraction.
/// v62.0.0 (P6) — a [`crate::store::migration_runner::MigrationError`] as
/// [`Error::Migration`], in [`migration_error`]'s `stage: [code] detail` form.
fn runner_error(stage: &str, err: crate::store::migration_runner::MigrationError) -> Error {
    let sqlstate = err.sqlstate().map(str::to_owned);
    let detail = match &sqlstate {
        Some(code) => format!("{stage}: [{code}] {err}"),
        None => format!("{stage}: {err}"),
    };
    Error::Migration { sqlstate, detail }
}

fn migration_error<E>(stage: &str, err: E) -> Error
where
    E: std::error::Error + 'static,
{
    let sqlstate = extract_sqlstate(&err);
    let detail = match &sqlstate {
        Some(code) => format!("{stage}: [{code}] {err}"),
        None => format!("{stage}: {err}"),
    };
    Error::Migration { sqlstate, detail }
}

impl Backend for PostgresBackend {
    /// v62.0.5 — see [`Backend::trace_blob_held`].
    async fn trace_blob_held(&self, sha256: &[u8; 32]) -> Result<bool, Error> {
        crate::federation::BlobStorage::has_blob(self, sha256)
            .await
            .map_err(|e| Error::Backend(format!("trace_blob_held: {e}")))
    }

    /// v62.0.5 — see [`Backend::discard_trace_blob`].
    async fn discard_trace_blob(&self, sha256: &[u8; 32]) -> Result<(), Error> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Stated)
            .await
            .map(|_| ())
            .map_err(|e| Error::Backend(format!("discard_trace_blob: {e}")))
    }

    /// v62.0.1 — a trace blob on the blob plane
    /// (`crate::federation::trace_blob_floor::store_trace_blob_on`); restored
    /// after v62.0.0 deleted it, which refused every row-form trace.
    async fn store_trace_blob(
        &self,
        sha256: &[u8; 32],
        blob: Vec<u8>,
        cohort_scope: &str,
        group_key_id: Option<&str>,
        author_key_id: &str,
    ) -> Result<(), Error> {
        crate::federation::trace_blob_floor::store_trace_blob_on(
            self,
            sha256,
            blob,
            cohort_scope,
            group_key_id,
            author_key_id,
        )
        .await
    }

    /// v4.0 (CIRISPersist#160, FSD §4.4) — delegate to the
    /// `FederationDirectory` occurrence→identity lookup; `None` means
    /// the singleton-identity fallback (occurrence == identity).
    async fn resolve_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<String>, Error> {
        // ACTIVE binding only (PR #761 review) — a revoked occurrence falls
        // back to its singleton identity, severing inherited membership.
        // v62.0.0 (v62 P5c) — else the key's OWNER: a node or an agent is
        // never an occurrence of a person (CC rc21 3.3.6).
        let human = crate::federation::self_collective::human_of(self, occurrence_key_id)
            .await
            .map_err(|e| Error::Backend(format!("resolve_identity_for_occurrence: {e}")))?;
        Ok(human)
    }

    /// v4.0 (CIRISPersist#160, FSD §4.6) — family-half of the writer
    /// admission for the write-path cohort_scope gate.
    async fn admission_family_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, Error> {
        use crate::federation::FederationDirectory;
        // v38.2.0 (#757 follow-on) — the ACTIVE fold, not raw containment:
        // see `FederationDirectory::active_community_key_ids_for`.
        self.active_family_key_ids_for(member_identity_key_id)
            .await
            .map_err(|e| Error::Backend(format!("admission_family_key_ids: {e}")))
    }

    /// v4.0 (CIRISPersist#160, FSD §4.6) — community-half of the writer
    /// admission for the write-path cohort_scope gate.
    async fn admission_community_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, Error> {
        use crate::federation::FederationDirectory;
        // v38.2.0 (#757 follow-on) — same ONE fold as the write gate.
        self.active_community_key_ids_for(member_identity_key_id)
            .await
            .map_err(|e| Error::Backend(format!("admission_community_key_ids: {e}")))
    }

    async fn insert_trace_events_batch(
        &self,
        rows: &[TraceEventRow],
    ) -> Result<InsertReport, Error> {
        if rows.is_empty() {
            return Ok(InsertReport::default());
        }

        let mut client = self.get_client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;

        // v32.1.0 (CIRISPersist#606) — ONE admission instant for the whole
        // batch, allocated inside this transaction.
        //
        // One per batch, not one per row: the rows of a batch arrived together,
        // so they were admitted together, and a per-row instant would invent an
        // ordering the arrival did not have.
        //
        // Through `monotonic_admission_instant` rather than a bare `now()`,
        // because `MAX(admitted_at)` is the liveness reading. Under a backward
        // clock step a bare now() writes values BELOW the existing max, so the
        // max freezes and the plane reads dark while traces are actively
        // landing — the same false-outage this issue exists to remove,
        // re-introduced from the other side. Reading the max inside the
        // transaction is what makes the allocation race-free against a
        // concurrent batch.
        let last_admitted: Option<chrono::DateTime<chrono::Utc>> = tx
            .query_one(
                "SELECT MAX(admitted_at)::TIMESTAMPTZ AS m FROM cirislens.trace_events",
                &[],
            )
            .await
            .map_err(|e| Error::Backend(format!("read max admitted_at: {e}")))?
            .try_get("m")
            .map_err(|e| Error::Backend(format!("decode max admitted_at: {e}")))?;
        let admitted_at = crate::federation::types::monotonic_admission_instant(
            crate::host::clock::now(),
            last_admitted,
        );

        // Build one INSERT ... VALUES (...), (...), ...
        // ON CONFLICT (trace_id, thought_id, event_type, attempt_index, ts)
        // DO NOTHING
        // The conflict target matches the V001 UNIQUE index
        // `trace_events_dedup`.
        const COLS: &str = "trace_id, thought_id, task_id, step_point, event_type, \
                            attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                            trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                            signature, signing_key_id, signature_verified, schema_version, \
                            pii_scrubbed, audit_sequence_number, audit_entry_hash, audit_signature, \
                            original_content_hash, scrub_key_id, scrub_timestamp, \
                            agent_role, agent_template, deployment_domain, \
                            deployment_type, deployment_region, deployment_trust_mode, \
                            verification_source, cohort_scope, cohort_target_id, \
                            pqc_key_id, \
                            shard_key, \
                            scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                            admitted_at";
        // v32.0.0 (#690) — 40 -> 43, and now DERIVED rather than restated.
        //
        // The placeholder generator below multiplies by this, so a hand-kept
        // count that disagreed with `COLS` produced a runtime bind failure, not
        // a compile error — and only on a real Postgres, which the memory and
        // sqlite legs never reach. Counting the commas in `COLS` at compile
        // time makes the two impossible to disagree: same discipline as the
        // certify axis-key list (#694), one plane down.
        const fn count_cols(s: &str) -> usize {
            let b = s.as_bytes();
            let mut i = 0;
            let mut n = 1;
            while i < b.len() {
                if b[i] == b',' {
                    n += 1;
                }
                i += 1;
            }
            n
        }
        const N_COLS: usize = count_cols(COLS);

        let mut sql = String::with_capacity(2048);
        sql.push_str("INSERT INTO cirislens.trace_events (");
        sql.push_str(COLS);
        sql.push_str(") VALUES ");

        let mut params: Vec<Box<dyn ToSql + Sync + Send>> = Vec::with_capacity(rows.len() * N_COLS);
        for (i, row) in rows.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            sql.push('(');
            for c in 0..N_COLS {
                if c > 0 {
                    sql.push(',');
                }
                let placeholder_idx = i * N_COLS + c + 1;
                sql.push('$');
                sql.push_str(&placeholder_idx.to_string());
            }
            sql.push(')');

            // Audit anchor extraction — only ACTION_RESULT rows.
            let (audit_seq, audit_hash, audit_sig): (Option<i64>, Option<String>, Option<String>) =
                if row.event_type == ReasoningEventType::ActionResult {
                    let seq = row
                        .payload
                        .get("audit_sequence_number")
                        .and_then(|v| v.as_i64());
                    let hash = row
                        .payload
                        .get("audit_entry_hash")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let sig = row
                        .payload
                        .get("audit_signature")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    (seq, hash, sig)
                } else {
                    (None, None, None)
                };

            params.push(Box::new(row.trace_id.clone()));
            params.push(Box::new(row.thought_id.clone()));
            params.push(Box::new(row.task_id.clone()));
            params.push(Box::new(row.step_point.clone()));
            params.push(Box::new(row.event_type.as_str().to_owned()));
            // THREAT_MODEL.md AV-17 (v0.1.3): bounded by
            // schema::MAX_ATTEMPT_INDEX at parse time, so this fits in i32.
            // `try_from` rejects out-of-range explicitly instead of
            // silently wrapping.
            params.push(Box::new(i32::try_from(row.attempt_index).map_err(
                |_| {
                    Error::Backend(format!(
                        "attempt_index {} exceeds i32::MAX (postgres INT)",
                        row.attempt_index
                    ))
                },
            )?));
            params.push(Box::new(row.ts));
            params.push(Box::new(row.agent_name.clone()));
            params.push(Box::new(row.agent_id_hash.clone()));
            params.push(Box::new(row.cognitive_state.clone()));
            params.push(Box::new(trace_level_str(row.trace_level).to_owned()));
            params.push(Box::new(serde_json::Value::Object(row.payload.clone())));
            params.push(Box::new(row.cost_llm_calls));
            params.push(Box::new(row.cost_tokens));
            params.push(Box::new(row.cost_usd));
            params.push(Box::new(row.signature.clone()));
            params.push(Box::new(row.signing_key_id.clone()));
            params.push(Box::new(row.signature_verified));
            params.push(Box::new(row.schema_version.clone()));
            params.push(Box::new(row.pii_scrubbed));
            params.push(Box::new(audit_seq));
            params.push(Box::new(audit_hash));
            params.push(Box::new(audit_sig));
            // v0.1.3 scrub envelope columns (V003).
            params.push(Box::new(row.original_content_hash.clone()));
            params.push(Box::new(row.scrub_key_id.clone()));
            params.push(Box::new(row.scrub_timestamp));
            // v0.3.4 deployment_profile columns (V006).
            params.push(Box::new(row.agent_role.clone()));
            params.push(Box::new(row.agent_template.clone()));
            params.push(Box::new(row.deployment_domain.clone()));
            params.push(Box::new(row.deployment_type.clone()));
            params.push(Box::new(row.deployment_region.clone()));
            params.push(Box::new(row.deployment_trust_mode.clone()));
            // v2.0 verification_source column (V044, #91).
            params.push(Box::new(row.verification_source.as_wire_str().to_owned()));
            // v4.0 cohort_scope + target columns (V060, #160). The
            // ingest pipeline resolved the self-target already; persist
            // records the (scope, target) the §4.3 read-gate filters on.
            params.push(Box::new(row.cohort_scope.clone()));
            params.push(Box::new(row.cohort_target_id.clone()));
            // v7.2.0 per-trace ML-DSA-65 hybrid columns (V083, #225).
            // The producer's PQC half of the per-trace envelope sig; the
            // ingest gate rejected Full-mode classical-only before this.
            // CIRISPersist#789 — neither is written per-event any more. The
            // signature is thought-scoped and lives once in
            // `trace_thought_signatures`; the pubkey is key-scoped and is
            // resolved from the directory by `pqc_key_id`, the column that
            // stays. 679 MB of an 898 MB table was these two copies.
            params.push(Box::new(row.pqc_key_id.clone()));
            // #226 — app-level dedup shard (V094). Deterministic FNV over
            // a subset of the dedup key; a true duplicate computes the same
            // shard and still collides on the sharded UNIQUE index below.
            params.push(Box::new(super::decompose::trace_dedup_shard_key(row)));
            // v32.0.0 (#690, V127) — the scrub TREATMENT claims (v62.0.5: the
            // scrub signature that once covered them is retired; its column
            // is no longer written).
            params.push(Box::new(row.scrub_ner_ran));
            params.push(Box::new(row.scrub_applied_trace_level.clone()));
            params.push(Box::new(row.scrub_model_digest.clone()));
            // v32.1.0 (#606) — the batch's admission instant. NOT
            // `row.admitted_at`: the backend stamps this, so a caller cannot
            // assert when this node received its bytes. `ON CONFLICT DO
            // NOTHING` leaves an existing row's value alone — a re-delivery is
            // not an arrival, and letting a replay refresh the instant would
            // make a stuck producer look live.
            params.push(Box::new(admitted_at));
        }
        // THREAT_MODEL.md AV-9: dedup-key target still includes
        // agent_id_hash so a malicious agent reusing another agent's
        // trace_id/thought_id shape cannot DOS the victim's traces.
        // #226 (V094): PREFIXED with shard_key so concurrent inserts
        // spread across 64 disjoint B-tree subtrees instead of one hot
        // page. shard_key is a pure function of the other key columns, so
        // this forbids exactly the rows the old 6-column index did.
        // Matches the V094 trace_events_dedup_sharded UNIQUE index.
        sql.push_str(
            " ON CONFLICT (shard_key, agent_id_hash, trace_id, thought_id, \
             event_type, attempt_index, ts) DO NOTHING",
        );

        let params_refs: Vec<&(dyn ToSql + Sync)> = params
            .iter()
            .map(|b| b.as_ref() as &(dyn ToSql + Sync))
            .collect();

        let inserted = tx
            .execute(sql.as_str(), &params_refs)
            .await
            .map_err(|e| Error::Backend(format!("insert trace_events: {e}")))?;

        // CIRISPersist#789 — the thought-scoped signature, written ONCE per
        // thought, in the SAME transaction as the events it covers.
        //
        // Same transaction is the point: a crash between the two writes would
        // leave events whose signature was never stored, and that signature is
        // recoverable from nowhere else.
        //
        // `DO NOTHING` on conflict because the signature is a total function
        // of `thought_id` — every event of a thought carries the same one, so
        // the first write wins and the rest are identical bytes. A DIFFERING
        // signature for one thought would be a producer bug, and it is refused
        // loudly by the V135 backfill's PRIMARY KEY rather than silently
        // overwritten here.
        for row in rows {
            // Bound before the call: `as_deref` refuses nothing, so it does not
            // belong inside a `?`-propagated expression — the parity gate asks
            // what each call on that path refuses, and "nothing" is the wrong
            // answer to have to give.
            let key = row.pqc_key_id.clone();
            let sig = row.signature_ml_dsa_65.clone();
            if let Some(sig) = sig {
                tx.execute(
                    "INSERT INTO cirislens.trace_thought_signatures \
                         (thought_id, signature_ml_dsa_65, pqc_key_id) \
                     VALUES ($1, $2, $3) \
                     ON CONFLICT (thought_id) DO NOTHING",
                    &[&row.thought_id, &sig, &key],
                )
                .await
                .map_err(|e| Error::Backend(format!("insert trace_thought_signatures: {e}")))?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit: {e}")))?;

        let inserted = inserted as usize;
        Ok(InsertReport {
            inserted,
            conflicted: rows.len().saturating_sub(inserted),
        })
    }

    async fn insert_trace_llm_calls_batch(&self, rows: &[TraceLlmCallRow]) -> Result<usize, Error> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut client = self.get_client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;

        const COLS: &str = "trace_id, thought_id, task_id, parent_event_id, parent_event_type, \
                            parent_attempt_index, attempt_index, ts, duration_ms, handler_name, \
                            service_name, model, base_url, response_model, prompt_tokens, \
                            completion_tokens, prompt_bytes, completion_bytes, cost_usd, status, \
                            error_class, attempt_count, retry_count, prompt_hash, prompt, \
                            response_text";
        const N_COLS: usize = 26;

        let mut sql = String::with_capacity(2048);
        sql.push_str("INSERT INTO cirislens.trace_llm_calls (");
        sql.push_str(COLS);
        sql.push_str(") VALUES ");

        let mut params: Vec<Box<dyn ToSql + Sync + Send>> = Vec::with_capacity(rows.len() * N_COLS);
        for (i, r) in rows.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            sql.push('(');
            for c in 0..N_COLS {
                if c > 0 {
                    sql.push(',');
                }
                let placeholder_idx = i * N_COLS + c + 1;
                sql.push('$');
                sql.push_str(&placeholder_idx.to_string());
            }
            sql.push(')');

            params.push(Box::new(r.trace_id.clone()));
            params.push(Box::new(r.thought_id.clone()));
            params.push(Box::new(r.task_id.clone()));
            params.push(Box::new(r.parent_event_id));
            params.push(Box::new(r.parent_event_type.as_str().to_owned()));
            // THREAT_MODEL.md AV-17 (v0.1.3): same bound on parent_attempt_index.
            params.push(Box::new(i32::try_from(r.parent_attempt_index).map_err(
                |_| {
                    Error::Backend(format!(
                        "parent_attempt_index {} exceeds i32::MAX",
                        r.parent_attempt_index
                    ))
                },
            )?));
            // Same bound for the LLM_CALL row's own attempt_index.
            params.push(Box::new(i32::try_from(r.attempt_index).map_err(|_| {
                Error::Backend(format!(
                    "attempt_index {} exceeds i32::MAX",
                    r.attempt_index
                ))
            })?));
            params.push(Box::new(r.ts));
            params.push(Box::new(r.duration_ms));
            params.push(Box::new(r.handler_name.clone()));
            params.push(Box::new(r.service_name.clone()));
            params.push(Box::new(r.model.clone()));
            params.push(Box::new(r.base_url.clone()));
            params.push(Box::new(r.response_model.clone()));
            params.push(Box::new(r.prompt_tokens));
            params.push(Box::new(r.completion_tokens));
            params.push(Box::new(r.prompt_bytes));
            params.push(Box::new(r.completion_bytes));
            params.push(Box::new(r.cost_usd));
            params.push(Box::new(llm_status_str(r.status).to_owned()));
            params.push(Box::new(r.error_class.clone()));
            params.push(Box::new(r.attempt_count));
            params.push(Box::new(r.retry_count));
            params.push(Box::new(r.prompt_hash.clone()));
            params.push(Box::new(r.prompt.clone()));
            params.push(Box::new(r.response_text.clone()));
        }

        let params_refs: Vec<&(dyn ToSql + Sync)> = params
            .iter()
            .map(|b| b.as_ref() as &(dyn ToSql + Sync))
            .collect();

        let inserted = tx
            .execute(sql.as_str(), &params_refs)
            .await
            .map_err(|e| Error::Backend(format!("insert trace_llm_calls: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit llm_calls: {e}")))?;

        Ok(inserted as usize)
    }

    async fn run_migrations(&self) -> Result<(), Error> {
        // v24.1.0 (CIRISPersist#559) — THE DDL RUNS ONCE PER PROCESS, PER
        // DATABASE. `Engine(...)` re-enters this on every construction, and
        // even a steady-state boot took the global advisory lock and re-ran
        // refinery. See `migration_guard` for the #937 story and for why this
        // is NOT the mutual exclusion (the advisory lock below still is).
        //
        // The guard covers the DDL and ONLY the DDL — the shard-key backfill
        // at the tail is a data-repair sweep and runs on every call, including
        // through the early return just below.
        if !migration_guard::needs_migration(&self.dsn) {
            tracing::debug!(
                "ciris-persist: migration phase already completed in this process for this \
                 database — skipping the DDL (CIRISPersist#559)"
            );
            // The shard-key backfill still runs — see the comment at the tail
            // of this function for why it is NOT under the guard.
            self.backfill_trace_dedup_shard_keys().await?;
            // v62.7.0 (V309) — the scan columns, here too.
            self.backfill_scan_columns().await?;
            // v63.7.0 (V318) — the rooms' membership records held before the index.
            self.fill_room_rows().await?;
            // v62.0.0 (wave G0 v4) — the interrupted re-fold repair, here too.
            return Ok(());
        }
        migration_guard::note_phase_entered();

        // v0.1.5 — multi-worker boot race fix. Before this, two
        // workers calling `run_migrations` concurrently against the
        // same DB would race on Postgres's catalog (`pg_type` insert
        // for hypertable types, `IF NOT EXISTS` checks across the
        // V001 + V003 set, refinery's own schema_history table).
        // Pre-v0.1.5 the second worker saw "error asserting
        // migrations table — db error" with no SQLSTATE handle.
        //
        // Fix: take a session-scoped advisory lock on a dedicated
        // single-use connection. The first worker acquires it
        // immediately; subsequent workers block on
        // `pg_advisory_lock` until the first worker drops its
        // connection. Lock auto-releases on connection close — even
        // if the first worker panics mid-migration. THREAT_MODEL.md
        // AV-26.
        let mut lock_client = self.dedicated_connect().await?;

        // v24.1.0 (CIRISPersist#559) — bound every DDL statement's LOCK wait
        // before taking the advisory lock, so the bound also covers the
        // acquisition below. Without this, `dedicated_connect` opened a session
        // with no GUCs and every statement refinery ran waited forever for its
        // table lock — which is literally what #937's `pg_stat_activity` shows.
        //
        // The DSN is still honoured VERBATIM (`dedicated_connect` passes
        // `&self.dsn` straight through), and a consumer that already set
        // `lock_timeout` there — CIRISAgent 2.9.7 appends
        // `options=-c%20lock_timeout%3D120s` — KEEPS its value: we only supply
        // a default when the session has none. A first-class field that
        // silently overrode the seam the consumer is currently reaching through
        // would break the workaround this is meant to replace.
        self.apply_migration_lock_timeout(&lock_client).await?;

        // v24.1.0 (CIRISPersist#559) — a BOUNDED acquisition. This was
        // `pg_advisory_lock`, which blocks forever; a follower could not bound
        // its own wait and, with no output, looked hung rather than patient.
        // The try-loop carries its own (much more generous) budget and says
        // WHY it is waiting while it does.
        self.acquire_migration_lock(&lock_client).await?;

        tracing::info!(
            lock_id = MIGRATION_LOCK_ID,
            "ciris-persist: migration phase begin (advisory lock acquired)"
        );

        // v62.8.0 — the cluster-wide reader role, ensured before anything the
        // runner does (see `ensure_reader_role`).
        if let Err(e) = ensure_reader_role(&lock_client).await {
            let _ = lock_client
                .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_ID])
                .await;
            return Err(e);
        }

        // v62.0.0 (slice E2b) — THE EDITION UPGRADE, inside the advisory
        // lock and before the runner: an edition-1 store is found, guarded
        // (a live legal hold or a store persist did not create refuses, and
        // nothing is deleted), counted and deleted; the runner then builds
        // the fresh edition-2 store, and the deletion is recorded in it.
        let upgrade = crate::store::edition_upgrade::postgres::upgrade_locked(
            &mut lock_client,
            crate::store::edition_upgrade::UpgradeMode::Delete,
        )
        .await;
        let (report, earlier) = match upgrade {
            Ok(r) => r,
            Err(e) => {
                let _ = lock_client
                    .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_ID])
                    .await;
                return Err(e);
            }
        };

        // The runner on the same lock-holding connection: each migration and
        // its history row in one transaction; the advisory lock is at session
        // scope, so it persists across all of them.
        //
        // v3.12.x (CIRISPersist#156) — the migration-timing diagnostic
        // silently no-ops without `CIRIS_PERSIST_MIGRATION_TIMING_LOG` set.
        let migration_started = crate::host::clock::monotonic_now();
        // v62.0.0 (P6) — persist's runner, refinery's decisions and rows;
        // the instant is the caller's (the Clock seam wires it).
        let report_result = crate::store::migration_runner::run_postgres(
            &mut lock_client,
            &crate::store::migration_runner::postgres_migrations(),
            None,
            &crate::host::clock::now,
        )
        .await;
        let elapsed = migration_started.elapsed();
        let mut migration_result = match report_result {
            Ok(report) => {
                let applied = report.versions();
                let applied_versions = applied
                    .iter()
                    .map(i32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                crate::store::migration_timing::append(
                    &crate::store::migration_timing::MigrationTiming {
                        backend: "postgres",
                        elapsed,
                        applied_count: applied.len(),
                        applied_versions,
                    },
                );
                Ok(())
            }
            Err(e) => Err(runner_error("migrations", e)),
        };
        // The local-tier record of the deletion, in the fresh store.
        if let (Ok(()), Some(earlier), Some(at)) =
            (&migration_result, earlier.as_ref(), report.deleted_at)
        {
            migration_result =
                crate::store::edition_upgrade::postgres::record(&lock_client, earlier, at).await;
        }

        // Best-effort explicit unlock — graceful path. The drop below
        // is the actual guarantee (session ends → lock releases),
        // but releasing explicitly returns the lock as soon as the
        // last migration commits, shaving wait time off concurrent
        // workers.
        let _ = lock_client
            .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_ID])
            .await;
        drop(lock_client);

        migration_result?;
        *self
            .edition_upgrade_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(report);

        // v24.1.0 (CIRISPersist#559) — marked ONLY here, on the success path,
        // and BEFORE the backfill because the backfill is not part of what the
        // guard covers. Every early `?` above leaves the DSN unmarked so the
        // next construction retries: a database that failed to migrate but
        // reports itself migrated is strictly worse than the stampede.
        migration_guard::mark_migrated(&self.dsn);
        tracing::info!("ciris-persist: migration phase complete");

        // #226 (V094) — backfill shard_key for legacy rows, before the
        // engine serves any write. See `backfill_trace_dedup_shard_keys`.
        // Run on a pooled connection (the lock connection is already
        // dropped); the UPDATE is idempotent + safe under a concurrent
        // second worker (a row it sets no longer matches `IS NULL`).
        //
        // v24.1.0 (CIRISPersist#559) — DELIBERATELY OUTSIDE the once-guard,
        // and reached by the early-return above too. This is a DATA REPAIR
        // sweep, not DDL: it takes no lock, creates nothing, and fixes rows a
        // legacy writer left with a NULL shard_key. #559 is about DDL
        // stampeding a shared database; silently retiring a repair pass after
        // the first construction is a different change, and not one the issue
        // asks for. The first draft did put it under the guard, and
        // `dedup_shard::postgres_legacy_backfill_and_reingest_dedup` — which
        // nulls a shard key and re-runs migrations expecting it filled —
        // caught it. Cheap when there is nothing to do (one indexed SELECT).
        self.backfill_trace_dedup_shard_keys().await?;
        // v62.7.0 (V309; CIRISPersist#1330) — the scan columns of rows held
        // before them, before any read.
        self.backfill_scan_columns().await?;
        // v63.7.0 (V318) — the rooms' membership records held before the index.
        self.fill_room_rows().await?;
        // v62.0.0 (wave G0 v4; CC 2.7.3) — a re-fold interrupted between
        // taking a row out of its typed table and recording why (`refolding`)
        // is repaired before anything serves. One indexed probe when none is.
        // v61 (the canonical's read storm) — planner statistics, last.
        self.plan_statistics_at_open().await;
        Ok(())
    }

    async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<super::types::ErasureSummary, Error> {
        // v62.0.0 — every trace of the agent erased in ONE transaction, each
        // by the purge's own steps (`pg_erase_trace_in_tx`).
        let fed = |e: crate::federation::Error| Error::Backend(e.to_string());
        let mut client = self.get_client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
        let ids: Vec<String> = tx
            .query(
                "SELECT DISTINCT trace_id FROM cirislens.trace_events WHERE agent_id_hash = $1",
                &[&agent_id_hash],
            )
            .await
            .map_err(|e| Error::Backend(format!("erasure trace ids: {e}")))?
            .iter()
            .map(|r| r.safe_get_with::<String, _, _, _>(0, Error::Backend))
            .collect::<Result<_, _>>()?;
        let (mut events, mut calls, mut buckets) = (0u64, 0u64, Vec::new());
        for id in &ids {
            let ((e, c), b) = pg_erase_trace_in_tx(&tx, id).await.map_err(fed)?;
            events += e;
            calls += c;
            buckets.extend(b);
        }
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("commit: {e}")))?;
        for bucket in buckets {
            self.scoring_factors_cache
                .invalidate_write(bucket.timestamp_millis());
            self.repo_stats_cache
                .invalidate_write(bucket.timestamp_millis());
        }
        Ok(super::types::ErasureSummary {
            trace_events: events,
            trace_llm_calls: calls,
            detection_events_tombstoned: 0,
            erased_at: crate::host::clock::now(),
        })
    }

    async fn fetch_trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, TraceEventRow)>, Error> {
        let client = self.get_client().await?;

        // Branch on filter so the no-filter case skips the optional
        // WHERE-clause bind. Same shape Postgres planners optimize
        // either way; the bind-arity branch is the simplest readable form.
        let rows = match agent_id_hash {
            Some(h) => client
                .query(
                    "SELECT event_id, trace_id, thought_id, task_id, step_point, event_type, \
                            attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                            trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                            signature, signing_key_id, signature_verified, schema_version, \
                            pii_scrubbed, audit_sequence_number, audit_entry_hash, \
                            audit_signature, original_content_hash, \
                            scrub_key_id, scrub_timestamp, \
                            scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                            admitted_at, \
                            agent_role, agent_template, \
                            deployment_domain, deployment_type, deployment_region, \
                            deployment_trust_mode, verification_source, \
                            cohort_scope, cohort_target_id, \
                            (SELECT s.signature_ml_dsa_65 \
                               FROM cirislens.trace_thought_signatures s \
                              WHERE s.thought_id = cirislens.trace_events.thought_id \
                                AND cirislens.trace_events.pqc_key_id IS NOT NULL) \
                              AS signature_ml_dsa_65, \
                            (SELECT k.pubkey_ml_dsa_65_base64 \
                               FROM cirislens.federation_keys k \
                              WHERE k.key_id = cirislens.trace_events.pqc_key_id) \
                              AS pubkey_ml_dsa_65, \
                            pqc_key_id \
                     FROM cirislens.trace_events \
                     WHERE event_id > $1 AND agent_id_hash = $2 \
                     ORDER BY event_id ASC LIMIT $3",
                    &[&after_event_id, &h, &limit],
                )
                .await
                .map_err(|e| Error::Backend(format!("fetch_trace_events_page: {e}")))?,
            None => client
                .query(
                    "SELECT event_id, trace_id, thought_id, task_id, step_point, event_type, \
                            attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                            trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                            signature, signing_key_id, signature_verified, schema_version, \
                            pii_scrubbed, audit_sequence_number, audit_entry_hash, \
                            audit_signature, original_content_hash, \
                            scrub_key_id, scrub_timestamp, \
                            scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                            admitted_at, \
                            agent_role, agent_template, \
                            deployment_domain, deployment_type, deployment_region, \
                            deployment_trust_mode, verification_source, \
                            cohort_scope, cohort_target_id, \
                            (SELECT s.signature_ml_dsa_65 \
                               FROM cirislens.trace_thought_signatures s \
                              WHERE s.thought_id = cirislens.trace_events.thought_id \
                                AND cirislens.trace_events.pqc_key_id IS NOT NULL) \
                              AS signature_ml_dsa_65, \
                            (SELECT k.pubkey_ml_dsa_65_base64 \
                               FROM cirislens.federation_keys k \
                              WHERE k.key_id = cirislens.trace_events.pqc_key_id) \
                              AS pubkey_ml_dsa_65, \
                            pqc_key_id \
                     FROM cirislens.trace_events \
                     WHERE event_id > $1 \
                     ORDER BY event_id ASC LIMIT $2",
                    &[&after_event_id, &limit],
                )
                .await
                .map_err(|e| Error::Backend(format!("fetch_trace_events_page: {e}")))?,
        };

        rows.into_iter().map(pg_row_to_event_row).collect()
    }

    // ─── v8.0.0 — fountain content primitive (CIRISPersist#227) ─────

    async fn put_fountain_content(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
    ) -> Result<(), Error> {
        super::backend_plan::put_fountain_content_planned(self, manifest, symbols).await
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, Error> {
        // Need the manifest's params to compute the keep-count.
        let Some(manifest) = self.fountain_manifest_row(content_id, corpus_kind).await? else {
            return Ok(0);
        };
        let keep = tier.keep_count(&manifest) as i64;

        let client = self.get_client().await?;
        // Evict everything OUTSIDE the keep set: order by
        // retention_priority ASC (keep-longest first), symbol_id ASC for
        // a deterministic tie-break, keep the first `keep`, delete the
        // rest. The DELETE uses a window over the same ORDER BY.
        let rows = client
            .execute(
                "DELETE FROM cirislens.content_symbols \
                 WHERE content_id = $1 AND symbol_id IN ( \
                   SELECT symbol_id FROM ( \
                     SELECT symbol_id, ROW_NUMBER() OVER ( \
                       ORDER BY retention_priority ASC, symbol_id ASC) AS rn \
                     FROM cirislens.content_symbols WHERE content_id = $1 \
                   ) ranked WHERE ranked.rn > $2 )",
                &[&content_id, &keep],
            )
            .await
            .map_err(|e| Error::Backend(format!("evict content_symbols: {e}")))?;
        Ok(rows)
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, Error> {
        // Manifest stays (EnvelopeOnly provenance); unknown content ⇒ no-op.
        if self
            .fountain_manifest_row(content_id, corpus_kind)
            .await?
            .is_none()
        {
            return Ok(0);
        }
        let client = self.get_client().await?;
        // Drop ALL symbols — never consults retention_priority (N5:
        // revocation overrides rarity; the §8.1.11.3 deletion-SLA wins).
        let rows = client
            .execute(
                "DELETE FROM cirislens.content_symbols WHERE content_id = $1",
                &[&content_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("hard_delete content_symbols: {e}")))?;
        Ok(rows)
    }

    async fn get_fountain_content(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainContent>, Error> {
        let Some(manifest) = self.fountain_manifest_row(content_id, corpus_kind).await? else {
            return Ok(None);
        };
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT content_id, symbol_id, retention_priority, symbol_bytes \
                 FROM cirislens.content_symbols WHERE content_id = $1 \
                 ORDER BY symbol_id ASC",
                &[&content_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_symbols: {e}")))?;
        let mut symbols = Vec::with_capacity(rows.len());
        for row in &rows {
            let sym_id: i64 = row.safe_get_with("symbol_id", Error::Backend)?;
            let priority: i16 = row.safe_get_with("retention_priority", Error::Backend)?;
            let bytes: Vec<u8> = row.safe_get_with("symbol_bytes", Error::Backend)?;
            let cid: String = row.safe_get_with("content_id", Error::Backend)?;
            symbols.push(crate::fountain::FountainSymbolV1 {
                content_id: cid,
                symbol_id: u32::try_from(sym_id)
                    .map_err(|_| Error::Backend("symbol_id out of u32 range".into()))?,
                retention_priority: u8::try_from(priority)
                    .map_err(|_| Error::Backend("retention_priority out of u8 range".into()))?,
                symbol_bytes: bytes,
            });
        }
        Ok(Some(super::fountain_read::assemble_fountain_content(
            manifest, symbols,
        )?))
    }

    // #227 — publisher-facing held fountain-content enumerator.
    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, Error> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT m.content_id, m.corpus_kind, m.pqc_key_id, \
                        m.original_content_length, m.n_source, m.k_repair, \
                        m.min_viable_symbols, m.symbol_size, m.admitted_at, \
                        (SELECT COUNT(*) FROM cirislens.content_symbols s \
                         WHERE s.content_id = m.content_id) AS held, \
                        m.envelope \
                 FROM cirislens.content_manifest m WHERE m.pqc_key_id = $1 \
                 ORDER BY m.admitted_at DESC, m.content_id ASC",
                &[&publisher_key_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("list_held_fountain_content: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let min_viable: i64 = r.safe_get_with("min_viable_symbols", Error::Backend)?;
            let held: i64 = r.safe_get_with("held", Error::Backend)?;
            let admitted_at: chrono::DateTime<chrono::Utc> =
                r.safe_get_with("admitted_at", Error::Backend)?;
            let symbol_size =
                u32::try_from(r.safe_get_with::<i64, _, _, _>("symbol_size", Error::Backend)?)
                    .unwrap_or(0);
            // cohort_scope: #349 — read from the signed envelope (JSONB → Value);
            // a missing key yields None (unscoped / legacy content).
            let envelope: serde_json::Value = r.safe_get_with("envelope", Error::Backend)?;
            let cohort_scope = crate::fountain::cohort_scope_from_envelope(&envelope);
            out.push(crate::fountain::FountainHeldMeta {
                content_id: r.safe_get_with("content_id", Error::Backend)?,
                corpus_kind: r.safe_get_with("corpus_kind", Error::Backend)?,
                pqc_key_id: r.safe_get_with("pqc_key_id", Error::Backend)?,
                original_content_length: u64::try_from(
                    r.safe_get_with::<i64, _, _, _>("original_content_length", Error::Backend)?,
                )
                .unwrap_or(0),
                n_source: u32::try_from(
                    r.safe_get_with::<i64, _, _, _>("n_source", Error::Backend)?,
                )
                .unwrap_or(0),
                k_repair: u32::try_from(
                    r.safe_get_with::<i64, _, _, _>("k_repair", Error::Backend)?,
                )
                .unwrap_or(0),
                min_viable_symbols: u32::try_from(min_viable).unwrap_or(0),
                symbol_size,
                held_symbols: u32::try_from(held).unwrap_or(0),
                content_bytes: u64::try_from(held).unwrap_or(0) * u64::from(symbol_size),
                cohort_scope,
                recoverable: held >= min_viable,
                admitted_at: admitted_at.to_rfc3339(),
            });
        }
        Ok(out)
    }

    // ─── v13.0.0 — §Q pin-INSTALL surface (CIRISPersist#370) ─────────

    async fn put_installed_storage_budget(
        &self,
        budget: &crate::fountain::storage_contention::InstalledStorageBudget,
    ) -> Result<bool, Error> {
        let revision = i64::try_from(budget.revision)
            .map_err(|_| Error::Backend("storage budget revision exceeds i64".into()))?;
        let scopes = serde_json::to_value(&budget.scopes)
            .map_err(|e| Error::Backend(format!("serialize budget scopes: {e}")))?;
        let pinned_class = serde_json::to_value(&budget.pinned_class)
            .map_err(|e| Error::Backend(format!("serialize budget pinned_class: {e}")))?;
        let wire: serde_json::Value = serde_json::from_str(&budget.wire_json)
            .map_err(|e| Error::Backend(format!("parse budget wire json: {e}")))?;
        let client = self.get_client().await?;
        // §Q B3 anti-rollback, ATOMIC at the row: the DO UPDATE only fires
        // when the incoming revision is STRICTLY higher; rows_affected == 0
        // ⇒ refused (the Engine surfaces RevisionRollback).
        let n = client
            .execute(
                "INSERT INTO cirislens.storage_budget_installed (\
                     node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at\
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7) \
                 ON CONFLICT (node_id) DO UPDATE SET \
                     revision = EXCLUDED.revision, \
                     epoch_id = EXCLUDED.epoch_id, \
                     scopes = EXCLUDED.scopes, \
                     pinned_class = EXCLUDED.pinned_class, \
                     wire = EXCLUDED.wire, \
                     installed_at = EXCLUDED.installed_at \
                 WHERE storage_budget_installed.revision < EXCLUDED.revision",
                &[
                    &budget.node_id,
                    &revision,
                    &budget.epoch_id,
                    &scopes,
                    &pinned_class,
                    &wire,
                    &budget.installed_at,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("put_installed_storage_budget: {e}")))?;
        Ok(n > 0)
    }

    async fn get_installed_storage_budget(
        &self,
        node_id: &str,
    ) -> Result<Option<crate::fountain::storage_contention::InstalledStorageBudget>, Error> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at \
                 FROM cirislens.storage_budget_installed WHERE node_id = $1",
                &[&node_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("get_installed_storage_budget: {e}")))?;
        row.map(pg_row_to_installed_storage_budget).transpose()
    }

    async fn list_installed_storage_budgets(
        &self,
    ) -> Result<Vec<crate::fountain::storage_contention::InstalledStorageBudget>, Error> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at \
                 FROM cirislens.storage_budget_installed ORDER BY node_id ASC",
                &[],
            )
            .await
            .map_err(|e| Error::Backend(format!("list_installed_storage_budgets: {e}")))?;
        rows.into_iter()
            .map(pg_row_to_installed_storage_budget)
            .collect()
    }

    // #227 (residual) — consent-decay clock enumerator (disk-independent).
    async fn list_fountain_decay_candidates(
        &self,
    ) -> Result<Vec<crate::fountain::FountainDecayCandidate>, Error> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT content_id, corpus_kind, envelope, admitted_at \
                 FROM cirislens.content_manifest",
                &[],
            )
            .await
            .map_err(|e| Error::Backend(format!("list_fountain_decay_candidates: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(crate::fountain::FountainDecayCandidate {
                content_id: r.safe_get_with("content_id", Error::Backend)?,
                corpus_kind: r.safe_get_with("corpus_kind", Error::Backend)?,
                envelope: r.safe_get_with("envelope", Error::Backend)?,
                admitted_at: r.safe_get_with("admitted_at", Error::Backend)?,
            });
        }
        Ok(out)
    }

    // ─── v8.3.0 — §19.7 inter-object aggregation (CIRISPersist#230) ──

    async fn put_aggregated_tier(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
        agg: &crate::fountain::AggregationMetaV1,
        aggregated_at_unix_ms: i64,
    ) -> Result<(), Error> {
        super::backend_plan::put_aggregated_tier_planned(
            self,
            manifest,
            symbols,
            agg,
            aggregated_at_unix_ms,
        )
        .await
    }

    async fn get_aggregation(
        &self,
        aggregate_content_id: &str,
    ) -> Result<Option<crate::fountain::AggregationRecordV1>, Error> {
        let client = self.get_client().await?;
        let Some(row) = client
            .query_opt(
                "SELECT aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                 member_commitment, aggregation_meta, aggregated_at_unix_ms \
                 FROM cirislens.content_aggregation WHERE aggregate_content_id = $1",
                &[&aggregate_content_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_aggregation: {e}")))?
        else {
            return Ok(None);
        };
        Ok(Some(Self::aggregation_record_from_row(&row)?))
    }

    async fn list_aggregations_at_level(
        &self,
        level: i64,
        limit: i64,
    ) -> Result<Vec<crate::fountain::AggregationRecordV1>, Error> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                 member_commitment, aggregation_meta, aggregated_at_unix_ms \
                 FROM cirislens.content_aggregation WHERE aggregation_level = $1 \
                 ORDER BY aggregated_at_unix_ms ASC, aggregate_content_id ASC LIMIT $2",
                &[&level, &limit.max(0)],
            )
            .await
            .map_err(|e| Error::Backend(format!("list content_aggregation: {e}")))?;
        rows.iter().map(Self::aggregation_record_from_row).collect()
    }
}

/// #370 — decode one `storage_budget_installed` row. The `wire` JSONB is
/// re-serialized to the `wire_json` string (round-trips losslessly — JSONB
/// key order is not signed material; the signatures verify over the CC
/// 6.1.3 binary preimage rebuilt from the FIELDS, not over the JSON text).
/// v13.8.0 (CIRISPersist#411) — decode a `transport_destinations` row into a
/// [`TransportDestination`](crate::federation::TransportDestination). Shared by
/// `list_transport_destinations_for` (per-key) and
/// `list_all_transport_destinations` (boot reload) so the ed25519 (#397) +
/// x25519 (#411) transport-tier pubkey mapping cannot drift. Column order
/// matches both SELECTs (0..=6).
fn pg_row_to_transport_destination(
    row: &tokio_postgres::Row,
) -> Result<crate::federation::TransportDestination, crate::federation::Error> {
    use crate::federation::Error as FErr;
    let provenance_token: Option<String> = row.safe_get_with(7, FErr::Backend)?;
    let epoch_raw: i64 = row.safe_get_with(8, FErr::Backend)?;
    let epoch = u64::try_from(epoch_raw).map_err(|_| {
        FErr::Backend("transport_destinations.epoch negative (decode refused)".into())
    })?;
    Ok(crate::federation::TransportDestination {
        occurrence_key_id: row.safe_get_with(0, FErr::Backend)?,
        transport_kind: row.safe_get_with(1, FErr::Backend)?,
        destination: row.safe_get_with(2, FErr::Backend)?,
        asserted_at: row.safe_get_with(3, FErr::Backend)?,
        last_seen_at: row.safe_get_with(4, FErr::Backend)?,
        transport_ed25519_pubkey_base64: row.safe_get_with(5, FErr::Backend)?,
        transport_x25519_pubkey_base64: row.safe_get_with(6, FErr::Backend)?,
        // v61 (CIRISPersist#934) — the decode's refusal is the shared plan's.
        binding_provenance: crate::federation::transport_admit::stored_binding_provenance(
            provenance_token.as_deref(),
        )
        .map_err(|e| FErr::Backend(e.to_string()))?,
        epoch,
        retired_at: row.safe_get_with(9, FErr::Backend)?,
    })
}

/// v17.0.0 (#443 replication read) — Postgres row →
/// [`crate::federation::SignedTransportDestination`]. Columns 0..=9 are the
/// shared typed decode; 10..=12 the byte-exact signature container (TEXT —
/// JSONB would not preserve the producer's serialization). Callers gate on
/// non-NULL sig columns.
fn pg_row_to_signed_transport_destination(
    row: &tokio_postgres::Row,
) -> Result<crate::federation::SignedTransportDestination, crate::federation::Error> {
    use crate::federation::Error as FErr;
    let transport_destination = pg_row_to_transport_destination(row)?;
    let attesting_key_id: String = row.safe_get_with(10, FErr::Backend)?;
    let signed_envelope_json: String = row.safe_get_with(11, FErr::Backend)?;
    let signature_json: String = row.safe_get_with(12, FErr::Backend)?;
    let signed_envelope: serde_json::Value = serde_json::from_str(&signed_envelope_json)
        .map_err(|e| FErr::Backend(format!("transport_destinations.signed_envelope: {e}")))?;
    let signature: crate::federation::types::RetiredPairSignature =
        serde_json::from_str(&signature_json)
            .map_err(|e| FErr::Backend(format!("transport_destinations.signature: {e}")))?;
    Ok(crate::federation::SignedTransportDestination {
        transport_destination,
        attesting_key_id,
        signed_envelope,
        signature,
    })
}

/// v62.0.0 (v62 P5b) — a `freshness_floor` row as the floor's fold reads it.
fn pg_row_to_freshness_floor(
    row: &tokio_postgres::Row,
) -> Result<crate::federation::types::FreshnessFloor, crate::federation::Error> {
    use crate::federation::Error as FErr;
    Ok(crate::federation::types::FreshnessFloor {
        target_key_id: row.safe_get_with("target_key_id", FErr::Backend)?,
        target_kind: row.safe_get_with("target_kind", FErr::Backend)?,
        fresh_as_of: row.safe_get_with("fresh_as_of", FErr::Backend)?,
        cohort_scope: row.safe_get_with("cohort_scope", FErr::Backend)?,
    })
}

fn pg_row_to_installed_storage_budget(
    row: tokio_postgres::Row,
) -> Result<crate::fountain::storage_contention::InstalledStorageBudget, Error> {
    let revision: i64 = row.safe_get_with("revision", Error::Backend)?;
    let scopes: serde_json::Value = row.safe_get_with("scopes", Error::Backend)?;
    let pinned_class: serde_json::Value = row.safe_get_with("pinned_class", Error::Backend)?;
    let wire: serde_json::Value = row.safe_get_with("wire", Error::Backend)?;
    Ok(
        crate::fountain::storage_contention::InstalledStorageBudget {
            node_id: row.safe_get_with("node_id", Error::Backend)?,
            revision: u64::try_from(revision)
                .map_err(|_| Error::Backend("installed budget revision negative".into()))?,
            epoch_id: row.safe_get_with("epoch_id", Error::Backend)?,
            scopes: serde_json::from_value(scopes)
                .map_err(|e| Error::Backend(format!("decode budget scopes: {e}")))?,
            pinned_class: serde_json::from_value(pinned_class)
                .map_err(|e| Error::Backend(format!("decode budget pinned_class: {e}")))?,
            wire_json: wire.to_string(),
            installed_at: row.safe_get_with("installed_at", Error::Backend)?,
        },
    )
}

fn pg_row_to_canonical_withdrawal(
    row: tokio_postgres::Row,
) -> Result<crate::federation::CanonicalWithdrawal, crate::federation::Error> {
    use crate::federation::Error as FedError;
    Ok(crate::federation::CanonicalWithdrawal {
        key_id: row.safe_get_with("key_id", FedError::Backend)?,
        withdrawn_at: row.safe_get_with("withdrawn_at", FedError::Backend)?,
        authority_decision_digest: row
            .safe_get_with("authority_decision_digest", FedError::Backend)?,
        superseded_by: row.safe_get_with("superseded_by", FedError::Backend)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", FedError::Backend)?,
    })
}

/// v16.0.0 (#424) — Postgres row → the generic V104
/// [`RoleWithdrawal`](crate::federation::admission::RoleWithdrawal).
fn pg_row_to_role_withdrawal(
    row: tokio_postgres::Row,
) -> Result<crate::federation::admission::RoleWithdrawal, crate::federation::Error> {
    use crate::federation::Error as FedError;
    Ok(crate::federation::admission::RoleWithdrawal {
        role: row.safe_get_with("role", FedError::Backend)?,
        key_id: row.safe_get_with("key_id", FedError::Backend)?,
        withdrawn_at: row.safe_get_with("withdrawn_at", FedError::Backend)?,
        authority_decision_digest: row
            .safe_get_with("authority_decision_digest", FedError::Backend)?,
        superseded_by: row.safe_get_with("superseded_by", FedError::Backend)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", FedError::Backend)?,
    })
}

// ─── Pipeline read surface (v0.6.0-α5, CIRISPersist#19) ───────────
//
// Inherent methods on `PostgresBackend` for reading the V009
// pipeline JSONB columns (`extracted_features`, `classifications`).
// Not part of the `Backend` trait — pipeline reads are postgres-only
// for v0.6.0; memory + sqlite backends don't have to mirror this
// surface. Promote to a trait method in v0.6.1 if a sovereign-mode
// embedded pipeline emerges.

impl PostgresBackend {
    /// v8.0.0 (CIRISPersist#227) — read the `content_manifest` row for
    /// `(content_id, corpus_kind)` back into a
    /// [`FountainManifestV1`](crate::fountain::FountainManifestV1).
    /// Shared by the fountain evict + read trait methods. `Ok(None)` when
    /// there is no manifest.
    async fn fountain_manifest_row(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainManifestV1>, Error> {
        let client = self.get_client().await?;
        let Some(row) = client
            .query_opt(
                "SELECT content_id, corpus_kind, manifest_version, n_source, k_repair, \
                 symbol_size, original_content_length, min_viable_symbols, \
                 symbol_hashes, envelope, signature, signature_ml_dsa_65, pqc_key_id \
                 FROM cirislens.content_manifest \
                 WHERE content_id = $1 AND corpus_kind = $2",
                &[&content_id, &corpus_kind],
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_manifest: {e}")))?
        else {
            return Ok(None);
        };
        let manifest_version: i32 = row.safe_get_with("manifest_version", Error::Backend)?;
        let n_source: i64 = row.safe_get_with("n_source", Error::Backend)?;
        let k_repair: i64 = row.safe_get_with("k_repair", Error::Backend)?;
        let symbol_size: i64 = row.safe_get_with("symbol_size", Error::Backend)?;
        let original_content_length: i64 =
            row.safe_get_with("original_content_length", Error::Backend)?;
        let min_viable: i64 = row.safe_get_with("min_viable_symbols", Error::Backend)?;
        let symbol_hashes_json: serde_json::Value =
            row.safe_get_with("symbol_hashes", Error::Backend)?;
        let symbol_hashes: Vec<String> = symbol_hashes_json
            .as_array()
            .ok_or_else(|| Error::Backend("symbol_hashes not a JSON array".into()))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Backend("symbol_hashes element not a string".into()))
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(crate::fountain::FountainManifestV1 {
            content_id: row.safe_get_with("content_id", Error::Backend)?,
            corpus_kind: row.safe_get_with("corpus_kind", Error::Backend)?,
            manifest_version: u16::try_from(manifest_version)
                .map_err(|_| Error::Backend("manifest_version out of u16 range".into()))?,
            n_source: u32::try_from(n_source)
                .map_err(|_| Error::Backend("n_source out of u32 range".into()))?,
            k_repair: u32::try_from(k_repair)
                .map_err(|_| Error::Backend("k_repair out of u32 range".into()))?,
            symbol_size: u32::try_from(symbol_size)
                .map_err(|_| Error::Backend("symbol_size out of u32 range".into()))?,
            original_content_length: u64::try_from(original_content_length)
                .map_err(|_| Error::Backend("original_content_length out of u64 range".into()))?,
            min_viable_symbols: u32::try_from(min_viable)
                .map_err(|_| Error::Backend("min_viable_symbols out of u32 range".into()))?,
            symbol_hashes,
            envelope: row.safe_get_with("envelope", Error::Backend)?,
            signature: row.safe_get_with("signature", Error::Backend)?,
            signature_ml_dsa_65: row.safe_get_with("signature_ml_dsa_65", Error::Backend)?,
            pqc_key_id: row.safe_get_with("pqc_key_id", Error::Backend)?,
        }))
    }

    /// v8.3.0 (CIRISPersist#230) — decode a `content_aggregation` row into
    /// an [`AggregationRecordV1`](crate::fountain::AggregationRecordV1).
    /// `aggregation_meta` comes back as opaque bytes (never parsed).
    fn aggregation_record_from_row(
        row: &tokio_postgres::Row,
    ) -> Result<crate::fountain::AggregationRecordV1, Error> {
        let aggregation_level: i64 = row.safe_get_with("aggregation_level", Error::Backend)?;
        let fan_in: i64 = row.safe_get_with("fan_in", Error::Backend)?;
        Ok(crate::fountain::AggregationRecordV1 {
            aggregate_content_id: row.safe_get_with("aggregate_content_id", Error::Backend)?,
            source_corpus_kind: row.safe_get_with("source_corpus_kind", Error::Backend)?,
            aggregation_level: u64::try_from(aggregation_level)
                .map_err(|_| Error::Backend("aggregation_level out of u64 range".into()))?,
            fan_in: u64::try_from(fan_in)
                .map_err(|_| Error::Backend("fan_in out of u64 range".into()))?,
            member_commitment: row.safe_get_with("member_commitment", Error::Backend)?,
            aggregation_meta: row.safe_get_with("aggregation_meta", Error::Backend)?,
            aggregated_at_unix_ms: row.safe_get_with("aggregated_at_unix_ms", Error::Backend)?,
        })
    }

    /// v0.6.0-α5 (CIRISPersist#19) — read per-component classification
    /// matches for a `(trace_id, thought_id)` pair from
    /// `cirislens.trace_events.classifications` (V009 column).
    ///
    /// Returns an empty vec when:
    /// - The trace/thought pair has no rows, OR
    /// - The pipeline hasn't yet run (`classifications IS NULL`).
    ///
    /// Outer vec is per-component (in the order the pipeline classify
    /// stage emitted); inner vec is per-match within that component.
    #[cfg(feature = "classify")]
    pub async fn read_classifications(
        &self,
        trace_id: &str,
        thought_id: &str,
    ) -> Result<Vec<Vec<crate::pipeline::classify::ContentClassMatch>>, Error> {
        let client = self.get_client().await?;
        let row_opt = client
            .query_opt(
                "SELECT classifications \
                 FROM cirislens.trace_events \
                 WHERE trace_id = $1 AND thought_id = $2 \
                   AND classifications IS NOT NULL \
                 LIMIT 1",
                &[&trace_id, &thought_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("read_classifications: {e}")))?;
        match row_opt {
            None => Ok(Vec::new()),
            Some(row) => {
                let v: serde_json::Value = row.safe_get_with("classifications", Error::Backend)?;
                let parsed: Vec<Vec<crate::pipeline::classify::ContentClassMatch>> =
                    serde_json::from_value(v).map_err(|e| {
                        Error::Backend(format!("classifications JSONB decode: {e}"))
                    })?;
                Ok(parsed)
            }
        }
    }

    /// v1.5.8 (CIRISPersist#57) — write the V009 `classifications`
    /// column for a `(trace_id, thought_id)` pair. Public write path
    /// for the agent's AdaptiveFilter output → persist round-trip.
    ///
    /// Caller contract: "set this if the row exists." If no
    /// `cirislens.trace_events` row matches `(trace_id, thought_id)`,
    /// the UPDATE affects 0 rows and we return `Ok(())` (matches the
    /// canonical pipeline classify-stage UPDATE semantics — the row
    /// must already be in the table; this method does not insert).
    #[cfg(feature = "classify")]
    pub async fn write_classifications(
        &self,
        trace_id: &str,
        thought_id: &str,
        classifications: &Vec<Vec<crate::pipeline::classify::ContentClassMatch>>,
    ) -> Result<(), Error> {
        let cls_json = serde_json::to_value(classifications)
            .map_err(|e| Error::Backend(format!("write_classifications encode: {e}")))?;
        let client = self.get_client().await?;
        client
            .execute(
                "UPDATE cirislens.trace_events \
                 SET classifications = $1 \
                 WHERE trace_id = $2 AND thought_id = $3",
                &[&cls_json, &trace_id, &thought_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("write_classifications: {e}")))?;
        Ok(())
    }
}

// ─── FederationDirectory impl (v0.2.0) ─────────────────────────────
//
// Postgres-backed federation directory. Same logical surface as the
// memory backend; differences are postgres-isms:
//   - persist_row_hash is computed in Rust (server-side, before
//     INSERT) — postgres sees it as a TEXT column.
//   - FK constraints (DEFERRABLE INITIALLY DEFERRED for self-signed
//     bootstrap row) enforced at COMMIT time.
//   - JSONB columns serialize Value via postgres-types' built-in
//     ToSql impl.
//   - BYTEA columns for original_content_hash + scrub_signature take
//     hex-decoded raw bytes; the wire shape uses hex/base64 strings,
//     decoded at the persist boundary.

impl PostgresBackend {
    /// v31.4.0 (CIRISPersist#682) — allocate THIS node's next admission
    /// position on `federation_keys` (V126). Postgres twin of
    /// [`SqliteBackend::next_key_admission_position`](crate::store::sqlite::SqliteBackend).
    ///
    /// Every door that inserts a key row calls this, so the three of them
    /// cannot drift: `seed_genesis_accord_holders`, `put_public_key`,
    /// `add_peer_record`.
    ///
    /// The value is **not** the producer's `scrub_timestamp` — a record signed
    /// in January, replicated late and admitted here in February, would sort
    /// under January, behind every consumer whose cursor has passed it,
    /// permanently (#682). It is not the bare wall clock either: a backward
    /// step (NTP correction, VM restore) would stamp a later row below a
    /// position already handed out, and `> since` would skip it just as
    /// permanently. See
    /// [`monotonic_admission_instant`](crate::federation::types::monotonic_admission_instant).
    ///
    /// v36.0.0 (CIRISPersist#707) — the MAX is over
    /// `GREATEST(admitted_at, mutated_at)`, the SERVE POSITION: `admitted_at`
    /// is NOT NULL on this dialect (V126 backfill) and `GREATEST` ignores a
    /// NULL `mutated_at`, so the expression is exactly what the cursor orders
    /// by and what the V131 index is built on. A bare `MAX(admitted_at)`
    /// would be blind to a mutation position and allocate BELOW it —
    /// re-opening #707 through the allocator instead of the cursor (#682's
    /// invariant: the allocator reads the expression the reader reads).
    ///
    /// One allocator for both stamps: the INSERT doors write the value to
    /// `admitted_at`, the five mutating doors (#707) write it to
    /// `mutated_at`.
    ///
    /// Two writers racing can still read the same MAX and tie. That is
    /// tolerated, not overlooked: the serve cursor resumes on the
    /// `(instant, key_id)` PAIR (#668), so a tie pages through correctly.
    /// It is a different question from the reversal this closes — one row at a
    /// page boundary versus every row after the step, permanently.
    async fn next_key_serve_position(
        &self,
        client: &impl deadpool_postgres::GenericClient,
    ) -> Result<chrono::DateTime<chrono::Utc>, crate::federation::Error> {
        let last: Option<chrono::DateTime<chrono::Utc>> = client
            .query_one(
                "SELECT MAX(GREATEST(admitted_at, mutated_at)) FROM cirislens.federation_keys",
                &[],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("last serve position: {e}")))?
            .get(0);
        Ok(crate::federation::types::monotonic_admission_instant(
            crate::host::clock::now(),
            last,
        ))
    }

    /// v36.0.0 (CIRISPersist#668) — allocate the next SERVE POSITION on one
    /// of the V130 planes, strictly above every position already handed out.
    ///
    /// The MAX is over the bare `admitted_at` column: V130 backfills and sets
    /// NOT NULL on this dialect, so there is no fallback row for the
    /// allocator to be blind to — the bare column IS the expression the
    /// cursor orders by, exactly as the V126 key-plane allocator reads its
    /// own (#682's invariant: the allocator reads what the reader reads).
    ///
    /// Every INSERT door stamps the value; a consumer-visible UPDATE door
    /// (transport retire, attestation promote/reseal/re-scope/PQC attach,
    /// roster mutation) RE-stamps it — on these planes the column is defined
    /// from birth as the serve position, #707's class closed at definition
    /// time.
    ///
    /// Two writers racing over the pool can read the same MAX and tie; the
    /// pair-resume (#668) is what makes that survivable.
    async fn next_plane_position(
        &self,
        client: &impl deadpool_postgres::GenericClient,
        table: &str,
    ) -> Result<chrono::DateTime<chrono::Utc>, crate::federation::Error> {
        let last: Option<chrono::DateTime<chrono::Utc>> = client
            .query_one(
                &format!("SELECT MAX(admitted_at) FROM cirislens.{table}"),
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("last {table} serve position: {e}"))
            })?
            .get(0);
        Ok(crate::federation::types::monotonic_admission_instant(
            crate::host::clock::now(),
            last,
        ))
    }

    /// v54.1.0 (CIRISPersist#1040) — TEST SEAM: store `identity_type` on a
    /// held key row as if the role had been conferred at its door (the
    /// conferral itself is the canonical gate's, witnessed by I190 and the
    /// #372 tests). Nothing else moves.
    #[cfg(any(test, feature = "test-anchor"))]
    pub async fn test_seam_set_key_identity_type(
        &self,
        key_id: &str,
        identity_type: &str,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "UPDATE cirislens.federation_keys SET identity_type = $2 WHERE key_id = $1",
                &[&key_id, &identity_type],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: run the lazy rollup refresh
    /// from the stored watermark, as a fleet read would.
    #[cfg(test)]
    pub async fn test_seam_refresh_factor_rollup(&self) -> Result<(), crate::read::Error> {
        self.refresh_factor_rollup(None).await
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: `trace_count` of every
    /// `trace_events_factor_rollup_1h` row of `agent_id_hash`, by bucket.
    #[cfg(test)]
    pub async fn test_seam_factor_rollup_trace_counts(
        &self,
        agent_id_hash: &str,
    ) -> Result<Vec<i64>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query(
                "SELECT trace_count FROM cirislens.trace_events_factor_rollup_1h \
                 WHERE agent_id_hash = $1 ORDER BY bucket_start",
                &[&agent_id_hash],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(e.to_string()))?
            .iter()
            .map(|r| r.safe_get_with::<i64, _, _, _>(0, crate::federation::Error::Backend))
            .collect()
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: drop one stored tombstone of
    /// a notice, reproducing a header whose set is partial (the state the
    /// pre-fix, non-atomic write could leave). Nothing else moves.
    #[cfg(test)]
    pub async fn test_seam_drop_purge_tombstone(
        &self,
        notice_id: &str,
        plane: &str,
        record_ref: &str,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "DELETE FROM cirislens.purge_tombstones \
                 WHERE notice_id = $1 AND plane = $2 AND record_ref = $3",
                &[&notice_id, &plane, &record_ref],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }
}

/// v54.1.0 (CIRISPersist#1046) — the V187 header columns, spelled once.
const PG_PURGE_EXECUTION_SELECT: &str = "SELECT notice_id, selection_digest, claimant_key_id, \
     record_count, notice_jcs, cosignatures_json, executed_by, origin, executed_at, \
     admitted_at, finalized_at, legal_basis FROM cirislens.purge_executions";

fn pg_row_to_purge_execution(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::steward_purge::PurgeExecution, crate::federation::Error> {
    use crate::federation::Error as E;
    let record_count: i64 = r.safe_get_with(3, E::Backend)?;
    Ok(crate::federation::steward_purge::PurgeExecution {
        notice_id: r.safe_get_with(0, E::Backend)?,
        selection_digest: r.safe_get_with(1, E::Backend)?,
        claimant_key_id: r.safe_get_with(2, E::Backend)?,
        legal_basis: r.safe_get_with(11, E::Backend)?,
        record_count: u64::try_from(record_count).unwrap_or_default(),
        notice_jcs: r.safe_get_with(4, E::Backend)?,
        cosignatures_json: r.safe_get_with(5, E::Backend)?,
        executed_by: r.safe_get_with(6, E::Backend)?,
        origin: r.safe_get_with(7, E::Backend)?,
        executed_at: r.safe_get_with(8, E::Backend)?,
        admitted_at: r.safe_get_with(9, E::Backend)?,
        finalized_at: r.safe_get_with(10, E::Backend)?,
    })
}

fn pg_row_to_purge_tombstone(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::steward_purge::PurgeTombstone, crate::federation::Error> {
    use crate::federation::Error as E;
    let plane: String = r.safe_get_with(1, E::Backend)?;
    let ordinal: i64 = r.safe_get_with(3, E::Backend)?;
    Ok(crate::federation::steward_purge::PurgeTombstone {
        notice_id: r.safe_get_with(0, E::Backend)?,
        plane: serde_json::from_value(serde_json::Value::String(plane.clone()))
            .map_err(|_| E::Backend(format!("purge_tombstones plane {plane:?}")))?,
        record_ref: r.safe_get_with(2, E::Backend)?,
        ordinal: u64::try_from(ordinal).unwrap_or_default(),
        derived_from: r.safe_get_with(4, E::Backend)?,
    })
}

/// v62.0.0 — one trace's rows erased inside `tx`: its LLM calls and events,
/// the thought signatures no remaining event cites, and its factor-rollup
/// groups, recomputed (under the refreshers' advisory lock). Returns
/// `((events, calls), the rollup buckets touched)`. Shared by the tombstone
/// purge and the agent erasure (`delete_traces_for_agent_id_hash`).
async fn pg_erase_trace_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    trace_id: &str,
) -> Result<((u64, u64), Vec<chrono::DateTime<chrono::Utc>>), crate::federation::Error> {
    // Codex on PR #1057 — the rollup groups this trace was folded into,
    // read BEFORE its rows go, and recomputed in this transaction: the
    // lazy refresh revisits only the watermark tail and only upserts
    // groups that still have source rows. The refreshers' advisory lock,
    // taken blocking, so no refresh computed over the pre-purge rows
    // commits after this one.
    tx.execute(
        "SELECT pg_advisory_xact_lock($1)",
        &[&ROLLUP_REFRESH_LOCK_ID],
    )
    .await
    .map_err(|e| crate::federation::Error::Backend(format!("purge rollup lock: {e}")))?;
    let groups = tx
        .query(
            "SELECT DISTINCT date_trunc('hour', ts) AS bucket_start, agent_id_hash, \
                deployment_domain, cohort_scope, cohort_target_id \
             FROM cirislens.trace_events \
             WHERE trace_id = $1 AND cohort_scope NOT IN ('self','family')",
            &[&trace_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge rollup groups: {e}")))?;
    // Codex round 3 on PR #1057 — the trace's thoughts, read before its
    // rows go: their signature row is removed below once no remaining
    // event cites the thought, so a later trace reusing the thought_id
    // stores its own (the insert is ON CONFLICT DO NOTHING).
    let thought_ids: Vec<String> = tx
        .query(
            "SELECT DISTINCT thought_id FROM cirislens.trace_events WHERE trace_id = $1",
            &[&trace_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge thoughts: {e}")))?
        .iter()
        .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::Error::Backend))
        .collect::<Result<_, _>>()?;
    // v62.0.0 (P8-fix9) — no in-place detection tombstone here: a V300
    // store holds no pre-v57 (row-less) detection, and a row-backed one is
    // derived by the purge from its `evidence_refs` (I825).
    let calls = tx
        .execute(
            "DELETE FROM cirislens.trace_llm_calls WHERE trace_id = $1",
            &[&trace_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge trace calls: {e}")))?;
    let events = tx
        .execute(
            "DELETE FROM cirislens.trace_events WHERE trace_id = $1",
            &[&trace_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge trace events: {e}")))?;
    pg_drop_orphaned_thought_signatures(tx, &thought_ids)
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge signatures: {e}")))?;
    let recompute = pg_factor_rollup_upsert_sql(
        "WHERE te.cohort_scope NOT IN ('self','family') \
           AND date_trunc('hour', te.ts) = $1 \
           AND te.agent_id_hash IS NOT DISTINCT FROM $2 \
           AND te.deployment_domain IS NOT DISTINCT FROM $3 \
           AND te.cohort_scope IS NOT DISTINCT FROM $4 \
           AND te.cohort_target_id IS NOT DISTINCT FROM $5",
    );
    let mut buckets = Vec::with_capacity(groups.len());
    for g in &groups {
        let bucket: chrono::DateTime<chrono::Utc> =
            g.safe_get_with(0, crate::federation::Error::Backend)?;
        let agent: Option<String> = g.safe_get_with(1, crate::federation::Error::Backend)?;
        let domain: Option<String> = g.safe_get_with(2, crate::federation::Error::Backend)?;
        let scope: Option<String> = g.safe_get_with(3, crate::federation::Error::Backend)?;
        let target: Option<String> = g.safe_get_with(4, crate::federation::Error::Backend)?;
        let key: [&(dyn tokio_postgres::types::ToSql + Sync); 5] =
            [&bucket, &agent, &domain, &scope, &target];
        tx.execute(
            "DELETE FROM cirislens.trace_events_factor_rollup_1h \
             WHERE bucket_start = $1 AND agent_id_hash IS NOT DISTINCT FROM $2 \
               AND deployment_domain IS NOT DISTINCT FROM $3 \
               AND cohort_scope IS NOT DISTINCT FROM $4 \
               AND cohort_target_id IS NOT DISTINCT FROM $5",
            &key,
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge rollup delete: {e}")))?;
        tx.execute(recompute.as_str(), &key).await.map_err(|e| {
            crate::federation::Error::Backend(format!("purge rollup recompute: {e}"))
        })?;
        buckets.push(bucket);
    }
    Ok(((events, calls), buckets))
}

#[async_trait::async_trait]
impl crate::federation::FederationDirectory for PostgresBackend {
    async fn stream_named_digests(
        &self,
        stream_id: &str,
    ) -> Result<Option<([u8; 32], Vec<[u8; 32]>)>, crate::federation::Error> {
        crate::ask::chunks::named_digests(self, stream_id)
            .await
            .map(|n| n.map(|n| (n.manifest, n.chunks)))
            .map_err(|e| {
                crate::federation::Error::Backend(format!("stream {stream_id}: named digests: {e}"))
            })
    }

    fn as_dyn_directory(&self) -> &dyn crate::federation::FederationDirectory {
        self
    }

    async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::statements_about_postgres(&client, family, sub).await
    }

    async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_authored_postgres(&client, family, author).await
    }

    async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_of_key_postgres(&client, key, after, limit).await
    }

    async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_open_of_key_postgres(&client, key, after, limit)
            .await
    }

    async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_addressed_to_postgres(&client, key, after, limit)
            .await
    }

    async fn edition2_changed_since(
        &self,
        from: &crate::federation::edition2::store::Generation,
    ) -> Result<crate::federation::edition2::store::Changed, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::changed_since_postgres(&client, from).await
    }

    async fn edition2_generation(
        &self,
    ) -> Result<Option<crate::federation::edition2::store::Generation>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::generation_postgres(&client)
            .await
            .map(Some)
    }

    async fn edition2_rows_of_family(
        &self,
        family: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_of_family_postgres(&client, family).await
    }

    async fn edition2_subs_of_family(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::subs_of_family_postgres(&client, family, after, limit)
            .await
    }

    async fn edition2_rows_at_address(
        &self,
        family: &str,
        address: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        use crate::federation::edition2::index_reads as ix;
        // v63.4.0 — see the sqlite impl.
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        if ix::guard_postgres(&client).await? {
            ix::backfill_postgres(&mut client).await?;
            ix::guard_postgres(&client).await?;
        }
        crate::federation::edition2::store::rows_at_address_postgres(&client, family, address).await
    }

    async fn edition2_row_heads(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeMap<
            crate::federation::edition2::names::RowId,
            crate::federation::edition2::index_reads::RowHead,
        >,
        crate::federation::Error,
    > {
        use crate::federation::edition2::index_reads as ix;
        // v62.7.0 (review) — see the sqlite impl: statements written after the
        // open are read for their columns first; an undecodable one refuses.
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        if ix::guard_postgres(&client).await? {
            ix::backfill_postgres(&mut client).await?;
            ix::guard_postgres(&client).await?;
        }
        ix::row_heads_postgres(&client, ids).await
    }

    async fn edition2_rows_where(
        &self,
        selector: &crate::federation::edition2::index_reads::RowSelector,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        use crate::federation::edition2::index_reads as ix;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        if ix::guard_postgres(&client).await? {
            ix::backfill_postgres(&mut client).await?;
            ix::guard_postgres(&client).await?;
        }
        ix::rows_where_postgres(&client, selector).await
    }

    async fn edition2_objects(&self, typ: &str) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::objects_of_postgres(&client, typ).await
    }

    async fn put_edition2_object(
        &self,
        object: &crate::federation::edition2::store::HeldObject,
    ) -> Result<bool, crate::federation::Error> {
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
        let new = crate::federation::edition2::store::put_object_postgres(&tx, object).await?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
        Ok(new)
    }

    async fn edition2_rows_naming(
        &self,
        named: &crate::federation::edition2::names::RowId,
        role: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::rows_naming_postgres(&client, named, role).await
    }

    async fn edition2_voices(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::voices_of_postgres(&client, row_id).await
    }

    async fn blob_received_under(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("blob_received_under: {e}"))
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let sha = sha256.to_vec();
        let mut out = Vec::new();
        for r in client
            .query(
                "SELECT row_id FROM cirislens.local_blob_received WHERE sha256 = $1 \
                 ORDER BY row_id",
                &[&sha],
            )
            .await
            .map_err(be)?
        {
            let id: Vec<u8> = r.try_get(0).map_err(be)?;
            if let Ok(id) = <[u8; 32]>::try_from(id) {
                out.push(crate::federation::edition2::names::RowId(id));
            }
        }
        Ok(out)
    }

    async fn voice_proofs(&self, rules: &str) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("voice_proofs: {e}"))
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let mut out = Vec::new();
        for r in client
            .query(
                "SELECT statement_id FROM cirislens.local_voice_proofs WHERE rules = $1",
                &[&rules],
            )
            .await
            .map_err(be)?
        {
            let id: Vec<u8> = r.try_get(0).map_err(be)?;
            out.extend(<[u8; 32]>::try_from(id).ok());
        }
        Ok(out)
    }

    async fn note_voice_proofs(
        &self,
        statement_ids: &[[u8; 32]],
        rules: &str,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // In one order, so that two nodes' workers never wait on each other.
        let mut ids: Vec<Vec<u8>> = statement_ids.iter().map(|i| i.to_vec()).collect();
        ids.sort();
        ids.dedup();
        client
            .execute(
                "INSERT INTO cirislens.local_voice_proofs (statement_id, rules) \
                 SELECT s.statement_id, $2 FROM cirislens.ceg_statements s \
                 WHERE s.statement_id = ANY($1) ORDER BY s.statement_id \
                 ON CONFLICT (statement_id) DO UPDATE SET rules = excluded.rules",
                &[&ids, &rules],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("note_voice_proofs: {e}")))
    }

    async fn trace_id_of_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::{BlobBody, BlobStorage};
        match BlobStorage::get_blob(self, sha256).await {
            Ok(Some(BlobBody::Inline(b))) => Ok(crate::ingest::trace_id_of_bytes(&b)),
            Ok(_) => Ok(None),
            Err(e) => Err(crate::federation::Error::Backend(format!(
                "trace_id_of_blob: {e}"
            ))),
        }
    }

    async fn held_blob_is_a_disclosure(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<bool>, crate::federation::Error> {
        let be = |e: String| {
            crate::federation::Error::Backend(format!("held_blob_is_a_disclosure: {e}"))
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT CASE WHEN storage_kind = 'inline' \
                              AND substring(bytes_inline FROM 1 FOR 2) \
                                  IN ('\\x8250'::bytea, '\\x8350'::bytea) \
                             THEN bytes_inline END AS b \
                   FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| be(e.to_string()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let b: Option<Vec<u8>> = row.try_get("b").map_err(|e| be(e.to_string()))?;
        Ok(Some(b.is_some_and(|b| {
            crate::federation::erasable::is_a_disclosure(&b)
        })))
    }

    async fn first_row_stating(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let be = |e: String| crate::federation::Error::Backend(format!("first_row_stating: {e}"));
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT row_id FROM cirislens.ceg_statements \
                  WHERE row_type IS NOT NULL AND position($1::bytea IN bytes) > 0 \
                  ORDER BY first_held_us, statement_id LIMIT 1",
                &[&digest.to_vec()],
            )
            .await
            .map_err(|e| be(e.to_string()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: Vec<u8> = row.try_get("row_id").map_err(|e| be(e.to_string()))?;
        Ok(<[u8; 32]>::try_from(id)
            .ok()
            .map(crate::federation::edition2::names::RowId))
    }

    async fn note_blob_received(
        &self,
        sha256: &[u8; 32],
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let (sha, row) = (sha256.to_vec(), row.0.to_vec());
        client
            .execute(
                "INSERT INTO cirislens.local_blob_received (sha256, row_id) \
                 SELECT $1::bytea, $2::bytea WHERE EXISTS \
                 (SELECT 1 FROM cirislens.federation_blobs WHERE sha256 = $1) \
                 ON CONFLICT DO NOTHING",
                &[&sha, &row],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("note_blob_received: {e}")))
    }

    async fn root_edges_carried(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let mut out = std::collections::BTreeSet::new();
        for r in ids {
            let id = r.0.to_vec();
            let found = client
                .query_opt(
                    "SELECT 1 FROM cirislens.local_root_edges_carried WHERE edge_row_id = $1",
                    &[&id],
                )
                .await
                .map_err(|e| {
                    crate::federation::Error::Backend(format!("root_edges_carried: {e}"))
                })?;
            if found.is_some() {
                out.insert(*r);
            }
        }
        Ok(out)
    }

    async fn edition2_first_held_each(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::first_held_each_postgres(&client, row_id).await
    }

    async fn edition2_first_held_us(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<i64>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::first_held_us_postgres(&client, row_id).await
    }

    async fn put_edition2_statement(
        &self,
        row: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
        let new = crate::federation::edition2::store::put_row_postgres(&tx, row).await?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
        Ok(new)
    }

    async fn put_fold_record(
        &self,
        rec: &crate::federation::edition2::fold::FoldRecord,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.0 (wave G0; CC 2.7.3) — one transaction.
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::put_record_postgres(&mut client, rec).await
    }

    async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::held_postgres(&client, row_id).await
    }

    async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::held_page_postgres(&client, after, limit).await
    }

    async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::dependents_postgres(&client, read_keys).await
    }

    async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::state_postgres(&client, row_id).await
    }

    async fn drop_erased_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        withdrawal: &crate::federation::edition2::names::RowId,
        stub: &str,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.3 — one transaction, gated in the statement.
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::drop_erased_row_postgres(
            &mut client,
            row_id,
            withdrawal,
            stub,
        )
        .await
    }

    async fn drop_held_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.0 (KR-fix20) — one transaction, gated in the statement.
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::drop_held_row_postgres(&mut client, row_id).await
    }

    async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::slot_rows_postgres(&client, slot).await
    }

    async fn fold_slot_held(&self, slot: &str) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::slot_held_postgres(&client, slot).await
    }

    async fn fold_slot_all_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::fold::slot_all_rows_postgres(&client, slot).await
    }

    async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::accord_rescan::note_skip_postgres(&client, feed, at_ms).await
    }

    async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::accord_rescan::skips_postgres(&client).await
    }

    async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::accord_rescan::clear_skip_postgres(
            &client,
            plane,
            peer,
            from_position,
        )
        .await
    }

    async fn put_dial_hints(
        &self,
        hints: &crate::federation::edition2::contact::DialHints,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::contact::put_postgres(&client, hints).await
    }

    async fn dial_hints_for(
        &self,
        node: &str,
    ) -> Result<Option<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::contact::get_postgres(&client, node).await
    }

    async fn list_dial_hints(
        &self,
    ) -> Result<Vec<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::contact::list_postgres(&client).await
    }

    async fn remove_dial_hints(&self, node: &str) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::contact::remove_postgres(&client, node).await
    }

    async fn put_edition2_genesis(
        &self,
        write: &crate::federation::edition2::genesis::GenesisWrite,
    ) -> Result<Vec<bool>, crate::federation::Error> {
        // v62.0.0 (slice C1) — one transaction: the named rows, the placed
        // keys' read models, the bundle voices; all or nothing.
        use crate::federation::Error;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("edition-2 genesis tx: {e}")))?;
        for row in &write.rows {
            crate::federation::edition2::store::put_row_postgres(&tx, row).await?;
        }
        for key in &write.keys.keys {
            let position = self.next_key_serve_position(&tx).await?;
            pg_upsert_edition2_key(&tx, key, position).await?;
        }
        for rev in &write.keys.revocations {
            pg_insert_edition2_revocation(&tx, rev).await?;
        }
        let mut applied = Vec::with_capacity(write.occurrences.len());
        for planned in &write.occurrences {
            // Wave O1's tx-level write (no inner transaction).
            applied.push(self.pg_store_edition2_occurrence(&tx, planned).await?);
        }
        for sid in &write.drop_voices {
            crate::federation::edition2::store::drop_object_postgres(&tx, sid).await?;
        }
        for object in &write.objects {
            crate::federation::edition2::store::put_object_postgres(&tx, object).await?;
        }
        if write.fault == crate::federation::edition2::genesis::WriteFault::BeforeCommit {
            // Dropping `tx` uncommitted rolls every write above back.
            return Err(Error::Backend(
                "edition-2 genesis: injected fault before commit".to_owned(),
            ));
        }
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("edition-2 genesis commit: {e}")))?;
        Ok(applied)
    }

    async fn upsert_edition2_key_projection(
        &self,
        set: &crate::federation::edition2::projection::ProjectionSet,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("edition-2 projection tx: {e}")))?;
        for key in &set.keys {
            let position = self.next_key_serve_position(&tx).await?;
            pg_upsert_edition2_key(&tx, key, position).await?;
        }
        for rev in &set.revocations {
            pg_insert_edition2_revocation(&tx, rev).await?;
        }
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("edition-2 projection commit: {e}")))?;
        Ok(())
    }

    async fn key_edition(&self, key_id: &str) -> Result<Option<i16>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT edition FROM cirislens.federation_keys WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("key_edition: {e}")))?
            .map(|r| r.safe_get_with(0, crate::federation::Error::Backend))
            .transpose()
    }

    async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::statements_since_postgres(&client, cursor, limit).await
    }

    async fn edition2_statement(
        &self,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::statement_by_id_postgres(&client, statement_id).await
    }

    async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        crate::federation::edition2::store::statement_ids_since_postgres(&client, after, limit)
            .await
    }

    fn manifest_blobs_surface(&self) -> Option<&dyn crate::federation::blobs::ManifestBlobs> {
        Some(self)
    }

    // ── v54.1.0 (CIRISPersist#1046) — the steward purge plane (V187) ──────

    async fn purge_scan_attestations(
        &self,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        // V121: `attestation_id` is TEXT (genesis rows carry symbolic ids), so
        // the scan pages on the PK in its own order.
        let rows = client
            .query(
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, \
                    attestation_type, \
                    weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, \
                    promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations \
                 WHERE ($1::text IS NULL OR attestation_id > $1) \
                 ORDER BY attestation_id ASC LIMIT $2",
                &[&after_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("purge_scan_attestations: {e}"))
            })?;
        rows.into_iter().map(pg_row_to_attestation).collect()
    }

    async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query(
                "SELECT DISTINCT trace_id FROM cirislens.trace_llm_calls WHERE model = $1 \
                 ORDER BY trace_id",
                &[&model],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("purge_trace_ids_for_llm_model: {e}"))
            })?
            .into_iter()
            .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::Error::Backend))
            .collect()
    }

    async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query(
                "SELECT DISTINCT trace_id FROM cirislens.trace_events WHERE signing_key_id = $1 \
                 ORDER BY trace_id",
                &[&key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("purge_trace_ids_signed_by: {e}"))
            })?
            .into_iter()
            .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::Error::Backend))
            .collect()
    }

    async fn purge_put_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        crate::federation::directory_admit::purge_put_execution_planned(self, execution, tombstones)
            .await
    }

    async fn purge_drop_tombstoned_row(
        &self,
        row_id: &[u8; 32],
        plane: &str,
        record_ref: &str,
        notice_id: &str,
        stub: Option<&str>,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.3 — the door's own gate, in the statement: only while a
        // tombstone on `plane` names `record_ref`.
        let err = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("purge_drop_tombstoned_row: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(err)?;
        let gated = tx
            .query_opt(
                "SELECT 1 FROM cirislens.purge_tombstones \
                 WHERE plane = $1 AND record_ref = $2 LIMIT 1",
                &[&plane, &record_ref],
            )
            .await
            .map_err(err)?
            .is_some();
        if !gated {
            return Ok(0);
        }
        let row = row_id.as_slice();
        if let Some(stub) = stub {
            let row_hex = hex::encode(row_id);
            tx.execute(
                "INSERT INTO cirislens.purge_row_stubs (row_id, notice_id, stub) \
                 VALUES ($1, $2, $3) ON CONFLICT (row_id) DO NOTHING",
                &[&row_hex, &notice_id, &stub],
            )
            .await
            .map_err(err)?;
        }
        let n = tx
            .execute(
                "DELETE FROM cirislens.ceg_statements WHERE row_id = $1",
                &[&row],
            )
            .await
            .map_err(err)?;
        tx.execute(
            "DELETE FROM cirislens.ceg_row_names WHERE row_id = $1",
            &[&row],
        )
        .await
        .map_err(err)?;
        tx.execute(
            "DELETE FROM cirislens.ceg_room_content WHERE row_id = $1",
            &[&row],
        )
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)?;
        Ok(n)
    }

    async fn purge_row_stub(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT stub FROM cirislens.purge_row_stubs WHERE row_id = $1",
                &[&row_id_hex],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_row_stub: {e}")))?
            .map(|r| r.safe_get_with::<String, _, _, _>("stub", crate::federation::Error::Backend))
            .transpose()
    }

    async fn purge_execution(
        &self,
        notice_id: &str,
    ) -> Result<Option<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                &format!("{PG_PURGE_EXECUTION_SELECT} WHERE notice_id = $1"),
                &[&notice_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_execution: {e}")))?
            .map(|r| pg_row_to_purge_execution(&r))
            .transpose()
    }

    async fn purge_tombstones_of(
        &self,
        notice_id: &str,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeTombstone>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query(
                "SELECT notice_id, plane, record_ref, ordinal, derived_from \
                 FROM cirislens.purge_tombstones WHERE notice_id = $1 ORDER BY ordinal ASC",
                &[&notice_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_tombstones_of: {e}")))?
            .iter()
            .map(pg_row_to_purge_tombstone)
            .collect()
    }

    async fn put_erasure_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<(), crate::federation::Error> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("put_erasure_execution: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(be)?;
        // The bytes-plane tombstone's EXCLUSIVE lock first, so a byte write
        // of the same address serializes with it.
        pg_lock_bytes_tombstones_exclusive(&tx, tombstones).await?;
        pg_put_erasure_execution(&tx, execution, tombstones).await?;
        tx.commit().await.map_err(be)
    }

    async fn put_disclosure_seal(
        &self,
        digest: &[u8; 32],
        at_rest_sha256: &[u8; 32],
        row_id: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::Error> {
        let be = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("put_disclosure_seal: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(be)?;
        let (d, a) = (digest.to_vec(), at_rest_sha256.to_vec());
        tx.execute(
            "INSERT INTO cirislens.federation_blob_key_grants \
                (at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (at_rest_sha256, recipient_key_id) DO NOTHING",
            &[
                &a,
                &crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT,
                &crate::federation::at_rest_cascade::WRAP_ALGORITHM_CONTENT_MASTER,
                &wrapped_dek,
                &cohort_scope,
            ],
        )
        .await
        .map_err(be)?;
        tx.execute(
            "INSERT INTO cirislens.disclosure_seals AS s (digest, at_rest_sha256, row_id) \
             VALUES ($1, $2, $3) ON CONFLICT (digest) DO UPDATE \
                SET at_rest_sha256 = excluded.at_rest_sha256, row_id = excluded.row_id \
              WHERE NOT EXISTS (SELECT 1 FROM cirislens.federation_blobs b \
                                 WHERE b.sha256 = s.at_rest_sha256)",
            &[&d, &a, &row_id],
        )
        .await
        .map_err(be)?;
        tx.commit().await.map_err(be)
    }

    async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let d = digest.to_vec();
        let row = client
            .query_opt(
                "SELECT at_rest_sha256 FROM cirislens.disclosure_seals WHERE digest = $1",
                &[&d],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("disclosure_seal_of: {e}")))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let v: Vec<u8> = row.safe_get_with(0, crate::federation::Error::Backend)?;
        Ok(<[u8; 32]>::try_from(v.as_slice()).ok())
    }

    async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let a = at_rest_sha256.to_vec();
        let rows = client
            .query(
                "SELECT row_id FROM cirislens.disclosure_seals WHERE at_rest_sha256 = $1 \
                 ORDER BY row_id",
                &[&a],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("disclosure_seal_rows_at: {e}"))
            })?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(row.safe_get_with(0, crate::federation::Error::Backend)?);
        }
        Ok(out)
    }

    async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT digest, at_rest_sha256, row_id FROM cirislens.disclosure_seals \
                 ORDER BY row_id, digest",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_disclosure_seals: {e}"))
            })?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let d: Vec<u8> = row.safe_get_with(0, crate::federation::Error::Backend)?;
            let a: Vec<u8> = row.safe_get_with(1, crate::federation::Error::Backend)?;
            let r: String = row.safe_get_with(2, crate::federation::Error::Backend)?;
            if let (Ok(d), Ok(a)) = (
                <[u8; 32]>::try_from(d.as_slice()),
                <[u8; 32]>::try_from(a.as_slice()),
            ) {
                out.push((d, a, r));
            }
        }
        Ok(out)
    }

    async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_one(
                "SELECT MIN(notice_id) FROM cirislens.purge_tombstones \
                 WHERE plane = $1 AND record_ref = $2",
                &[&plane, &record_ref],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_tombstoned: {e}")))?;
        row.safe_get_with::<Option<String>, _, _, _>(0, crate::federation::Error::Backend)
    }

    async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query(
                "SELECT DISTINCT notice_id FROM cirislens.purge_tombstones \
                 WHERE plane = $1 AND record_ref = $2 ORDER BY notice_id",
                &[&plane, &record_ref],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("purge_tombstone_notices: {e}"))
            })?
            .iter()
            .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::Error::Backend))
            .collect()
    }

    async fn list_purge_executions_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let since_at = since.as_ref().map(|(t, _)| *t);
        let since_id = since.as_ref().map(|(_, id)| id.clone());
        let limit = i64::from(limit);
        client
            .query(
                &format!(
                    "{PG_PURGE_EXECUTION_SELECT} \
                     WHERE ($1::timestamptz IS NULL OR (admitted_at, notice_id) > ($1, $2)) \
                     ORDER BY admitted_at ASC, notice_id ASC LIMIT $3"
                ),
                &[&since_at, &since_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_purge_executions_since: {e}"))
            })?
            .iter()
            .map(pg_row_to_purge_execution)
            .collect()
    }

    async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;
        let tombstoned = tx
            .query_opt(
                "SELECT 1 FROM cirislens.purge_tombstones \
                 WHERE plane = 'trace' AND record_ref = $1 LIMIT 1",
                &[&trace_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge trace gate: {e}")))?
            .is_some();
        if !tombstoned {
            return Ok((0, 0));
        }
        // INTERIM (Codex round 4 on PR #1057) — a trace a person signed
        // arrived after the tombstone: the tombstone is void for it, and this
        // door never deletes it.
        let person_signed: bool = tx
            .query_one(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM cirislens.trace_events te \
                       JOIN cirislens.federation_keys k ON k.key_id = te.signing_key_id \
                       WHERE te.trace_id = $1 AND {})",
                    crate::federation::steward_purge::person_identity_sql("k.identity_type")
                ),
                &[&trace_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge trace signer: {e}")))?
            .safe_get_with(0, crate::federation::Error::Backend)?;
        if person_signed {
            return Ok((0, 0));
        }
        let ((events, calls), buckets) = pg_erase_trace_in_tx(&tx, trace_id).await?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("commit: {e}")))?;
        // The aggregate caches hold the purged trace until their TTL; evict
        // every window holding one of its buckets.
        for bucket in buckets {
            self.scoring_factors_cache
                .invalidate_write(bucket.timestamp_millis());
            self.repo_stats_cache
                .invalidate_write(bucket.timestamp_millis());
        }
        Ok((events, calls))
    }

    async fn purge_mark_finalized(
        &self,
        notice_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let n = client
            .execute(
                "UPDATE cirislens.purge_executions SET finalized_at = $2 \
                 WHERE notice_id = $1 AND finalized_at IS NULL",
                &[&notice_id, &at],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_mark_finalized: {e}")))?;
        Ok(n > 0)
    }

    fn withdraws_delegation_depth(&self) -> usize {
        self.withdraws_delegation_depth
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn node_key_id(&self) -> Option<String> {
        self.node_key_id.read().expect("node_key_id lock").clone()
    }
    // v13.0.1 (CIRISPersist#375) — expose the #371 upgrade-aware apply on
    // the trait so `Arc<dyn FederationDirectory>` holders (CIRISEdge's
    // anti-entropy bridge) reach the real path, not `put_public_key`'s
    // DO-NOTHING. v60.0.0 (CIRISPersist#934 step 3): both doors are the
    // shared plan's (`key_plane::key_record_write_planned`,
    // `key_plane::apply_replicated_key_record_planned`).
    async fn apply_replicated_key_record(
        &self,
        _record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "apply_replicated_key_record",
        })
    }

    async fn put_public_key(
        &self,
        _record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.4 — retired like its siblings: it answered Ok and stored
        // nothing. A key arrives as an edition-2 statement.
        Err(crate::federation::Error::Unsupported {
            method: "put_public_key",
        })
    }

    async fn lookup_public_key(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::KeyRecord>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row_opt = client
            .query_opt(
                "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                    identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                    attestation_evidence, consent_role, additional_scrubs \
                 FROM cirislens.federation_keys WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("lookup federation_keys: {e}"))
            })?;
        row_opt.map(pg_row_to_key_record).transpose()
    }

    /// v2.6.0 (CIRISPersist#105) — enumerate `federation_keys` rows
    /// by `identity_type` column. `ORDER BY key_id` for stable lex
    /// order; V004's composite index
    /// `idx_federation_keys_identity_type_identity_ref` already
    /// covers the leftmost `WHERE identity_type = $1` predicate.
    async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                    identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                    attestation_evidence, consent_role, additional_scrubs \
                 FROM cirislens.federation_keys WHERE identity_type = $1 \
                 ORDER BY key_id",
                &[&identity_type],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_keys_by_identity_type: {e}"))
            })?;
        rows.into_iter().map(pg_row_to_key_record).collect()
    }

    /// v13.1.0 (CIRISPersist#377) — all V095 withdrawal tombstones, stable-sorted
    /// by `key_id`. Backend-symmetric.
    async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::CanonicalWithdrawal>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT key_id, withdrawn_at, authority_decision_digest, superseded_by, \
                    persist_row_hash \
                 FROM cirislens.canonical_role_withdrawal ORDER BY key_id",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_canonical_withdrawals: {e}"))
            })?;
        rows.into_iter()
            .map(pg_row_to_canonical_withdrawal)
            .collect()
    }

    /// v16.0.0 (CIRISPersist#424) — consult the V104 tombstone for
    /// `(role, key_id)` (the gate consult). Backend-symmetric.
    async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT role, key_id, withdrawn_at, authority_decision_digest, superseded_by, \
                    persist_row_hash \
                 FROM cirislens.federation_role_withdrawals WHERE role = $1 AND key_id = $2",
                &[&role, &key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("lookup_role_withdrawal: {e}"))
            })?;
        row.map(pg_row_to_role_withdrawal).transpose()
    }

    async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // The DISCRIMINATOR rides beside the reference (CC 4.5.1.1 op-separation):
        // only the three structural composers, named by the emitting ops.
        use crate::federation::types::attestation_type;
        let composers = [
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
            attestation_type::SUPERSEDES,
        ];
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                // weight::float8 AS weight — tokio-postgres has no
                // built-in NUMERIC<->f64 deserializer, so the read
                // path mirrors the write-path `$5::float8::numeric`
                // cast. NUMERIC→FLOAT8 is the inverse hop;
                // pg_row_to_attestation reads weight as Option<f64>.
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, attestation_type, \
                    weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations \
                 WHERE tier = 'federation' \
                    AND attestation_type IN ($2, $3, $4) \
                    AND (attestation_envelope::jsonb ->> 'references_attestation_id') = $1 \
                 ORDER BY asserted_at DESC",
                &[&target_attestation_id, &composers[0], &composers[1], &composers[2]],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_attestations_referencing: {e}"))
            })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListAttestationsReferencing,
                    target_attestation_id,
                    rows,
                    bytes,
                )
            })
    }

    async fn execute_attestation_query(
        &self,
        q: &crate::federation::attestation_query::AttestationQuery,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        pg_execute_attestation_query(&**client, q).await
    }

    /// v53.1.5 — `list_attestations_referencing` for a SET of ids (one
    /// `text[]` bind), with the attested / attesting axes the folds pin so
    /// V178's `(attested_key_id, attestation_type, ref)` or V107's attesting
    /// twin serves it as a seek.
    async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        if target_attestation_ids.is_empty() {
            return Ok(Vec::new());
        }
        use crate::federation::types::attestation_type;
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
            Box::new(target_attestation_ids.to_vec()),
            Box::new(attestation_type::WITHDRAWS.to_owned()),
            Box::new(attestation_type::RECANTS.to_owned()),
            Box::new(attestation_type::SUPERSEDES.to_owned()),
        ];
        if let Some(k) = attested_key_id {
            params.push(Box::new(k.to_owned()));
        }
        if let Some(k) = attesting_key_id {
            params.push(Box::new(k.to_owned()));
        }
        let sql =
            pg_composers_referencing_any_sql(attested_key_id.is_some(), attesting_key_id.is_some());
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client.query(&sql, &params_ref[..]).await.map_err(|e| {
            crate::federation::Error::Backend(format!("list_composers_referencing_any: {e}"))
        })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListComposersReferencingAny,
                    attested_key_id.or(attesting_key_id).unwrap_or("*"),
                    rows,
                    bytes,
                )
            })
    }

    /// v55.0.0 (CIRISPersist#989) — V190's `(dimension COLLATE "C",
    /// evidence_refs[0])` seek; the expression is spelled as the index is.
    async fn list_attestations_citing_by_dimension(
        &self,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let sql = format!(
            "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
             WHERE dimension COLLATE \"C\" = $1 \
               AND (attestation_envelope::jsonb->'evidence_refs'->>0) = $2 \
               AND tier = 'federation' \
             ORDER BY asserted_at DESC"
        );
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(&sql, &[&dimension, &evidence_ref])
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_attestations_citing_by_dimension: {e}"
                ))
            })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListAttestationsByDimensionCiting,
                    dimension,
                    rows,
                    bytes,
                )
            })
    }

    /// v53.1.6 — V150's `(cohort_scope, cohort_target)` seek over the
    /// generated column, then the dimension prefix.
    async fn list_targeted_by_dimension_prefix(
        &self,
        cohort_scopes: &[&str],
        cohort_target: &str,
        dimension_prefix: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        if cohort_scopes.is_empty() {
            return Ok(Vec::new());
        }
        let scopes: Vec<String> = cohort_scopes.iter().map(|sc| (*sc).to_owned()).collect();
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            vec![Box::new(scopes), Box::new(cohort_target.to_owned())];
        let prefix_sql = pg_dimension_prefix_clause(dimension_prefix, &mut params);
        let sql = format!(
            "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
             WHERE cohort_scope = ANY($1) AND cohort_target = $2 AND tier = 'federation' \
               AND {prefix_sql} \
             ORDER BY asserted_at DESC"
        );
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client.query(&sql, &params_ref[..]).await.map_err(|e| {
            crate::federation::Error::Backend(format!("list_targeted_by_dimension_prefix: {e}"))
        })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListTargetedByDimensionPrefix,
                    cohort_target,
                    rows,
                    bytes,
                )
            })
    }

    async fn list_consent_peers(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let peers =
            crate::federation::consent_admit::list_consent_peers_planned(self, node_key_id).await?;
        Ok(peers)
    }

    /// v21.2.0 (CIRISPersist#509 FLOOR) — `node_key_id`'s LIVE
    /// `consent:replication:v1` self-grants. Structural mirror of the
    /// sqlite impl: an `EXISTS` against `consent_peer_set` (already
    /// revocation-folded at write time — see `pg_project_consent_peer_set`),
    /// dimension confirmed in Rust (`federation_attestations` carries no
    /// `dimension` column — it lives inside the JSONB envelope).
    async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let rows = crate::federation::consent_admit::live_consent_grants_planned(
            self,
            crate::federation::consent_admit::ConsentRead::Node(node_key_id),
        )
        .await?;
        Ok(rows)
    }

    /// v21.2.0 (CIRISPersist#509 FLOOR) — the `promote_consented_backlog`
    /// sweep's page source. Structural mirror of the sqlite impl:
    /// ascending-`attestation_id` keyset cursor over `local`-tier rows.
    /// `attestation_id` is `uuid`; the cursor compares on the `::text`
    /// cast (lexical string ordering, matching the sqlite TEXT-column
    /// comparison).
    async fn list_local_tier_attestations(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let rows = client
            .query(
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, \
                    attestation_type, weight::float8 AS weight, asserted_at, expires_at, \
                    attestation_envelope, original_content_hash, scrub_signature_classical, \
                    scrub_signature_pqc, scrub_key_id, scrub_timestamp, pqc_completed_at, \
                    persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, \
                    tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations \
                 WHERE tier = 'local' \
                   AND ($1::text IS NULL OR attestation_id::text > $1) \
                 ORDER BY attestation_id ASC LIMIT $2",
                &[&after_attestation_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_local_tier_attestations: {e}"))
            })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListLocalTierAttestations,
                    after_attestation_id.unwrap_or("*"),
                    rows,
                    bytes,
                )
            })
    }

    /// v21.12.0 (CIRISPersist#530) — the repair sweep's page source: the
    /// stranded rows (`tier = 'federation'` with a suppressed
    /// `cohort_scope`). Structural twin of `list_local_tier_attestations`;
    /// only the `WHERE` predicate differs (`tier = 'federation'` +
    /// `cohort_scope IN ('self','family')`). v50.0.0 (CIRISPersist#919) —
    /// stranded rows only: a row whose envelope names a cohort target was
    /// placed there and is excluded by
    /// [`crate::federation::admission::postgres_envelope_names_no_cohort_target`],
    /// inside the `LIMIT`.
    async fn list_widening_candidates(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let unplaced = crate::federation::admission::postgres_envelope_names_no_cohort_target(
            "a.attestation_envelope",
        );
        let rows = client
            .query(
                &format!(
                    "SELECT attestation_id::text, attesting_key_id, attested_key_id, \
                    attestation_type, weight::float8 AS weight, asserted_at, expires_at, \
                    attestation_envelope, original_content_hash, scrub_signature_classical, \
                    scrub_signature_pqc, scrub_key_id, scrub_timestamp, pqc_completed_at, \
                    persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, \
                    tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations a \
                 WHERE a.tier = 'federation' AND a.cohort_scope IN ('self', 'family') \
                   AND {unplaced} \
                   AND ($1::text IS NULL OR a.attestation_id::text > $1) \
                   AND NOT EXISTS (SELECT 1 FROM cirislens.federation_attestations s \
                                   WHERE s.attestation_type = $3 \
                                     AND s.attesting_key_id = a.attesting_key_id \
                                     AND (s.attestation_envelope::jsonb ->> \
                                          'references_attestation_id') = a.attestation_id::text) \
                   AND NOT EXISTS (SELECT 1 FROM cirislens.federation_attestations e \
                                   WHERE e.tier = 'federation' \
                                     AND e.cohort_scope NOT IN ('self', 'family') \
                                     AND e.attestation_type = $4 \
                                     AND a.attestation_type = $4 \
                                     AND e.attesting_key_id = a.attesting_key_id \
                                     AND e.attested_key_id = a.attested_key_id \
                                     AND (e.attestation_envelope::jsonb ->> 'dimension') \
                                         IS NOT DISTINCT FROM \
                                         (a.attestation_envelope::jsonb ->> 'dimension')) \
                 ORDER BY a.attestation_id ASC LIMIT $2"
                ),
                // The pointer read names its DISCRIMINATOR in the same breath:
                // bound from the closed constant, never a hand-typed literal.
                &[
                    &after_attestation_id,
                    &limit,
                    &crate::federation::types::attestation_type::SUPERSEDES,
                    // v41.1.0 (#807) — see the sqlite twin: the equivalence arm
                    // is `delegates_to`-only on purpose.
                    &crate::federation::types::attestation_type::DELEGATES_TO,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_widening_candidates: {e}"))
            })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListWideningCandidates,
                    after_attestation_id.unwrap_or("*"),
                    rows,
                    bytes,
                )
            })
    }

    /// v31.0.0 (CIRISPersist#650) — the unfiltered corpus enumerator.
    /// Structural twin of `list_local_tier_attestations` with the tier
    /// predicate REMOVED: a fold that runs over a tier partition is a fold that
    /// can resurrect the half it could not see.
    async fn list_attestations_for_migration(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let rows = client
            .query(
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, \
                    attestation_type, weight::float8 AS weight, asserted_at, expires_at, \
                    attestation_envelope, original_content_hash, scrub_signature_classical, \
                    scrub_signature_pqc, scrub_key_id, scrub_timestamp, pqc_completed_at, \
                    persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, \
                    tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations \
                 WHERE ($1::text IS NULL OR attestation_id::text > $1) \
                 ORDER BY attestation_id ASC LIMIT $2",
                &[&after_attestation_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_attestations_for_migration: {e}"))
            })?;
        let bytes = pg_envelope_bytes(&rows);
        rows.into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<Vec<_>, _>>()
            .inspect(|rows| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::ListAttestationsForMigration,
                    after_attestation_id.unwrap_or("*"),
                    rows,
                    bytes,
                )
            })
    }

    /// v31.0.0 (CIRISPersist#650) — hard-delete one attestation row.
    /// `attestation_subjects` follows via `ON DELETE CASCADE` (V106), and
    /// `identity_canonical_binding.binding_attestation_id` via `ON DELETE SET
    /// NULL` (V121).
    /// v38.7.0 (CIRISPersist#780) — index-only hash page for one kind.
    async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#1105) — one shared read plan.
        let hashes = crate::federation::key_plane::list_key_plane_wire_hashes_planned(
            self,
            family,
            after_content_hash,
            limit,
        )
        .await?;
        Ok(hashes)
    }

    async fn dag_streams_naming(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<String>>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let sha = sha256.to_vec();
        let rows = client
            .query(
                "SELECT stream_id AS s FROM cirislens.federation_dag_chunks WHERE chunk_sha256 = $1 \
                 UNION \
                 SELECT stream_id AS s FROM cirislens.federation_dag_chunks WHERE manifest_sha256 = $1 \
                 ORDER BY 1",
                &[&sha],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("dag_streams_naming: {e}")))?;
        rows.iter()
            .map(|r| r.safe_get_with("s", crate::federation::Error::Backend))
            .collect::<Result<Vec<String>, _>>()
            .map(Some)
    }

    async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        // v53.1.0 (#979) — V176 (chunk → manifest) and V160 (child → root).
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let sha = chunk_sha256.to_vec();
        let rows = client
            .query(
                "SELECT manifest_sha256 AS m FROM cirislens.federation_dag_chunks WHERE chunk_sha256 = $1 \
                 UNION \
                 SELECT root_sha256 AS m FROM cirislens.federation_manifest_children WHERE child_sha256 = $1",
                &[&sha],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("dag_manifests_of_chunk: {e}")))?;
        rows.iter()
            .map(|r| {
                let v: Vec<u8> = r.safe_get_with("m", crate::federation::Error::Backend)?;
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    crate::federation::Error::Backend(
                        "dag_manifests_of_chunk: a 32-byte sha".into(),
                    )
                })
            })
            .collect()
    }

    async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v8.7.2 (CIRISPersist#233 follow-on, CEG RC27 §11.10) — the
        // content-establishing `scores` rows that bind `content_sha256`
        // in their envelope `evidence_refs` array. `attestation_envelope`
        // is JSONB; the `@>` containment operator does the exact
        // array-membership filter in-engine (`evidence_refs` is a JSON
        // array of hex strings). No new index — the V054 index is on
        // `cirisnode.contributions.media_content_sha256`, a different
        // table; this scan is over `cirislens.federation_attestations`.
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v47.2.0 (#862) — the pointer shape has no evidence_ref: prefilter on any mention.
        let like = format!("%{content_sha256}%");
        let needle =
            serde_json::Value::Array(vec![serde_json::Value::String(content_sha256.to_owned())]);
        let rows = client
            .query(
                // weight::float8 AS weight — see list_attestations_for.
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, attestation_type, \
                    weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations \
                 WHERE attestation_type = 'scores' AND tier = 'federation' \
                     AND (attestation_envelope::jsonb -> 'evidence_refs' @> $1 \
                          OR attestation_envelope::text LIKE $2) \
                 ORDER BY asserted_at DESC",
                &[&needle, &like],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("attestations_binding_content: {e}"))
            })?;
        // v53.0.1 — the SQL above is a PREFILTER (any envelope mentioning the
        // sha). The authoritative check is the shared predicate, as on sqlite
        // and memory: without it a mention was a binding here, and a custody
        // report (which names the sha and binds nothing) kept a withdrawn
        // file Live on postgres.
        let bytes = pg_envelope_bytes(&rows);
        let atts: Vec<crate::federation::Attestation> = rows
            .into_iter()
            .map(pg_row_to_attestation)
            .collect::<Result<_, _>>()?;
        let rows: Vec<crate::federation::Attestation> = atts
            .into_iter()
            .filter(|a| {
                crate::federation::admission::envelope_binds_content(
                    &a.attestation_envelope,
                    content_sha256,
                )
            })
            .collect();
        crate::observe::record_read(
            crate::observe::StoreBackend::Postgres,
            crate::observe::Door::AttestationsBindingContent,
            content_sha256,
            &rows,
            bytes,
        );
        Ok(rows)
    }

    async fn put_revocation(
        &self,
        _revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "put_revocation",
        })
    }

    async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<crate::federation::Revocation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT revocation_id::text, revoked_key_id, revoking_key_id, reason, \
                    revoked_at, effective_at, revocation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, observed_region, \
                    revoked_after, persist_row_hash, revoked_key_sha256_ed25519_raw \
                 FROM cirislens.federation_revocations \
                 WHERE revoked_key_sha256_ed25519_raw = $1 \
                 ORDER BY effective_at DESC",
                &[&revoked_key_sha256_ed25519_raw],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("revocations_for_subject: {e}"))
            })?;
        rows.into_iter().map(pg_row_to_revocation).collect()
    }

    // ── CEG 0.7 identity_occurrence + family (v3.12.0, #153) ───────

    async fn put_delivery_receipt_edition2(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.0 (wave T2) — the signature is the edition-2 door's; the
        // JOIN and equivocation steps are the receipt door's own.
        crate::federation::blob_admit::put_delivery_receipt_edition2_planned(self, receipt)
            .await
            .map_err(|e| match e {
                crate::federation::BlobError::InvalidArgument(m) => {
                    crate::federation::Error::InvalidArgument(m)
                }
                other => crate::federation::Error::Backend(other.to_string()),
            })
    }

    async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                 FROM cirislens.federation_identity_occurrences \
                 WHERE identity_key_id = $1 \
                 ORDER BY occurrence_key_id ASC",
                &[&identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_identity_occurrences_for: {e}"))
            })?;
        rows.into_iter()
            .map(pg_row_to_identity_occurrence)
            .collect()
    }

    async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // #418 replication read: only signed-put rows carry the signature
        // container; trusted-local rows (NULL sig cols) are omitted.
        let rows = client
            .query(
                "SELECT identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding, \
                    attesting_key_id, signed_envelope, signature \
                 FROM cirislens.federation_identity_occurrences \
                 WHERE identity_key_id = $1 \
                   AND attesting_key_id IS NOT NULL \
                   AND signed_envelope IS NOT NULL \
                   AND (signature IS NOT NULL \
                        OR jsonb_exists(signed_envelope::jsonb, 'ceg_statement')) \
                 ORDER BY occurrence_key_id ASC",
                &[&identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_identity_occurrences_for: {e}"
                ))
            })?;
        rows.into_iter()
            .map(pg_row_to_signed_identity_occurrence)
            .collect()
    }

    async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        #[cfg(test)]
        self.test_hooks
            .fail_if_armed("list_identity_occurrences_by_occurrence_key")?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                 FROM cirislens.federation_identity_occurrences \
                 WHERE occurrence_key_id = $1 ORDER BY identity_key_id",
                &[&occurrence_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_identity_occurrences_by_occurrence_key: {e}"
                ))
            })?;
        rows.into_iter()
            .map(pg_row_to_identity_occurrence)
            .collect()
    }

    async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row_opt = client
            .query_opt(
                "SELECT identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                 FROM cirislens.federation_identity_occurrences \
                 WHERE occurrence_key_id = $1 \
                 ORDER BY (identity_key_id = occurrence_key_id) ASC, \
                          asserted_at DESC, identity_key_id ASC \
                 LIMIT 1",
                &[&occurrence_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("lookup_identity_for_occurrence: {e}"))
            })?;
        row_opt.map(pg_row_to_identity_occurrence).transpose()
    }

    // #249 Cut G2 — supersede + versioning (CIRISServer #249 §3/§8).

    // v62.0.0 (wave T1; CC 2.7.8) — a merge's tips leave the tip store.

    // #249 Cut G2 (§8) — full version chain: history rows + the live current.

    async fn lookup_family(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::Family>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row_opt = client
            .query_opt(
                "SELECT family_key_id, family_name, members, founded_at, \
                    consensus_protocol, consensus_protocol_entrenched, dissolved_at, prev_head_digest, charter_digest, persist_row_hash \
                 FROM cirislens.federation_families WHERE family_key_id = $1",
                &[&family_key_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("lookup_family: {e}")))?;
        row_opt.map(pg_row_to_family).transpose()
    }

    async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Family>, crate::federation::Error> {
        // v49.0.0 (CIRISPersist#910) — containment in the family's HISTORY:
        // on the record, or named by a widening. Still raw.
        // Uses the V059 GIN jsonb_path_ops index — the `@>` containment
        // operator is the matching shape (members @> [{"key_id": "X"}]).
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let containment = serde_json::json!([{ "key_id": member_identity_key_id }]);
        let rows = client
            .query(
                "SELECT family_key_id, family_name, members, founded_at, \
                    consensus_protocol, consensus_protocol_entrenched, dissolved_at, prev_head_digest, charter_digest, persist_row_hash \
                 FROM cirislens.federation_families \
                 WHERE members @> $1 \
                    OR family_key_id IN ( \
                        SELECT family_key_id \
                        FROM cirislens.federation_family_membership_widenings \
                        WHERE member_key_id = $2) \
                 ORDER BY family_key_id ASC",
                &[&containment, &member_identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_families_for_member: {e}"))
            })?;
        rows.into_iter().map(pg_row_to_family).collect()
    }

    async fn lookup_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::Community>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row_opt = client
            .query_opt(
                "SELECT community_key_id, community_name, members, founded_at, \
                    consensus_protocol, policy_blob, prev_head_digest, charter_digest, persist_row_hash \
                 FROM cirislens.federation_communities WHERE community_key_id = $1",
                &[&community_key_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("lookup_community: {e}")))?;
        row_opt.map(pg_row_to_community).transpose()
    }

    async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        // v49.0.0 (CIRISPersist#907) — containment in the room's HISTORY:
        // on the record, or named by a widening. Still raw.
        // Uses the V060 GIN index — the `@>` containment operator is the
        // matching shape (members @> [{"key_id": "X"}]).
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let containment = serde_json::json!([{ "key_id": member_identity_key_id }]);
        let rows = client
            .query(
                "SELECT community_key_id, community_name, members, founded_at, \
                    consensus_protocol, policy_blob, prev_head_digest, charter_digest, persist_row_hash \
                 FROM cirislens.federation_communities \
                 WHERE members @> $1 \
                    OR community_key_id IN ( \
                        SELECT community_key_id \
                        FROM cirislens.federation_community_membership_widenings \
                        WHERE member_key_id = $2) \
                 ORDER BY community_key_id ASC",
                &[&containment, &member_identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_communities_for_member: {e}"))
            })?;
        rows.into_iter().map(pg_row_to_community).collect()
    }

    async fn set_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
        latch_json: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v62.0.0 (HALT-235) — as sqlite's: the latch with the row; the same
        // halt re-stored keeps its receipt instant.
        client
            .execute(
                "INSERT INTO cirislens.accord_active_halt \
                    (family_key_id, active_halt_id, set_at, latch_json) \
                 VALUES ($1, $2, $3, $4::text::jsonb) \
                 ON CONFLICT (family_key_id) DO UPDATE SET \
                    set_at = CASE WHEN cirislens.accord_active_halt.active_halt_id = \
                        EXCLUDED.active_halt_id THEN cirislens.accord_active_halt.set_at \
                        ELSE EXCLUDED.set_at END, \
                    active_halt_id = EXCLUDED.active_halt_id, \
                    latch_json = EXCLUDED.latch_json",
                &[
                    &family_key_id,
                    &active_halt_id,
                    &crate::host::clock::now(),
                    &latch_json,
                ],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("set_active_halt: {e}")))?;
        Ok(())
    }

    async fn get_active_halt(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::types::ActiveHalt>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row_opt = client
            .query_opt(
                "SELECT family_key_id, active_halt_id, set_at, latch_json::text AS latch_json \
                 FROM cirislens.accord_active_halt \
                 WHERE family_key_id = $1 AND active_halt_id <> ''",
                &[&family_key_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("get_active_halt: {e}")))?;
        row_opt.map(pg_row_to_active_halt).transpose()
    }

    async fn get_halt_latch(
        &self,
        family_key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let failed = |e: &dyn std::fmt::Display| {
            crate::federation::Error::Backend(format!("get_halt_latch: {e}"))
        };
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT latch_json::text AS latch_json \
                 FROM cirislens.accord_active_halt WHERE family_key_id = $1",
                &[&family_key_id],
            )
            .await
            .map_err(|e| failed(&e))?;
        match row {
            Some(r) => r
                .try_get::<_, Option<String>>("latch_json")
                .map_err(|e| failed(&e)),
            None => Ok(None),
        }
    }

    async fn clear_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "DELETE FROM cirislens.accord_active_halt \
                 WHERE family_key_id = $1 AND active_halt_id = $2",
                &[&family_key_id, &active_halt_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("clear_active_halt: {e}")))?;
        Ok(())
    }

    // ─── v4.8.0 (CIRISPersist#161, CEG §11.7.1) — membership revocations.

    async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "UPDATE cirislens.federation_self_roster_proposals \
                    SET settled_at = $2, outcome = $3 \
                  WHERE attestation_id = $1 AND settled_at IS NULL",
                &[&proposal_id, &settled_at, &outcome],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("self-roster settle: {e}")))
    }

    // ─── v62.0.0 (wave O1, S1) — edition-2 self-roster receipts.

    async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT row_id, identity_key_id, received_at, settled_at, outcome \
                   FROM cirislens.ceg_roster_proposals \
                  WHERE settled_at IS NULL AND ($1::text IS NULL OR identity_key_id = $1) \
                  ORDER BY received_at, row_id",
                &[&identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("edition-2 roster receipts: {e}"))
            })?;
        rows.iter().map(pg_self_roster_receipt).collect()
    }

    async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT row_id, identity_key_id, received_at, settled_at, outcome \
                   FROM cirislens.ceg_roster_proposals \
                  WHERE settled_at IS NOT NULL AND identity_key_id = $1 \
                  ORDER BY settled_at, row_id",
                &[&identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("edition-2 roster settled: {e}"))
            })?;
        rows.iter().map(pg_self_roster_receipt).collect()
    }

    async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "UPDATE cirislens.ceg_roster_proposals \
                    SET settled_at = $2, outcome = $3 \
                  WHERE row_id = $1 AND settled_at IS NULL",
                &[&row_id_hex, &settled_at, &outcome],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("edition-2 roster settle: {e}")))
    }

    // ─── v61.3.0 (CIRISPersist#1252, V214) — the cosign hold's ledgers.

    async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT quorum_key, group_kind, group_key_id, proposer_key_id, received_at, \
                        settled_at, outcome \
                   FROM cirislens.federation_cosign_pending WHERE settled_at IS NULL \
                  ORDER BY received_at, quorum_key",
                &[],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("cosign receipts: {e}")))?;
        rows.iter().map(pg_cosign_receipt).collect()
    }

    async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT attestation_id, signer_key_id FROM cirislens.federation_cosign_signatures \
                  WHERE quorum_key = $1 ORDER BY signer_key_id",
                &[&quorum_key],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("cosign signatures: {e}")))?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get::<_, String>(0)
                        .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
                    r.try_get::<_, String>(1)
                        .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
                ))
            })
            .collect()
    }

    async fn list_cosign_aliases(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT alias_attestation_id, held_attestation_id \
                   FROM cirislens.federation_cosign_aliases \
                  WHERE quorum_key = $1 ORDER BY alias_attestation_id",
                &[&quorum_key],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("cosign aliases: {e}")))?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get::<_, String>(0)
                        .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
                    r.try_get::<_, String>(1)
                        .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
                ))
            })
            .collect()
    }

    async fn cosign_alias(
        &self,
        attestation_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT quorum_key, held_attestation_id FROM cirislens.federation_cosign_aliases \
                  WHERE alias_attestation_id = $1",
                &[&attestation_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("cosign alias: {e}")))?;
        row.map(|r| {
            Ok((
                r.try_get::<_, String>(0)
                    .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
                r.try_get::<_, String>(1)
                    .map_err(|e| crate::federation::Error::Backend(format!("V214: {e}")))?,
            ))
        })
        .transpose()
    }

    async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrenceRevocation>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT identity_key_id, occurrence_key_id, revoked_at, effective_at, \
                    reason, witness_set, persist_row_hash \
                 FROM cirislens.federation_identity_occurrence_revocations \
                 WHERE identity_key_id = $1 ORDER BY occurrence_key_id ASC",
                &[&identity_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_identity_occurrence_revocations_for: {e}"
                ))
            })?;
        rows.into_iter()
            .map(pg_row_to_identity_occurrence_revocation)
            .collect()
    }

    async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipRevocation>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT community_key_id, removed_identity_key_id, removed_at, effective_at, \
                    reason, witness_set, persist_row_hash \
                 FROM cirislens.federation_community_membership_revocations \
                 WHERE community_key_id = $1 ORDER BY removed_identity_key_id ASC",
                &[&community_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_community_membership_revocations_for: {e}"
                ))
            })?;
        rows.into_iter()
            .map(pg_row_to_community_membership_revocation)
            .collect()
    }

    async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT community_key_id, member_key_id, joined_at, effective_at, role, \
                    persist_row_hash \
                 FROM cirislens.federation_community_membership_widenings \
                 WHERE community_key_id = $1 ORDER BY member_key_id ASC, effective_at ASC",
                &[&community_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_community_membership_widenings_for: {e}"
                ))
            })?;
        rows.into_iter()
            .map(pg_row_to_community_membership_widening)
            .collect()
    }

    // ─── v4.10.0 (CIRISPersist#154, CEG 0.8 §0.8.1) — location proofs.

    // ── Shared-instance leases (CIRISPersist#210) ──────────────────

    // ── transport_destination (CIRISPersist#183, CEG §5.6.8.8.1) ───

    async fn put_transport_destination(
        &self,
        destination: &crate::federation::TransportDestination,
    ) -> Result<(), crate::federation::Error> {
        // v61 (CIRISPersist#934) — the decision is the shared plan's.
        crate::federation::transport_admit::put_transport_destination_planned(self, destination)
            .await
    }

    async fn put_signed_transport_destination(
        &self,
        _signed: &crate::federation::SignedTransportDestination,
    ) -> Result<crate::federation::TransportDestinationApplyOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "put_signed_transport_destination",
        })
    }

    async fn list_signed_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedTransportDestination>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // #443 replication read: only signed-put rows carry the signature
        // container; trusted-local rows (NULL sig cols) are omitted.
        // RETIRED rows are INCLUDED — tombstones must gossip.
        let rows = client
            .query(
                "SELECT occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                    transport_ed25519_pubkey_base64, transport_x25519_pubkey_base64, \
                    binding_provenance, epoch, retired_at, \
                    attesting_key_id, signed_envelope, signature \
                 FROM cirislens.transport_destinations \
                 WHERE occurrence_key_id = $1 \
                   AND attesting_key_id IS NOT NULL \
                   AND signed_envelope IS NOT NULL \
                   AND signature IS NOT NULL \
                 ORDER BY transport_kind",
                &[&occurrence_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_transport_destinations_for: {e}"
                ))
            })?;
        rows.iter()
            .map(pg_row_to_signed_transport_destination)
            .collect()
    }

    // ── freshness_floor (CIRISPersist#519 item 2a-iii) ─────────────

    async fn freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::FreshnessFloor>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let row = client
            .query_opt(
                "SELECT target_key_id, target_kind, fresh_as_of, cohort_scope \
                 FROM cirislens.freshness_floor \
                 WHERE target_key_id = $1 AND target_kind = $2",
                &[&target_key_id, &target_kind],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("freshness_floor: {e}")))?;
        row.map(|r| pg_row_to_freshness_floor(&r)).transpose()
    }

    // ── hard_case:* emission surface (CIRISPersist#146 Ask 3) ──────

    async fn record_hard_case(
        &self,
        event: crate::federation::HardCaseEvent,
    ) -> Result<(), crate::federation::Error> {
        // v57.0.0 (CIRISPersist#988 item 2) — a `hard_case:{kind}:v1` row on
        // the plane, decided once (`plan_hard_case_row`); `hard_case_events`
        // is its projection, written in the same transaction.
        crate::federation::attestation_admit::record_hard_case_planned(self, event).await
    }

    /// CIRISServer#356 — this backend DOES charge peer writes
    /// (`peer_write_quota.check_write` on the `put_attestation` path), so it
    /// answers rather than taking the `None` default.
    fn peer_quota_observation(
        &self,
    ) -> Option<crate::federation::replication::admission::PeerQuotaObservation> {
        Some(self.peer_write_quota.observe())
    }

    async fn list_hard_case_events(
        &self,
        filter: crate::federation::HardCaseFilter,
    ) -> Result<Vec<crate::federation::HardCaseEvent>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let mut sql = String::from(
            "SELECT event_id, kind, target_key_id, subject_key_id, detail, emitted_at, \
                emitter_key_id \
             FROM cirislens.hard_case_events",
        );
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut conds: Vec<String> = Vec::new();
        if let Some(k) = filter.kind {
            params.push(Box::new(k));
            conds.push(format!("kind = ${}", params.len()));
        }
        if let Some(since) = filter.since {
            params.push(Box::new(since));
            conds.push(format!("emitted_at >= ${}", params.len()));
        }
        if let Some(emitter) = filter.emitter_key_id {
            params.push(Box::new(emitter));
            conds.push(format!("emitter_key_id = ${}", params.len()));
        }
        if !conds.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conds.join(" AND "));
        }
        sql.push_str(" ORDER BY emitted_at DESC, event_id DESC");
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client.query(&sql, &params_ref[..]).await.map_err(|e| {
            crate::federation::Error::Backend(format!("list_hard_case_events: {e}"))
        })?;
        rows.into_iter().map(pg_row_to_hard_case_event).collect()
    }

    // ─── v8.2.0 (CEG 1.0-RC11 §19.1) — WholenessWitness corpus. ─────

    async fn list_consent_revocations(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let rows =
            crate::federation::consent_admit::consent_revocations_planned(self, since).await?;
        Ok(rows)
    }

    // ─── v21.0.0 (CIRISPersist#504 FLOOR) — bulk signed-since reads for the
    //     5 E4 keyless-declaration planes (edge advertise/serve bridge).
    //     Signed-only: `authority_key_id IS NOT NULL AND authority_key_id <>
    //     ''` excludes `put_family_local` genesis-bake (and any other
    //     legitimately-unsigned) rows — serving one would hand the edge
    //     responder empty signature bytes.

    async fn list_signed_families_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamily>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let since_at = since.as_ref().map(|(t, _)| *t);
        let since_id = since.as_ref().map(|(_, id)| id.clone());
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_families \
                 WHERE ($1::timestamptz IS NULL OR (admitted_at, family_key_id) > ($1, $2)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, family_key_id ASC LIMIT $3",
                &[&since_at, &since_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_signed_families_since: {e}"))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedFamily {
                    family: pg_row_to_signed_family(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        // Row-unique tie-break: (subject_key_id, persist_row_hash) — the PK
        // carries an instant, which stays out of the resume token.
        let since_at = since.as_ref().map(|(t, _)| *t);
        let (since_subj, since_hash) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b] = crate::federation::types::split_resume_id::<2>(id);
                (Some(a.to_owned()), Some(b.to_owned()))
            }
            None => (None, None),
        };
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_location_proofs \
                 WHERE ($1::timestamptz IS NULL OR \
                        (admitted_at, subject_key_id, persist_row_hash) > ($1, $2, $3)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, subject_key_id ASC, persist_row_hash ASC LIMIT $4",
                &[&since_at, &since_subj, &since_hash, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_signed_location_proofs_since: {e}"))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedLocationProof {
                    proof: pg_row_to_signed_location_proof(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    async fn list_signed_family_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipRevocation>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let since_at = since.as_ref().map(|(t, _)| *t);
        // v49.0.0 (#910.1) — the resume id is the three-part PK.
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                let c: Option<chrono::DateTime<chrono::Utc>> = c.parse().ok();
                (Some(a.to_owned()), Some(b.to_owned()), c)
            }
            None => (None, None, None),
        };
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_family_membership_revocations \
                 WHERE ($1::timestamptz IS NULL OR \
                        (admitted_at, family_key_id, removed_identity_key_id, effective_at) \
                          > ($1, $2, $3, $4::timestamptz)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, family_key_id ASC, removed_identity_key_id ASC, \
                          effective_at ASC \
                 LIMIT $5",
                &[&since_at, &since_a, &since_b, &since_c, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_family_membership_revocations_since: {e}"
                ))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedFamilyMembershipRevocation {
                    revocation: pg_row_to_signed_family_membership_revocation(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    async fn list_signed_community_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipRevocation>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let since_at = since.as_ref().map(|(t, _)| *t);
        // v48.0.0 (#860) — the resume id is the three-part PK.
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                let c: Option<chrono::DateTime<chrono::Utc>> = c.parse().ok();
                (Some(a.to_owned()), Some(b.to_owned()), c)
            }
            None => (None, None, None),
        };
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_community_membership_revocations \
                 WHERE ($1::timestamptz IS NULL OR \
                        (admitted_at, community_key_id, removed_identity_key_id, effective_at) \
                          > ($1, $2, $3, $4::timestamptz)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, community_key_id ASC, removed_identity_key_id ASC, \
                          effective_at ASC \
                 LIMIT $5",
                &[&since_at, &since_a, &since_b, &since_c, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_community_membership_revocations_since: {e}"
                ))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedCommunityMembershipRevocation {
                    revocation: pg_row_to_signed_community_membership_revocation(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    async fn list_signed_community_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipWidening>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let since_at = since.as_ref().map(|(t, _)| *t);
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                let c: Option<chrono::DateTime<chrono::Utc>> = c.parse().ok();
                (Some(a.to_owned()), Some(b.to_owned()), c)
            }
            None => (None, None, None),
        };
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_community_membership_widenings \
                 WHERE ($1::timestamptz IS NULL OR \
                        (admitted_at, community_key_id, member_key_id, effective_at) \
                          > ($1, $2, $3, $4::timestamptz)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, community_key_id ASC, member_key_id ASC, \
                          effective_at ASC \
                 LIMIT $5",
                &[&since_at, &since_a, &since_b, &since_c, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_community_membership_widenings_since: {e}"
                ))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedCommunityMembershipWidening {
                    widening: pg_row_to_signed_community_membership_widening(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    async fn list_signed_family_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipWidening>, crate::federation::Error>
    {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let limit = i64::from(limit);
        let since_at = since.as_ref().map(|(t, _)| *t);
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                let c: Option<chrono::DateTime<chrono::Utc>> = c.parse().ok();
                (Some(a.to_owned()), Some(b.to_owned()), c)
            }
            None => (None, None, None),
        };
        let rows = client
            .query(
                "SELECT * FROM cirislens.federation_family_membership_widenings \
                 WHERE ($1::timestamptz IS NULL OR \
                        (admitted_at, family_key_id, member_key_id, effective_at) \
                          > ($1, $2, $3, $4::timestamptz)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY admitted_at ASC, family_key_id ASC, member_key_id ASC, \
                          effective_at ASC \
                 LIMIT $5",
                &[&since_at, &since_a, &since_b, &since_c, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_family_membership_widenings_since: {e}"
                ))
            })?;
        rows.into_iter()
            .map(|row| {
                let admitted_at =
                    row.safe_get_with("admitted_at", crate::federation::Error::Backend)?;
                Ok(crate::federation::ServedFamilyMembershipWidening {
                    widening: pg_row_to_signed_family_membership_widening(row)?,
                    admitted_at,
                })
            })
            .collect()
    }

    // ─── v21.1.0 (CIRISPersist#507c) — bulk signed-since reads for the 5
    //     PRIMARY signed planes.

    async fn list_attestations_since(
        &self,
        _since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        _limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "list_attestations_since",
        })
    }

    // ─── v21.1.0 (CIRISPersist#507b) — the shared signed-wire content-hash
    //     index (V111 `signed_wire_index`).

    async fn get_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // Parse attestation_id to uuid::Uuid before binding — the driver
        // refuses to serialize a &str against a `uuid`-typed param (see
        // put_revocation / the 1693 comment). Invalid → no such row.
        // v30.6.0 (CIRISPersist#622) — this was the WORST of the nine: a
        // non-UUID id did not error, it returned `Ok(None)`. So
        // `get_attestation("genesis-charter")` answered "no such row" on
        // Postgres and returned the row on SQLite — a silent divergence, not a
        // refusal. Bound as TEXT now; there is nothing left to fail to parse.
        let row_opt = client
            .query_opt(
                "SELECT attestation_id::text, attesting_key_id, attested_key_id, attestation_type, \
                    weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM cirislens.federation_attestations WHERE attestation_id = $1",
                &[&attestation_id],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("get_attestation: {e}")))?;
        let bytes = pg_envelope_bytes(row_opt.as_slice());
        row_opt
            .map(pg_row_to_attestation)
            .transpose()
            .inspect(|row| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Postgres,
                    crate::observe::Door::GetAttestation,
                    attestation_id,
                    row.as_slice(),
                    bytes,
                )
            })
    }

    async fn record_announced_peer(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        pubkey_ml_dsa_65_base64: Option<&str>,
        claimed_identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        if key_id.is_empty() || pubkey_ed25519_base64.is_empty() {
            return Err(Error::InvalidArgument(
                "record_announced_peer: key_id and pubkey_ed25519_base64 must be non-empty".into(),
            ));
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| Error::Backend(format!("pool: {e}")))?;
        // #469 invariant 3 — idempotent refresh, Conflict on pubkey change.
        // Same-pubkey repeat announces refresh liveness (and enrich the PQC
        // half / claimed type via COALESCE); a DIFFERENT pubkey for the same
        // key_id is a genuine identity conflict. Single-statement upsert with a
        // conditional DO UPDATE keeps it atomic; the WHERE guard makes the
        // conflicting-pubkey case update 0 rows, which we then classify.
        let n = client
            .execute(
                "INSERT INTO cirislens.announced_peers (\
                     key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, \
                     claimed_identity_type, first_seen_at, last_seen_at, announce_count\
                 ) VALUES ($1, $2, $3, $4, $5, $5, 1) \
                 ON CONFLICT (key_id) DO UPDATE SET \
                     last_seen_at = EXCLUDED.last_seen_at, \
                     announce_count = cirislens.announced_peers.announce_count + 1, \
                     pubkey_ml_dsa_65_base64 = COALESCE(\
                         EXCLUDED.pubkey_ml_dsa_65_base64, \
                         cirislens.announced_peers.pubkey_ml_dsa_65_base64), \
                     claimed_identity_type = COALESCE(\
                         EXCLUDED.claimed_identity_type, \
                         cirislens.announced_peers.claimed_identity_type) \
                 WHERE cirislens.announced_peers.pubkey_ed25519_base64 = \
                       EXCLUDED.pubkey_ed25519_base64",
                &[
                    &key_id,
                    &pubkey_ed25519_base64,
                    &pubkey_ml_dsa_65_base64,
                    &claimed_identity_type,
                    &last_seen,
                ],
            )
            .await
            .map_err(|e| Error::Backend(format!("record_announced_peer upsert: {e}")))?;
        if n == 0 {
            return Err(Error::Conflict(format!(
                "announced peer {key_id}: pubkey differs from the recorded announce \
                 (identity conflict, not a refresh)"
            )));
        }
        Ok(())
    }

    async fn list_announced_peers(
        &self,
    ) -> Result<Vec<crate::federation::types::AnnouncedPeer>, crate::federation::Error> {
        use crate::federation::Error;
        let client = self
            .get_client()
            .await
            .map_err(|e| Error::Backend(format!("pool: {e}")))?;
        // #469 invariant 4 — anti-join federation_keys: a bookmark whose key_id
        // has since been ADMITTED for real is superseded by the rooted row.
        let rows = client
            .query(
                "SELECT ap.key_id, ap.pubkey_ed25519_base64, \
                        ap.pubkey_ml_dsa_65_base64, ap.claimed_identity_type, \
                        ap.first_seen_at, ap.last_seen_at, ap.announce_count \
                 FROM cirislens.announced_peers ap \
                 WHERE NOT EXISTS (\
                     SELECT 1 FROM cirislens.federation_keys fk \
                     WHERE fk.key_id = ap.key_id\
                 ) \
                 ORDER BY ap.last_seen_at DESC",
                &[],
            )
            .await
            .map_err(|e| Error::Backend(format!("list_announced_peers query: {e}")))?;
        rows.into_iter()
            .map(|r| {
                Ok(crate::federation::types::AnnouncedPeer {
                    key_id: r
                        .try_get("key_id")
                        .map_err(|e| Error::Backend(format!("announced_peers key_id: {e}")))?,
                    pubkey_ed25519_base64: r.try_get("pubkey_ed25519_base64").map_err(|e| {
                        Error::Backend(format!("announced_peers pubkey_ed25519: {e}"))
                    })?,
                    pubkey_ml_dsa_65_base64: r.try_get("pubkey_ml_dsa_65_base64").map_err(|e| {
                        Error::Backend(format!("announced_peers pubkey_ml_dsa: {e}"))
                    })?,
                    claimed_identity_type: r.try_get("claimed_identity_type").map_err(|e| {
                        Error::Backend(format!("announced_peers claimed_identity_type: {e}"))
                    })?,
                    first_seen_at: r
                        .try_get("first_seen_at")
                        .map_err(|e| Error::Backend(format!("announced_peers first_seen: {e}")))?,
                    last_seen_at: r
                        .try_get("last_seen_at")
                        .map_err(|e| Error::Backend(format!("announced_peers last_seen: {e}")))?,
                    announce_count: r
                        .try_get("announce_count")
                        .map_err(|e| Error::Backend(format!("announced_peers count: {e}")))?,
                })
            })
            .collect()
    }

    // ── Trust grants (v1.3.0, CIRISPersist#46 + #47) ───────────────

    // ── Goals: the projection's reads (v60.0.0, CIRISPersist#988 item 4) ──

    // ── Peer-mutation surface (v3.1.0, CIRISPersist#117) ───────────

    async fn remove_peer_record(
        &self,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        // v38.0.0 (#721) — a removal is an attributed act; an unrecorded one
        // is the defect (the check_admin_action_attribution discipline).
        if reason.trim().is_empty() {
            return Err(crate::federation::Error::InvalidArgument(
                "remove_peer_record: a removal is an attributed act — `reason` is required \
                 (CIRISPersist#721)"
                    .into(),
            ));
        }
        // v57.0.0 (CIRISPersist#988 item 2) — the record's attester, read
        // before the transaction; asked for only once the removal's own
        // refusals have had their say (an act: no attester, no removal).
        let attester = crate::federation::attestation_admit::hard_case_attester(self).await;
        let now = crate::host::clock::now();
        let removal_event = crate::federation::HardCaseEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            kind: crate::federation::hard_case::admin_action_kind(
                crate::federation::hard_case::admin_op::PEER_REMOVAL,
            ),
            target_key_id: Some(key_id.to_owned()),
            subject_key_id: None,
            detail: serde_json::json!({
                crate::federation::hard_case::admin_field::DELEGATION_ID: acting_under_delegation_id,
                crate::federation::hard_case::admin_field::REASON: reason,
                "hard": hard,
            }),
            emitted_at: now,
            emitter_key_id: String::new(),
        };
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("begin tx: {e}")))?;

        // PeerNotFound when no live metadata row.
        let meta_exists: Option<bool> = tx
            .query_opt(
                "SELECT removed_at IS NULL \
                 FROM cirislens.federation_peer_metadata WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("remove_peer_record existence: {e}"))
            })?
            .map(|r| r.safe_get_with(0, crate::federation::Error::Backend))
            .transpose()?;
        match meta_exists {
            Some(true) => { /* live row — proceed */ }
            _ => {
                return Err(crate::federation::Error::PeerNotFound {
                    key_id: key_id.to_owned(),
                });
            }
        }

        if hard {
            // Defensive: count attestations that would be orphaned.
            let count_row = tx
                .query_one(
                    // v58.0.0 (CIRISPersist#991) — the key's own
                    // `key:record:v1` claim is the key, not an attestation
                    // that depends on it.
                    "SELECT COUNT(*)::BIGINT FROM cirislens.federation_attestations \
                     WHERE (attesting_key_id = $1 OR attested_key_id = $1 OR scrub_key_id = $1) \
                       AND NOT (attesting_key_id = $1 AND attested_key_id = $1 \
                                AND dimension IS NOT DISTINCT FROM $2)",
                    &[&key_id, &crate::federation::key_plane::KEY_RECORD_DIMENSION],
                )
                .await
                .map_err(|e| {
                    crate::federation::Error::Backend(format!(
                        "remove_peer_record attestation count: {e}"
                    ))
                })?;
            let count: i64 = count_row.safe_get_with(0, crate::federation::Error::Backend)?;
            if count > 0 {
                return Err(crate::federation::Error::HardRemoveWithActiveAttestations {
                    key_id: key_id.to_owned(),
                    attestation_count: count as usize,
                });
            }
            pg_drop_key_record_rows(&tx, key_id).await?;
            // Cascade: DELETE federation_keys; ON DELETE CASCADE on
            // federation_peer_metadata.key_id picks up the sibling.
            tx.execute(
                "DELETE FROM cirislens.federation_keys WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "remove_peer_record federation_keys delete: {e}"
                ))
            })?;
        } else {
            // Soft-remove: bump removed_at + updated_at + recompute
            // persist_row_hash. We need to compute the new hash with
            // the new field values, which means fetching the current
            // row first (to populate the rest of the PeerMetadataRow
            // shape that the canonicalizer hashes).
            let row = tx
                .query_one(
                    "SELECT key_id, alias, trust, notes, policy_blob, \
                            transport_identity, inserted_at \
                     FROM cirislens.federation_peer_metadata WHERE key_id = $1",
                    &[&key_id],
                )
                .await
                .map_err(|e| {
                    crate::federation::Error::Backend(format!(
                        "remove_peer_record peer_metadata fetch: {e}"
                    ))
                })?;
            let now = crate::host::clock::now();
            let new_row = pg_row_to_peer_metadata_for_hash(&row, Some(now), now)?;
            let new_hash = crate::federation::types::compute_persist_row_hash(&new_row)?;
            tx.execute(
                "UPDATE cirislens.federation_peer_metadata SET \
                    removed_at = $2, updated_at = $2, persist_row_hash = $3 \
                 WHERE key_id = $1",
                &[&key_id, &now, &new_hash],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "remove_peer_record peer_metadata update: {e}"
                ))
            })?;
            // v38.0.0 (#721, the #707-class third face): the soft removal
            // changes the SERVED SET (cohort-scoped listing filters on
            // removed_at) while the sibling key row's serve position stood
            // still. Stamp mutated_at through the same allocator every
            // other mutation door uses, so the cursor planes re-serve.
            let mutated_at = self.next_key_serve_position(&tx).await?;
            tx.execute(
                "UPDATE cirislens.federation_keys SET mutated_at = $2 WHERE key_id = $1",
                &[&key_id, &mutated_at],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "remove_peer_record mutated_at stamp: {e}"
                ))
            })?;
        }

        // v38.0.0 (#721) — the removal is ANNOUNCED inside the same
        // transaction, both faces, exactly like the DSAR sibling: an
        // admin_action:peer_removal hard_case row carrying the attribution.
        // Planned here, after the removal's own refusals and before commit:
        // a refusal drops the transaction and nothing stands.
        let removal = crate::federation::attestation_admit::plan_hard_case_row(
            &removal_event,
            &attester?,
            crate::federation::attestation_admit::PlanInstants {
                fold_at: now,
                received_at: now,
            },
        )?;
        pg_store_hard_case(&tx, &removal).await.map_err(|e| {
            crate::federation::Error::Backend(format!("remove_peer_record announcement: {e}"))
        })?;

        tx.commit()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("commit tx: {e}")))?;
        Ok(())
    }

    // ─── v10.0.0 — fountain holdings/eviction surface (CIRISPersist#270) ──
    // Delegate to the inherent `Backend` methods of the SAME NAME via
    // fully-qualified syntax (a bare `self.<name>` would re-dispatch to
    // this trait method ⇒ infinite recursion), then map `store::Error`
    // onto `federation::Error::Backend`.

    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::federation::Error> {
        <Self as crate::store::Backend>::list_held_fountain_content(self, publisher_key_id)
            .await
            .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::federation::Error> {
        <Self as crate::store::Backend>::evict_fountain_content_to_tier(
            self,
            content_id,
            corpus_kind,
            tier,
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::federation::Error> {
        <Self as crate::store::Backend>::evict_fountain_content_hard_delete(
            self,
            content_id,
            corpus_kind,
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }
}

// ─── Peer-metadata update helpers (v3.1.0, CIRISPersist#117) ───────
//
// The four `update_peer_*` methods share the same shape: fetch the
// existing row, mutate one field, recompute persist_row_hash, write
// back inside a single transaction. Encapsulated as an enum + a
// shared helper so the SQL templates don't drift across the four
// methods.

/// Hydrate a `federation_peer_metadata` row into a
/// [`crate::federation::PeerMetadataRow`] for the canonical-bytes
/// hash. `removed_at_override` lets the soft-remove path stamp the
/// new `removed_at` value without re-fetching after UPDATE.
fn pg_row_to_peer_metadata_for_hash(
    row: &tokio_postgres::Row,
    removed_at_override: Option<chrono::DateTime<chrono::Utc>>,
    updated_at: chrono::DateTime<chrono::Utc>,
) -> Result<crate::federation::PeerMetadataRow, crate::federation::Error> {
    let key_id: String = row.safe_get_with("key_id", crate::federation::Error::Backend)?;
    let alias: Option<String> = row.safe_get_with("alias", crate::federation::Error::Backend)?;
    let trust_str: String = row.safe_get_with("trust", crate::federation::Error::Backend)?;
    let trust = crate::federation::TrustClass::from_wire_str(&trust_str).ok_or_else(|| {
        crate::federation::Error::Backend(format!(
            "federation_peer_metadata.trust has unrecognized value {trust_str:?} \
             (CHECK constraint bypass — direct SQL write?)"
        ))
    })?;
    let notes: Option<String> = row.safe_get_with("notes", crate::federation::Error::Backend)?;
    let policy_value: Option<serde_json::Value> =
        row.safe_get_with("policy_blob", crate::federation::Error::Backend)?;
    let policy_blob = policy_value.map(crate::federation::PeerPolicyBlob);
    let transport_identity: Option<String> =
        row.safe_get_with("transport_identity", crate::federation::Error::Backend)?;
    let inserted_at: chrono::DateTime<chrono::Utc> = row
        .safe_get_with("inserted_at", crate::federation::Error::Backend)
        .unwrap_or(updated_at);
    let removed_at = if removed_at_override.is_some() {
        removed_at_override
    } else {
        row.try_get::<_, Option<chrono::DateTime<chrono::Utc>>>("removed_at")
            .unwrap_or(None)
    };
    Ok(crate::federation::PeerMetadataRow {
        key_id,
        alias,
        trust,
        notes,
        policy_blob,
        transport_identity,
        removed_at,
        inserted_at,
        updated_at,
        persist_row_hash: String::new(),
    })
}

/// v9.1.0 (CIRISPersist#243, FSD §2.4) — decode a `federation_scope_blobs`
/// row (with the fixed-width `nonce` / `tag` BYTEA columns length-checked)
/// into a [`crate::federation::ScopeBlobSymbol`]. The row must expose
/// `symbol_index, nonce, ciphertext, tag, group_dek_epoch`.
fn scope_blob_symbol_from_pg_row(
    row: &tokio_postgres::Row,
) -> Result<crate::federation::ScopeBlobSymbol, crate::federation::BlobError> {
    let symbol_index_i32: i32 =
        row.safe_get_with("symbol_index", crate::federation::BlobError::Backend)?;
    let symbol_index = u16::try_from(symbol_index_i32).map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.symbol_index out of u16 range: {symbol_index_i32}"
        ))
    })?;
    let nonce_vec: Vec<u8> = row.safe_get_with("nonce", crate::federation::BlobError::Backend)?;
    let nonce: [u8; 24] = nonce_vec.as_slice().try_into().map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.nonce is {} bytes, expected 24",
            nonce_vec.len()
        ))
    })?;
    let ciphertext: Vec<u8> =
        row.safe_get_with("ciphertext", crate::federation::BlobError::Backend)?;
    let tag_vec: Vec<u8> = row.safe_get_with("tag", crate::federation::BlobError::Backend)?;
    let tag: [u8; 16] = tag_vec.as_slice().try_into().map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.tag is {} bytes, expected 16",
            tag_vec.len()
        ))
    })?;
    let epoch_i64: i64 =
        row.safe_get_with("group_dek_epoch", crate::federation::BlobError::Backend)?;
    Ok(crate::federation::ScopeBlobSymbol {
        symbol_index,
        nonce,
        ciphertext,
        tag,
        group_dek_epoch: epoch_i64.max(0) as u64,
    })
}

// ─── BlobStorage impl (v2.3, CIRISPersist#103) ─────────────────────
//
// Content-addressable byte storage. See `crate::federation::blobs` for
// the trait + types. Postgres uses BYTEA for the sha256 PK + the
// optional bytes_inline column; the holder attestation is emitted via
// the existing `cirislens.federation_attestations` write path inside
// the same transaction so a holder-attestation FK violation rolls back
// the blob row too (atomic put_blob semantic).

/// v45.0.0 (CIRISPersist#871, FSD §5) — what the placement gate asks: the
/// cohort this node holds a blob under, from the blob row the write NAMED.
impl crate::federation::renditions::HeldBlobScope for PostgresBackend {
    // v62.0.0 (T2-fix7) — this node's own claims are told apart by its node
    // key (the key its holding claims are signed by).
    fn own_holder_key_id(&self) -> Option<String> {
        crate::federation::FederationDirectory::node_key_id(self)
    }

    async fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::BlobStorage as _;
        self.blob_cohort_scope(sha256)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("held blob cohort_scope: {e}")))
    }

    async fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::holding_claim::ClaimScope>, crate::federation::Error>
    {
        crate::federation::holding_claim::content_claim_scope(self, sha256)
            .await
            .map_err(|e| match e {
                crate::federation::BlobError::InvalidArgument(m) => {
                    crate::federation::Error::InvalidArgument(m)
                }
                other => crate::federation::Error::Backend(format!("held claim scope: {other}")),
            })
    }
}

impl crate::federation::BlobStorage for PostgresBackend {
    fn inline_bytes_cap(&self) -> usize {
        self.inline_bytes_cap
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn perceptual_hash_matcher(&self) -> Option<crate::federation::SharedMatcher> {
        self.perceptual_hash_matcher
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    // v3.9.2 (CIRISPersist#153 Ask 5, CEG 0.7 §10.1.4) — store blob
    // bytes WITHOUT a holding claim (the sealing cascades' floor; they
    // announce through `emit_holding_claim` at the content's scope). Same
    // byte-validation as put_blob; no attestation, no admission gate (local
    // content is the operator's own data — #149 anti-rec).
    async fn blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT cohort_scope FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("blob_cohort_scope: {e}"))
            })?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(r.safe_get_with::<String, _, _, _>(
                "cohort_scope",
                crate::federation::BlobError::Backend,
            )?)),
        }
    }

    async fn blob_crypto_tier(
        &self,
        sha256: &[u8; 32],
    ) -> Result<
        Option<crate::federation::types::cohort_scope::CryptoTier>,
        crate::federation::BlobError,
    > {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT crypto_tier FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_crypto_tier: {e}")))?;
        match row {
            None => Ok(None),
            Some(r) => {
                let raw: String =
                    r.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
                crate::federation::types::cohort_scope::CryptoTier::parse_str(&raw)
                    .map(Some)
                    .ok_or_else(|| {
                        crate::federation::BlobError::Backend(format!(
                            "blob_crypto_tier: row carries unknown tier {raw:?}"
                        ))
                    })
            }
        }
    }

    async fn delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        PostgresBackend::delete_blob(self, sha256).await
    }

    async fn announce_held_blob(
        &self,
        sha256: &[u8; 32],
        author_key_id: &str,
        floor: crate::federation::StorageFloor,
    ) -> Result<(), crate::federation::BlobError> {
        // v62.0.0 (E8-fix2) — the sealed-floor announce (I27 / I28).
        crate::federation::blob_admit::announce_held_blob_planned(
            self,
            sha256,
            author_key_id,
            floor,
        )
        .await
    }

    // v4.14.0 (CIRISPersist#152) — at-rest self/family DEK cascade grants.

    // v62.0.3 — restored (v4.14.0, CIRISPersist#152): the at-rest grant row.
    async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        client
            .execute(
                "INSERT INTO cirislens.federation_blob_key_grants (\
                    at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope\
                 ) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (at_rest_sha256, recipient_key_id) DO NOTHING",
                &[
                    &sha_vec,
                    &recipient_key_id,
                    &wrap_algorithm,
                    &wrapped_dek,
                    &cohort_scope,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("put_at_rest_grant: {e}"))
            })?;
        Ok(())
    }

    async fn replace_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
        grant_row: Option<&str>,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        client
            .execute(
                "INSERT INTO cirislens.federation_blob_key_grants (\
                    at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, \
                    cohort_scope, grant_row\
                 ) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (at_rest_sha256, recipient_key_id) DO UPDATE SET \
                    wrap_algorithm = EXCLUDED.wrap_algorithm, \
                    wrapped_dek = EXCLUDED.wrapped_dek, \
                    cohort_scope = EXCLUDED.cohort_scope, \
                    grant_row = EXCLUDED.grant_row",
                &[
                    &sha_vec,
                    &recipient_key_id,
                    &wrap_algorithm,
                    &wrapped_dek,
                    &cohort_scope,
                    &grant_row,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("replace_at_rest_grant: {e}"))
            })?;
        Ok(())
    }

    async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let row = client
            .query_opt(
                "SELECT wrap_algorithm, wrapped_dek, grant_row \
                 FROM cirislens.federation_blob_key_grants \
                 WHERE at_rest_sha256 = $1 AND recipient_key_id = $2",
                &[&sha_vec, &recipient_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_at_rest_grant_row: {e}"))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                let wrap_algorithm: String =
                    r.safe_get_with("wrap_algorithm", crate::federation::BlobError::Backend)?;
                let wrapped_dek: String =
                    r.safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?;
                let grant_row: Option<String> =
                    r.safe_get_with("grant_row", crate::federation::BlobError::Backend)?;
                Ok(Some((wrap_algorithm, wrapped_dek, grant_row)))
            }
        }
    }

    async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let n = client
            .execute(
                "UPDATE cirislens.federation_blob_key_grants SET grant_row = $4 \
                 WHERE at_rest_sha256 = $1 AND recipient_key_id = $2 \
                   AND wrapped_dek = $3 AND grant_row IS NULL",
                &[&sha_vec, &recipient_key_id, &wrapped_dek, &grant_row],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("stamp_at_rest_grant: {e}"))
            })?;
        Ok(n > 0)
    }

    async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let row = client
            .query_opt(
                "SELECT wrap_algorithm, wrapped_dek FROM cirislens.federation_blob_key_grants \
                 WHERE at_rest_sha256 = $1 AND recipient_key_id = $2",
                &[&sha_vec, &recipient_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_at_rest_grant: {e}"))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                let wrap_algorithm: String =
                    r.safe_get_with("wrap_algorithm", crate::federation::BlobError::Backend)?;
                let wrapped_dek: String =
                    r.safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?;
                Ok(Some((wrap_algorithm, wrapped_dek)))
            }
        }
    }

    async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let rows = client
            .query(
                "SELECT recipient_key_id FROM cirislens.federation_blob_key_grants \
                 WHERE at_rest_sha256 = $1 AND recipient_key_id != $2 \
                 ORDER BY recipient_key_id",
                &[&sha_vec, &sentinel],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_at_rest_grant_recipients: {e}"))
            })?;
        rows.iter()
            .map(|r| r.safe_get_with("recipient_key_id", crate::federation::BlobError::Backend))
            .collect()
    }

    async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let epoch = epoch as i64;
        // Dirty: a grant exists AND (never emitted OR a grant is NEWER than the
        // stamped watermark — the snapshot's newest `created_at`, so equality
        // means "carried"; PR #850, round three).
        let row = client
            .query_opt(
                "SELECT EXISTS(SELECT 1 FROM cirislens.federation_community_dek_member_grants g \
                               WHERE g.community_key_id = d.community_key_id \
                                 AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch) \
                        AND (d.key_grant_emitted_at IS NULL \
                             OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM cirislens.federation_community_dek_member_grants g \
                                WHERE g.community_key_id = d.community_key_id \
                                  AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch)) \
                   FROM cirislens.federation_community_dek d \
                  WHERE d.community_key_id = $1 AND d.minter_key_id = $2 AND d.epoch = $3",
                &[&community_key_id, &minter_key_id, &epoch],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_key_grant_dirty: {e}"))
            })?;
        Ok(match row {
            Some(r) => r.safe_get_with(0, crate::federation::BlobError::Backend)?,
            None => false,
        })
    }

    async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let epoch = epoch as i64;
        let row = client
            .query_one(
                "SELECT MAX(created_at) FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3",
                &[&community_key_id, &minter_key_id, &epoch],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_key_grant_watermark: {e}"
                ))
            })?;
        row.safe_get_with(0, crate::federation::BlobError::Backend)
    }

    async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let epoch = epoch as i64;
        client
            .execute(
                "UPDATE cirislens.federation_community_dek SET key_grant_emitted_at = $4 \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                    AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < $4)",
                &[&community_key_id, &minter_key_id, &epoch, &watermark],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_mark_key_grant_emitted: {e}"
                ))
            })?;
        Ok(())
    }

    async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT d.community_key_id, d.epoch FROM cirislens.federation_community_dek d \
                  WHERE d.minter_key_id = $1 \
                    AND EXISTS(SELECT 1 FROM cirislens.federation_community_dek_member_grants g \
                                WHERE g.community_key_id = d.community_key_id \
                                  AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch) \
                    AND (d.key_grant_emitted_at IS NULL \
                         OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                             FROM cirislens.federation_community_dek_member_grants g \
                            WHERE g.community_key_id = d.community_key_id \
                              AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch)) \
                  ORDER BY d.community_key_id, d.epoch",
                &[&minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_list_key_grant_dirty: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| {
                let community: String =
                    r.safe_get_with(0, crate::federation::BlobError::Backend)?;
                let epoch: i64 = r.safe_get_with(1, crate::federation::BlobError::Backend)?;
                Ok((community, epoch as u64))
            })
            .collect()
    }

    async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let row = client
            .query_opt(
                "SELECT EXISTS(SELECT 1 FROM cirislens.federation_blob_key_grants g \
                               WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != $2) \
                        AND (b.key_grant_emitted_at IS NULL \
                             OR b.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM cirislens.federation_blob_key_grants g \
                                WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != $2)) \
                   FROM cirislens.federation_blobs b WHERE b.sha256 = $1",
                &[&sha_vec, &sentinel],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("blob_key_grant_dirty: {e}"))
            })?;
        Ok(match row {
            Some(r) => r.safe_get_with(0, crate::federation::BlobError::Backend)?,
            None => false,
        })
    }

    async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let row = client
            .query_one(
                "SELECT MAX(created_at) FROM cirislens.federation_blob_key_grants \
                  WHERE at_rest_sha256 = $1 AND recipient_key_id != $2",
                &[&sha_vec, &sentinel],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("blob_key_grant_watermark: {e}"))
            })?;
        row.safe_get_with(0, crate::federation::BlobError::Backend)
    }

    async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        client
            .execute(
                "UPDATE cirislens.federation_blobs SET key_grant_emitted_at = $2 \
                  WHERE sha256 = $1 AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < $2)",
                &[&sha_vec, &watermark],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_mark_key_grant_emitted: {e}")))?;
        Ok(())
    }

    async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let rows = client
            .query(
                "SELECT b.sha256 FROM cirislens.federation_blobs b \
                  WHERE b.author_key_id = $1 AND b.crypto_tier = 'invisible_encrypted' \
                    AND EXISTS(SELECT 1 FROM cirislens.federation_blob_key_grants g \
                                WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != $2) \
                    AND (b.key_grant_emitted_at IS NULL \
                         OR b.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                             FROM cirislens.federation_blob_key_grants g \
                            WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != $2)) \
                  ORDER BY b.sha256",
                &[&author_key_id, &sentinel],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("blob_list_key_grant_dirty: {e}"))
            })?;
        // A row that cannot be decoded is an error, never a silently shorter
        // dirty list — the sweep would report success and the blob's set
        // would never be carried (PR #852 review).
        rows.iter()
            .map(|r| {
                let v =
                    r.safe_get_with::<Vec<u8>, _, _, _>(0, crate::federation::BlobError::Backend)?;
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    crate::federation::BlobError::Backend(format!(
                        "blob_list_key_grant_dirty: sha256 is {} bytes, not 32",
                        v.len()
                    ))
                })
            })
            .collect()
    }

    async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        client
            .execute(
                "INSERT INTO cirislens.federation_key_grant_pending \
                    (at_rest_sha256, cohort_scope, attestation_id, signer_key_id) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (at_rest_sha256, cohort_scope, attestation_id) DO NOTHING",
                &[&sha_vec, &cohort_scope, &attestation_id, &signer_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("key_grant_pending_put: {e}"))
            })?;
        Ok(())
    }

    async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let rows = client
            .query(
                "SELECT attestation_id, signer_key_id FROM cirislens.federation_key_grant_pending \
                  WHERE at_rest_sha256 = $1 AND cohort_scope = $2 \
                  ORDER BY created_at, attestation_id",
                &[&sha_vec, &cohort_scope],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("key_grant_pending_list: {e}"))
            })?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        client
            .execute(
                "DELETE FROM cirislens.federation_key_grant_pending \
                  WHERE at_rest_sha256 = $1 AND cohort_scope = $2 AND attestation_id = $3",
                &[&sha_vec, &cohort_scope, &attestation_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("key_grant_pending_delete: {e}"))
            })?;
        Ok(())
    }

    async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let rows = client
            .query(
                "SELECT recipient_key_id, wrap_algorithm, wrapped_dek \
                   FROM cirislens.federation_blob_key_grants \
                  WHERE at_rest_sha256 = $1 AND recipient_key_id != $2 \
                  ORDER BY recipient_key_id",
                &[&sha_vec, &sentinel],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_at_rest_grants: {e}"))
            })?;
        rows.iter()
            .map(|r| {
                Ok(crate::federation::GrantWrap {
                    recipient_key_id: r
                        .safe_get_with("recipient_key_id", crate::federation::BlobError::Backend)?,
                    wrap_algorithm: r
                        .safe_get_with("wrap_algorithm", crate::federation::BlobError::Backend)?,
                    wrapped_dek: r
                        .safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?,
                })
            })
            .collect()
    }

    // ── v9.0.0 G5 (CC 4.4.3.2.1 / 4.4.3.2.2) community DEK cascade ──
    // #848 (BLOB_REPLICATION.md §11, §16) — every floor here is keyed on the
    // MINTER: an epoch belongs to the occurrence whose cascade minted it, so
    // `(community, epoch)` names nothing without `minter_key_id`.
    async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT epoch FROM cirislens.federation_community_dek_epoch \
                 WHERE community_key_id = $1 AND minter_key_id = $2",
                &[&community_key_id, &minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_current_epoch: {e}"))
            })?;
        match row {
            None => Ok(0),
            Some(r) => {
                let epoch: i64 = r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
                Ok(epoch.max(0) as u64)
            }
        }
    }

    async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("bump tx: {e}")))?;
        lock_community_tx(&tx, community_key_id).await?;
        // Upsert: epoch 0 → first bump yields 1; subsequent bumps +1. The
        // RETURNING gives the post-bump epoch atomically.
        let row = tx
            .query_one(
                "INSERT INTO cirislens.federation_community_dek_epoch \
                    (community_key_id, minter_key_id, epoch, rotated_at) \
                 VALUES ($1, $2, 1, NOW()) \
                 ON CONFLICT (community_key_id, minter_key_id) DO UPDATE SET \
                    epoch = cirislens.federation_community_dek_epoch.epoch + 1, \
                    rotated_at = NOW() \
                 RETURNING epoch",
                &[&community_key_id, &minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_bump_epoch: {e}"))
            })?;
        let epoch: i64 = row.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("bump commit: {e}")))?;
        Ok(epoch.max(0) as u64)
    }

    async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let alg = crate::federation::at_rest_cascade::WRAP_ALGORITHM_CONTENT_MASTER;
        // #848 (§15) — `minted_at` stamped here, by the writer's clock.
        let minted_at = crate::host::clock::now();
        client
            .execute(
                "INSERT INTO cirislens.federation_community_dek (\
                    community_key_id, minter_key_id, epoch, wrap_algorithm, wrapped_dek, minted_at\
                 ) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (community_key_id, minter_key_id, epoch) DO NOTHING",
                &[
                    &community_key_id,
                    &minter_key_id,
                    &ep,
                    &alg,
                    &wrapped_dek,
                    &minted_at,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_put_self_retention: {e}"
                ))
            })?;
        Ok(())
    }

    async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let row = client
            .query_opt(
                "SELECT wrapped_dek FROM cirislens.federation_community_dek \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_get_self_retention: {e}"
                ))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                // NULL ⇔ destroyed (V139's CHECK): the key material is gone.
                let wrapped: Option<String> =
                    r.safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?;
                Ok(wrapped)
            }
        }
    }

    async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let row = client
            .query_opt(
                "SELECT minted_at FROM cirislens.federation_community_dek \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_minted_at: {e}"))
            })?;
        row.map(|r| {
            r.safe_get_with::<chrono::DateTime<chrono::Utc>, _, _, _>(
                "minted_at",
                crate::federation::BlobError::Backend,
            )
        })
        .transpose()
    }

    async fn community_dek_put_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let inserted = client
            .execute(
                "INSERT INTO cirislens.federation_community_dek_member_grants (\
                    community_key_id, minter_key_id, epoch, member_key_id, wrap_algorithm, wrapped_dek\
                 ) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (community_key_id, minter_key_id, epoch, member_key_id) DO NOTHING",
                &[
                    &community_key_id,
                    &minter_key_id,
                    &ep,
                    &member_key_id,
                    &wrap_algorithm,
                    &wrapped_dek,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_put_member_grant: {e}"
                ))
            })?;
        Ok(inserted > 0)
    }

    async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        // #848 (§13) — ONE transaction, a UNION: `DO NOTHING` per row, so
        // nothing already admitted is touched and a re-applied set writes
        // zero rows.
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("grants tx: {e}")))?;
        let mut inserted = 0usize;
        for w in wraps {
            inserted += tx
                .execute(
                    "INSERT INTO cirislens.federation_community_dek_member_grants (\
                        community_key_id, minter_key_id, epoch, member_key_id, wrap_algorithm, wrapped_dek\
                     ) VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (community_key_id, minter_key_id, epoch, member_key_id) DO NOTHING",
                    &[
                        &community_key_id,
                        &minter_key_id,
                        &ep,
                        &w.recipient_key_id,
                        &w.wrap_algorithm,
                        &w.wrapped_dek,
                    ],
                )
                .await
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!(
                        "community_dek_put_member_grants: {e}"
                    ))
                })? as usize;
        }
        tx.commit()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("grants commit: {e}")))?;
        Ok(inserted)
    }

    async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let rows = client
            .query(
                "SELECT member_key_id FROM cirislens.federation_community_dek_member_grants \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                 ORDER BY member_key_id",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_member_grant_recipients: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| r.safe_get_with("member_key_id", crate::federation::BlobError::Backend))
            .collect()
    }

    // ── v53.0.0 (CIRISPersist#969) — the stream-epoch DEK (V168) ─────────

    async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let be = |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("stream_key_state: {e}"))
        };
        let latest = client
            .query_opt(
                &format!(
                    "{PG_STREAM_DEK_SELECT} WHERE d.stream_id = $1 ORDER BY d.epoch DESC LIMIT 1"
                ),
                &[&stream_id],
            )
            .await
            .map_err(be)?
            .map(|r| pg_stream_dek_row(&r))
            .transpose()?;
        let has_chunks: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM cirislens.federation_stream_chunks \
                                WHERE stream_id = $1) AS b",
                &[&stream_id],
            )
            .await
            .map_err(be)?
            .safe_get_with("b", crate::federation::BlobError::Backend)?;
        let owner_key_id: Option<String> = match client
            .query_opt(
                "SELECT owner_key_id FROM cirislens.federation_streams WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(be)?
        {
            Some(r) => r.safe_get_with("owner_key_id", crate::federation::BlobError::Backend)?,
            None => None,
        };
        Ok(crate::federation::StreamKeyState {
            latest,
            has_chunks,
            owner_key_id,
        })
    }

    async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        client
            .query(
                &format!("{PG_STREAM_DEK_SELECT} WHERE d.stream_id = $1 ORDER BY d.epoch"),
                &[&stream_id],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_list: {e}")))?
            .iter()
            .map(pg_stream_dek_row)
            .collect()
    }

    async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        crate::federation::blob_admit::stream_dek_insert_planned(self, record).await
    }

    async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        // v60.0.0 (CIRISPersist#934 step 4) — the selection is shared; the
        // executor runs it inside its delete transaction.
        let n = crate::federation::sweep_plan::evict_room_chunks_planned(
            self,
            community_key_id,
            minter_key_id,
            max_room_epoch,
            now,
        )
        .await?;
        Ok(n)
    }

    async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        client
            .execute(
                "UPDATE cirislens.federation_stream_deks SET closed_at = NOW() \
                  WHERE stream_id = $1 AND epoch = $2 AND closed_at IS NULL",
                &[&stream_id, &ep],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_close: {e}")))?;
        Ok(())
    }

    async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        crate::federation::blob_admit::stream_dek_put_grants_planned(
            self,
            stream_id,
            epoch,
            sealer_key_id,
            cohort_scope,
            wraps,
        )
        .await
    }

    async fn stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        client
            .query(
                "SELECT recipient_key_id, wrap_algorithm, wrapped_dek \
                   FROM cirislens.federation_stream_dek_grants \
                  WHERE stream_id = $1 AND epoch = $2 AND sealer_key_id = $3 \
                  ORDER BY recipient_key_id",
                &[&stream_id, &ep, &sealer_key_id],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_grants: {e}")))?
            .iter()
            .map(|r| {
                Ok(crate::federation::GrantWrap {
                    recipient_key_id: r
                        .safe_get_with("recipient_key_id", crate::federation::BlobError::Backend)?,
                    wrap_algorithm: r
                        .safe_get_with("wrap_algorithm", crate::federation::BlobError::Backend)?,
                    wrapped_dek: r
                        .safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?,
                })
            })
            .collect()
    }

    async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        client
            .query(
                "SELECT sealer_key_id, recipient_key_id, wrap_algorithm, wrapped_dek \
                   FROM cirislens.federation_stream_dek_grants \
                  WHERE stream_id = $1 AND epoch = $2 AND recipient_key_id = $3 \
                  ORDER BY sealer_key_id",
                &[&stream_id, &ep, &recipient_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "stream_dek_grants_for_recipient: {e}"
                ))
            })?
            .iter()
            .map(|r| {
                Ok((
                    r.safe_get_with("sealer_key_id", crate::federation::BlobError::Backend)?,
                    crate::federation::GrantWrap {
                        recipient_key_id: r.safe_get_with(
                            "recipient_key_id",
                            crate::federation::BlobError::Backend,
                        )?,
                        wrap_algorithm: r.safe_get_with(
                            "wrap_algorithm",
                            crate::federation::BlobError::Backend,
                        )?,
                        wrapped_dek: r
                            .safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?,
                    },
                ))
            })
            .collect()
    }

    async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let row = client
            .query_one(
                "SELECT MAX(g.created_at) FROM cirislens.federation_stream_dek_grants g \
                   JOIN cirislens.federation_stream_deks d \
                     ON d.stream_id = g.stream_id AND d.epoch = g.epoch \
                    AND d.owner_key_id = g.sealer_key_id \
                  WHERE g.stream_id = $1 AND g.epoch = $2",
                &[&stream_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "stream_dek_key_grant_watermark: {e}"
                ))
            })?;
        row.safe_get_with(0, crate::federation::BlobError::Backend)
    }

    async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        client
            .execute(
                "UPDATE cirislens.federation_stream_deks SET key_grant_emitted_at = $3 \
                  WHERE stream_id = $1 AND epoch = $2 \
                    AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < $3)",
                &[&stream_id, &ep, &watermark],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "stream_dek_mark_key_grant_emitted: {e}"
                ))
            })?;
        Ok(())
    }

    async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        client
            .query(
                &format!(
                    "{PG_STREAM_DEK_SELECT} \
                      WHERE d.owner_key_id = $1 \
                        AND EXISTS(SELECT 1 FROM cirislens.federation_stream_dek_grants g \
                                    WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                      AND g.sealer_key_id = d.owner_key_id) \
                        AND (d.key_grant_emitted_at IS NULL \
                             OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM cirislens.federation_stream_dek_grants g \
                                WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                  AND g.sealer_key_id = d.owner_key_id)) \
                      ORDER BY d.stream_id, d.epoch"
                ),
                &[&owner_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "stream_dek_list_key_grant_dirty: {e}"
                ))
            })?
            .iter()
            .map(pg_stream_dek_row)
            .collect()
    }

    async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        if recipients.is_empty() {
            return Ok(Vec::new());
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        // #984 (row 1) — the GROUP bounds the set: a recipient in two
        // families holds both families' epochs.
        client
            .query(
                &format!(
                    "{PG_STREAM_DEK_SELECT} \
                      WHERE d.cohort_scope = $1 AND d.group_key_id = $2 \
                        AND EXISTS(SELECT 1 FROM cirislens.federation_stream_dek_grants g \
                                    WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                      AND g.sealer_key_id = d.owner_key_id \
                                      AND g.recipient_key_id = ANY($3)) \
                      ORDER BY d.stream_id, d.epoch"
                ),
                &[&cohort_scope, &group_key_id, &recipients],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "stream_dek_list_for_recipients: {e}"
                ))
            })?
            .iter()
            .map(pg_stream_dek_row)
            .collect()
    }

    async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let rows = client
            .query(
                "SELECT member_key_id, wrap_algorithm, wrapped_dek \
                   FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                  ORDER BY member_key_id",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_member_grants_for_epoch: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| {
                Ok(crate::federation::GrantWrap {
                    recipient_key_id: r
                        .safe_get_with("member_key_id", crate::federation::BlobError::Backend)?,
                    wrap_algorithm: r
                        .safe_get_with("wrap_algorithm", crate::federation::BlobError::Backend)?,
                    wrapped_dek: r
                        .safe_get_with("wrapped_dek", crate::federation::BlobError::Backend)?,
                })
            })
            .collect()
    }

    async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let row = client
            .query_opt(
                "SELECT 1 FROM cirislens.federation_community_dek_member_grants \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                   AND member_key_id = $4",
                &[&community_key_id, &minter_key_id, &ep, &member_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_has_member_grant: {e}"
                ))
            })?;
        Ok(row.is_some())
    }

    async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = epoch as i64;
        let row = client
            .query_opt(
                "SELECT wrap_algorithm, wrapped_dek \
                   FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                    AND member_key_id = $4",
                &[&community_key_id, &minter_key_id, &ep, &member_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_member_grant_wrap: {e}"
                ))
            })?;
        row.map(|r| {
            Ok((
                r.safe_get_with::<String, _, _, _>(
                    "wrap_algorithm",
                    crate::federation::BlobError::Backend,
                )?,
                r.safe_get_with::<String, _, _, _>(
                    "wrapped_dek",
                    crate::federation::BlobError::Backend,
                )?,
            ))
        })
        .transpose()
    }

    async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("bind tx: {e}")))?;
        lock_community_tx(&tx, community_key_id).await?;
        // v43.0.0 (§11.4) — conditional on current + `enabled`, in the
        // statement, under the community lock (I27). #848 — against the
        // MINTER's own pointer and key state.
        let n = tx
            .execute(
                "INSERT INTO cirislens.federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 SELECT $1, $2, $3, $4 \
                  WHERE EXISTS (SELECT 1 FROM cirislens.federation_community_dek \
                                 WHERE community_key_id = $2 AND minter_key_id = $3 AND epoch = $4 \
                                   AND key_state = 'enabled') \
                   AND $4 = COALESCE((SELECT epoch FROM cirislens.federation_community_dek_epoch \
                                       WHERE community_key_id = $2 AND minter_key_id = $3), 0) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                &[&sha_vec, &community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("bind_blob_epoch: {e}")))?;
        if n == 0 {
            let row = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM cirislens.federation_community_blob_epoch \
                                    WHERE at_rest_sha256 = $1) AS e",
                    &[&sha_vec],
                )
                .await
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("bind_blob_epoch check: {e}"))
                })?;
            let already: bool =
                row.safe_get_with::<bool, _, _, _>("e", crate::federation::BlobError::Backend)?;
            if !already {
                let _ = tx.rollback().await;
                return Err(crate::federation::BlobError::EpochNotCurrent {
                    community_key_id: community_key_id.to_owned(),
                    epoch,
                });
            }
        }
        tx.commit()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("bind commit: {e}")))?;
        Ok(())
    }

    async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let row = client
            .query_opt(
                "SELECT key_state FROM cirislens.federation_community_dek \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_key_state: {e}"))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                let raw: String = r.safe_get_with::<String, _, _, _>(
                    "key_state",
                    crate::federation::BlobError::Backend,
                )?;
                crate::federation::DekKeyState::parse_str(&raw).map(Some)
            }
        }
    }

    async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::DekKeyState;
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let destroying = state == DekKeyState::Destroyed;
        let enabling = state == DekKeyState::Enabled;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("set_key_state tx: {e}")))?;
        lock_community_tx(&tx, community_key_id).await?;
        // v43.0.0 (§11.4) — see the SQLite twin: destroy is one conditional
        // statement that also deletes the key; bind's EXISTS(enabled) is the
        // other half of the exclusion. #848 — on the MINTER's epoch.
        let n = if destroying {
            tx.execute(
                "UPDATE cirislens.federation_community_dek \
                    SET key_state = 'destroyed', wrapped_dek = NULL \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                    AND key_state <> 'destroyed' \
                    AND epoch <> COALESCE((SELECT epoch FROM cirislens.federation_community_dek_epoch \
                                            WHERE community_key_id = $1 AND minter_key_id = $2), 0) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM cirislens.federation_community_blob_epoch \
                         WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                           AND evicted_at IS NULL)",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
        } else {
            let token = state.as_str();
            tx.execute(
                "UPDATE cirislens.federation_community_dek SET key_state = $4 \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                    AND key_state <> 'destroyed' \
                    AND ($5 OR epoch <> COALESCE((SELECT epoch FROM cirislens.federation_community_dek_epoch \
                                                   WHERE community_key_id = $1 AND minter_key_id = $2), 0))",
                &[&community_key_id, &minter_key_id, &ep, &token, &enabling],
            )
            .await
        }
        .map_err(|e| crate::federation::BlobError::Backend(format!("set_key_state: {e}")))?;
        if n == 0 {
            let _ = tx.rollback().await;
            let current_epoch = self
                .community_dek_current_epoch(community_key_id, minter_key_id)
                .await?;
            return match self
                .community_dek_key_state(community_key_id, minter_key_id, epoch)
                .await?
            {
                None => Err(crate::federation::BlobError::InvalidArgument(format!(
                    "no community DEK at ({community_key_id:?}, minter {minter_key_id:?}, epoch {epoch})"
                ))),
                Some(DekKeyState::Destroyed) => {
                    Err(crate::federation::BlobError::InvalidArgument(format!(
                        "community {community_key_id:?} epoch {epoch} is destroyed; the key \
                         material is gone and no state transition brings it back"
                    )))
                }
                Some(_) if !enabling && epoch == current_epoch => {
                    Err(crate::federation::BlobError::InvalidArgument(format!(
                        "refusing to move community {community_key_id:?} epoch {epoch} to \
                         {state:?}: it is the CURRENT epoch — rotate first \
                         (BLOB_ENCRYPTION_AT_REST.md §11.4)"
                    )))
                }
                Some(_) if destroying => {
                    let n = self
                        .community_dek_epoch_object_count(community_key_id, minter_key_id, epoch)
                        .await?;
                    Err(crate::federation::BlobError::InvalidArgument(format!(
                        "refusing to destroy community {community_key_id:?} epoch {epoch}: {n} \
                         object(s) on this node are still sealed under it. Destroying the DEK \
                         would ORPHAN them, not erase them — re-seal or evict first \
                         (BLOB_ENCRYPTION_AT_REST.md §11.4)"
                    )))
                }
                Some(_) => Ok(()),
            };
        }
        if destroying {
            // #848 (I67) — the ONE production DELETE on the grant table: the
            // epoch-destroy path. Nothing else un-grants.
            tx.execute(
                "DELETE FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("destroy: delete grants: {e}"))
            })?;
        }
        tx.commit().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("set_key_state commit: {e}"))
        })
    }

    async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        // Served by V145's federation_community_blob_epoch_by_community_epoch.
        // #833 (I31) — a binding the sweep kept as an eviction record is not
        // an object; only live bindings hold the count above zero.
        let row = client
            .query_one(
                "SELECT COUNT(*)::bigint AS n FROM cirislens.federation_community_blob_epoch \
                 WHERE community_key_id = $1 AND minter_key_id = $2 AND epoch = $3 \
                   AND evicted_at IS NULL",
                &[&community_key_id, &minter_key_id, &ep],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_epoch_object_count: {e}"
                ))
            })?;
        let n: i64 =
            row.safe_get_with::<i64, _, _, _>("n", crate::federation::BlobError::Backend)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT retain_past_epochs FROM cirislens.federation_community_dek_epoch \
                 WHERE community_key_id = $1 AND minter_key_id = $2",
                &[&community_key_id, &minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_retain_past_epochs: {e}"
                ))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                let n: Option<i32> = r.safe_get_with::<Option<i32>, _, _, _>(
                    "retain_past_epochs",
                    crate::federation::BlobError::Backend,
                )?;
                Ok(n.and_then(|v| u64::try_from(v).ok()))
            }
        }
    }

    async fn community_dek_communities(&self) -> Result<Vec<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                // v52.0.1 (#967) — the key state too: a room that never
                // rotated has DEK rows but no pointer row.
                "SELECT community_key_id FROM cirislens.federation_community_dek \
                 UNION SELECT community_key_id FROM cirislens.federation_community_dek_epoch \
                 ORDER BY community_key_id",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_communities: {e}"))
            })?;
        rows.iter()
            .map(|r| {
                r.safe_get_with::<String, _, _, _>(
                    "community_key_id",
                    crate::federation::BlobError::Backend,
                )
            })
            .collect()
    }

    async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let v: Option<i32> = retain.and_then(|n| i32::try_from(n).ok());
        client
            .execute(
                "INSERT INTO cirislens.federation_community_dek_epoch \
                    (community_key_id, minter_key_id, epoch, retain_past_epochs) \
                 VALUES ($1, $2, 0, $3) \
                 ON CONFLICT (community_key_id, minter_key_id) \
                 DO UPDATE SET retain_past_epochs = EXCLUDED.retain_past_epochs",
                &[&community_key_id, &minter_key_id, &v],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_set_retain_past_epochs: {e}"
                ))
            })?;
        Ok(())
    }

    async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT epoch, key_state FROM cirislens.federation_community_dek \
                 WHERE community_key_id = $1 AND minter_key_id = $2 ORDER BY epoch ASC",
                &[&community_key_id, &minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_epochs: {e}"))
            })?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let epoch: i64 =
                r.safe_get_with::<i64, _, _, _>("epoch", crate::federation::BlobError::Backend)?;
            let raw: String = r.safe_get_with::<String, _, _, _>(
                "key_state",
                crate::federation::BlobError::Backend,
            )?;
            out.push((
                u64::try_from(epoch).unwrap_or(0),
                crate::federation::DekKeyState::parse_str(&raw)?,
            ));
        }
        Ok(out)
    }

    async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let row = client
            .query_opt(
                "SELECT community_key_id, minter_key_id, epoch, evicted_at \
                   FROM cirislens.federation_community_blob_epoch \
                  WHERE at_rest_sha256 = $1",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_blob_binding: {e}"))
            })?;
        let Some(r) = row else {
            return Ok(None);
        };
        let community_key_id: String =
            r.safe_get_with("community_key_id", crate::federation::BlobError::Backend)?;
        let minter_key_id: String =
            r.safe_get_with("minter_key_id", crate::federation::BlobError::Backend)?;
        let epoch: i64 = r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
        let evicted_at = r.safe_get_with::<Option<chrono::DateTime<chrono::Utc>>, _, _, _>(
            "evicted_at",
            crate::federation::BlobError::Backend,
        )?;
        Ok(Some(crate::federation::BlobEpochBinding {
            community_key_id,
            minter_key_id,
            epoch: u64::try_from(epoch).unwrap_or(0),
            evicted_at,
        }))
    }

    /// v46.3.0 (#884, FSD/SELF_COLLECTIVE_TRANSFER.md §3 R4) — the sqlite
    /// twin: the community binding's minter, else the content-axis key-grant
    /// row's attester (v55.0.0, #989).
    async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        if let Some((_c, minter, _e)) = self.community_dek_blob_epoch(at_rest_sha256).await? {
            return Ok(Some(minter));
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let hex = hex::encode(at_rest_sha256);
        // v55.0.0 (#989) — the content-axis key-grant ROW's sealer; a
        // retired SET is not read.
        let ty = crate::federation::key_grant::KEY_GRANT_CONTENT_DIMENSION;
        let row = client
            .query_opt(
                "SELECT attesting_key_id FROM cirislens.federation_attestations \
                  WHERE attestation_type = 'scores' AND dimension = $1 \
                    AND attestation_envelope::jsonb->>'at_rest_sha256' = $2 \
                  ORDER BY asserted_at ASC LIMIT 1",
                &[&ty, &hex],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("minter_of_blob: {e}")))?;
        row.map(|r| r.safe_get_with("attesting_key_id", crate::federation::BlobError::Backend))
            .transpose()
    }

    /// v46.0.0 (#876, FSD/EPOCH_MINTER.md §2) — the sqlite twin: the
    /// minters of every admitted set that granted `viewer_key_id` a wrap at
    /// `(community, epoch)`, DISTINCT and ordered.
    async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let e = i64::try_from(epoch).map_err(|_| {
            crate::federation::BlobError::InvalidArgument("epoch exceeds i64".into())
        })?;
        let rows = client
            .query(
                "SELECT DISTINCT minter_key_id \
                   FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND epoch = $2 AND member_key_id = $3 \
                  ORDER BY minter_key_id ASC",
                &[&community_key_id, &e, &viewer_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_minters_granting: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| r.safe_get_with("minter_key_id", crate::federation::BlobError::Backend))
            .collect()
    }

    /// v50.0.0 (#916, FSD/SECOND_DEVICE.md §3) — the postgres twin: what a
    /// member holds, DISTINCT `(minter, epoch)` ordered.
    async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        if member_key_ids.is_empty() {
            return Ok(Vec::new());
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT DISTINCT minter_key_id, epoch \
                   FROM cirislens.federation_community_dek_member_grants \
                  WHERE community_key_id = $1 AND member_key_id = ANY($2) \
                  ORDER BY minter_key_id ASC, epoch ASC",
                &[&community_key_id, &member_key_ids],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_member_grant_epochs: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| {
                let minter: String =
                    r.safe_get_with("minter_key_id", crate::federation::BlobError::Backend)?;
                let epoch: i64 = r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
                Ok((minter, epoch.max(0) as u64))
            })
            .collect()
    }

    /// v46.0.0 (#876, FSD/EPOCH_MINTER.md §3) — the postgres twin of the
    /// repair: rebind only the STRANDED rows (recorded minter holds neither
    /// DEK state nor a grant at this community and epoch).
    ///
    /// #1271 — and only onto a minter that acts for the row's
    /// author: the one body both backends run.
    async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        crate::federation::epoch_minter::rebind_stranded_for_authors(
            self,
            community_key_id,
            minter_key_id,
            epoch,
        )
        .await
    }

    /// #1271 — the postgres twin: the stranded rows at
    /// `(community, epoch)` with their authors, the v46 predicate as a SELECT.
    async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let e = i64::try_from(epoch).map_err(|_| {
            crate::federation::BlobError::InvalidArgument("epoch exceeds i64".into())
        })?;
        let rows = client
            .query(
                "SELECT be.at_rest_sha256, be.minter_key_id, b.author_key_id \
                   FROM cirislens.federation_community_blob_epoch be \
                   LEFT JOIN cirislens.federation_blobs b ON b.sha256 = be.at_rest_sha256 \
                  WHERE be.community_key_id = $1 AND be.epoch = $2 \
                    AND NOT EXISTS (SELECT 1 FROM cirislens.federation_community_dek d \
                                     WHERE d.community_key_id = be.community_key_id \
                                       AND d.minter_key_id = be.minter_key_id \
                                       AND d.epoch = be.epoch) \
                    AND NOT EXISTS (SELECT 1 FROM cirislens.federation_community_dek_member_grants g \
                                     WHERE g.community_key_id = be.community_key_id \
                                       AND g.minter_key_id = be.minter_key_id \
                                       AND g.epoch = be.epoch) \
                  ORDER BY be.at_rest_sha256 ASC",
                &[&community_key_id, &e],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_stranded_blob_epochs: {e}"))
            })?;
        rows.iter()
            .map(|r| {
                let sha: Vec<u8> =
                    r.safe_get_with("at_rest_sha256", crate::federation::BlobError::Backend)?;
                let sha: [u8; 32] = sha.as_slice().try_into().map_err(|_| {
                    crate::federation::BlobError::Backend(format!(
                        "list_stranded_blob_epochs: at_rest_sha256 is {} bytes, not 32",
                        sha.len()
                    ))
                })?;
                let minter: String =
                    r.safe_get_with("minter_key_id", crate::federation::BlobError::Backend)?;
                let author: Option<String> =
                    r.safe_get_with("author_key_id", crate::federation::BlobError::Backend)?;
                Ok((sha, minter, author))
            })
            .collect()
    }

    /// #1271 — the postgres twin: re-point one binding,
    /// compare-and-set on the recorded minter.
    async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha = at_rest_sha256.as_slice();
        let n = client
            .execute(
                "UPDATE cirislens.federation_community_blob_epoch \
                    SET minter_key_id = $3 \
                  WHERE at_rest_sha256 = $1 AND minter_key_id = $2",
                &[&sha, &expected_minter_key_id, &new_minter_key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("rebind_blob_epoch_minter_cas: {e}"))
            })?;
        Ok(n == 1)
    }

    async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = at_rest_sha256.to_vec();
        let row = client
            .query_opt(
                "SELECT community_key_id, minter_key_id, epoch \
                   FROM cirislens.federation_community_blob_epoch \
                  WHERE at_rest_sha256 = $1",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_blob_epoch: {e}"))
            })?;
        match row {
            None => Ok(None),
            Some(r) => {
                let community: String =
                    r.safe_get_with("community_key_id", crate::federation::BlobError::Backend)?;
                let minter: String =
                    r.safe_get_with("minter_key_id", crate::federation::BlobError::Backend)?;
                let epoch: i64 = r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
                Ok(Some((community, minter, epoch.max(0) as u64)))
            }
        }
    }

    // ── v9.1.0 (CC 1.13.3 / FSD §2.4, CIRISPersist#243) scope-blob store ──

    async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let record_id_vec = record_id.to_vec();
        let symbol_index_i32 = symbol_index as i32;
        let nonce_vec = nonce.to_vec();
        let tag_vec = tag.to_vec();
        let epoch_i64 = i64::try_from(group_dek_ref.epoch).map_err(|_| {
            crate::federation::BlobError::InvalidArgument(
                "group_dek_epoch exceeds i64 — federation_scope_blobs.group_dek_epoch is BIGINT"
                    .into(),
            )
        })?;
        // First-write-wins on (record_id, symbol_index): a re-put of the
        // same symbol is a no-op so the LRU clock is not reset by a
        // redundant write (only genuine reads bump last_accessed_at).
        client
            .execute(
                "INSERT INTO cirislens.federation_scope_blobs (\
                    record_id, symbol_index, nonce, ciphertext, tag, group_dek_epoch\
                 ) VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (record_id, symbol_index) DO NOTHING",
                &[
                    &record_id_vec,
                    &symbol_index_i32,
                    &nonce_vec,
                    &ciphertext,
                    &tag_vec,
                    &epoch_i64,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("put_scope_blob insert: {e}"))
            })?;
        Ok(())
    }

    async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let record_id_vec = record_id.to_vec();
        let symbol_index_i32 = symbol_index as i32;
        // Single UPDATE … RETURNING bumps the LRU clock AND fetches the row
        // in one round-trip (the federation_blobs get_blob discipline).
        let row_opt = client
            .query_opt(
                "UPDATE cirislens.federation_scope_blobs \
                    SET last_accessed_at = NOW() \
                  WHERE record_id = $1 AND symbol_index = $2 \
                  RETURNING symbol_index, nonce, ciphertext, tag, group_dek_epoch",
                &[&record_id_vec, &symbol_index_i32],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_scope_blob update+select: {e}"))
            })?;
        match row_opt {
            None => Ok(None),
            Some(row) => Ok(Some(scope_blob_symbol_from_pg_row(&row)?)),
        }
    }

    async fn list_scope_blob_symbols(
        &self,
        record_id: [u8; 32],
    ) -> Result<Vec<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let record_id_vec = record_id.to_vec();
        // UPDATE … RETURNING ordered by symbol_index: bump every symbol's
        // LRU clock (RaptorQ reassembly reads the whole record at once) and
        // return them in one round-trip.
        let rows = client
            .query(
                "UPDATE cirislens.federation_scope_blobs \
                    SET last_accessed_at = NOW() \
                  WHERE record_id = $1 \
                  RETURNING symbol_index, nonce, ciphertext, tag, group_dek_epoch",
                &[&record_id_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "list_scope_blob_symbols update+select: {e}"
                ))
            })?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(scope_blob_symbol_from_pg_row(row)?);
        }
        out.sort_by_key(|s| s.symbol_index);
        Ok(out)
    }

    async fn evict_scope_blobs(
        &self,
        max_symbols: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let max_i64 = i64::try_from(max_symbols).unwrap_or(i64::MAX);
        // Delete the coldest (oldest last_accessed_at) symbols beyond the
        // capacity bound. Pure LRU + capacity — NO trust-weighting, NO decay
        // scoring (#243 §1). The single-statement DELETE … WHERE ctid IN
        // (ordered subselect with OFFSET) keeps the newest `max_symbols`
        // rows and removes the rest in one round-trip.
        let deleted = client
            .execute(
                "DELETE FROM cirislens.federation_scope_blobs \
                  WHERE ctid IN ( \
                    SELECT ctid FROM cirislens.federation_scope_blobs \
                     ORDER BY last_accessed_at DESC, admitted_at DESC \
                     OFFSET $1 \
                  )",
                &[&max_i64],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("evict_scope_blobs delete: {e}"))
            })?;
        Ok(deleted)
    }

    // v6.1.0 (CIRISPersist#161 Ask 2/4) — the retroactive-ADD visibility
    // set: distinct at-rest SHAs any of `recipient_key_ids` holds a grant
    // on, in `cohort_scope`.
    async fn list_at_rest_blobs_for_recipients(
        &self,
        recipient_key_ids: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        if recipient_key_ids.is_empty() {
            return Ok(Vec::new());
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        // `= ANY($3)` over a bound TEXT[] — no dynamic IN-list / injection
        // surface, and a single bound array param regardless of arity.
        let recipients: Vec<String> = recipient_key_ids.to_vec();
        // #984 (row 1, V177) — the blob ROW's group bounds the set; a NULL
        // group (pre-V177, adopted) never matches: fail-secure.
        let rows = client
            .query(
                "SELECT DISTINCT g.at_rest_sha256 FROM cirislens.federation_blob_key_grants g \
                 JOIN cirislens.federation_blobs b ON b.sha256 = g.at_rest_sha256 \
                                                  AND b.group_key_id = $2 \
                 WHERE g.cohort_scope = $1 AND g.recipient_key_id = ANY($3) \
                   AND EXISTS (SELECT 1 FROM cirislens.federation_blob_key_grants s \
                                WHERE s.at_rest_sha256 = g.at_rest_sha256 \
                                  AND s.recipient_key_id = '__persist_self__') \
                 ORDER BY g.at_rest_sha256",
                &[&cohort_scope, &group_key_id, &recipients],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "list_at_rest_blobs_for_recipients: {e}"
                ))
            })?;
        rows.iter()
            .map(|r| {
                let v: Vec<u8> =
                    r.safe_get_with("at_rest_sha256", crate::federation::BlobError::Backend)?;
                v.try_into().map_err(|got: Vec<u8>| {
                    crate::federation::BlobError::Backend(format!(
                        "at_rest_sha256 is {} bytes, expected 32",
                        got.len()
                    ))
                })
            })
            .collect()
    }

    async fn load_or_init_content_master(&self) -> Result<[u8; 32], crate::federation::BlobError> {
        // v50.0.0 (#920) — the row load/init lives in
        // `load_or_init_content_master_row`; this door resolves it to the key.
        let row = self.load_or_init_content_master_row().await?;
        crate::federation::at_rest_cascade::resolve_persisted_content_master_cached(
            &row.key_kind,
            row.master_key_b64.as_ref().map(|b64| b64.as_str()),
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))
    }

    async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        use crate::federation::at_rest_cascade::{
            content_master_key, ContentMasterRow, ContentMasterSource,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let to_row =
            |row: &tokio_postgres::Row| -> Result<ContentMasterRow, crate::federation::BlobError> {
                Ok(ContentMasterRow {
                    key_kind: row.safe_get_with::<String, _, _, _>(
                        "key_kind",
                        crate::federation::BlobError::Backend,
                    )?,
                    master_key_b64: row
                        .safe_get_with::<Option<String>, _, _, _>(
                            "master_key_b64",
                            crate::federation::BlobError::Backend,
                        )?
                        .map(zeroize::Zeroizing::new),
                    descriptor: row.safe_get_with::<String, _, _, _>(
                        "descriptor",
                        crate::federation::BlobError::Backend,
                    )?,
                })
            };

        // v43.0.0 (§10.2) — THE PERSISTED ROW WINS. Read before deriving.
        // See the SQLite twin for the full rationale: re-deriving over an
        // existing software master would orphan every sealed blob AND the
        // content-KEM private halves sealed under it.
        let existing = client
            .query_opt(
                "SELECT key_kind, master_key_b64, descriptor \
                 FROM cirislens.federation_content_master WHERE id = 0",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-master read: {e}"))
            })?;
        if let Some(row) = existing {
            return to_row(&row);
        }

        // No row yet: free to take the hardware root, and this is the only
        // moment that choice is free.
        // §11.8 — TPM + filesystem I/O off the async workers (v50, #920 review).
        let source = crate::host::rt::try_dispatch_blocking(|| content_master_key(true))
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-master derive join: {e}"))
            })?;
        let (kind, key_b64, descriptor) = match source {
            ContentMasterSource::Hardware { descriptor, .. } => {
                ("hardware", None::<zeroize::Zeroizing<String>>, descriptor)
            }
            ContentMasterSource::SoftwareFallback { reason } => {
                let fresh =
                    zeroize::Zeroizing::new(ciris_crypto::random::bytes(32).map_err(|e| {
                        crate::federation::BlobError::Backend(format!("content-master rng: {e}"))
                    })?);
                (
                    "software",
                    Some(zeroize::Zeroizing::new(B64.encode(&*fresh))),
                    format!("software content-at-rest master ({reason})"),
                )
            }
        };

        client
            .execute(
                "INSERT INTO cirislens.federation_content_master \
                    (id, key_kind, master_key_b64, descriptor) \
                 VALUES (0, $1, $2, $3) ON CONFLICT (id) DO NOTHING",
                &[
                    &kind,
                    &key_b64.as_ref().map(|b64| b64.as_str()),
                    &descriptor,
                ],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-master insert: {e}"))
            })?;

        // Re-read: a concurrent process may have won the INSERT and ITS row
        // is the authority. Returning our locally-minted key would give two
        // processes two different masters for one node.
        let row = client
            .query_one(
                "SELECT key_kind, master_key_b64, descriptor \
                 FROM cirislens.federation_content_master WHERE id = 0",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-master re-read: {e}"))
            })?;
        to_row(&row)
    }

    async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        use crate::federation::identity_aggregate::{
            mint_content_kem_keypair, seal_content_kem_private, ContentKemIdentity,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        let content_master = self.load_or_init_content_master().await?;
        // Mint up-front so the INSERT carries the keypair; if a row already
        // exists the INSERT is a no-op and the STABLE persisted pubkeys are
        // read back (race-converges on the id=0 PK — re-minting would
        // orphan peers' prior wraps).
        let (x_priv, x_pub, ml_priv, ml_pub) = mint_content_kem_keypair()?;
        let x_pub_b64 = B64.encode(x_pub);
        let ml_pub_b64 = B64.encode(&ml_pub);
        let x_priv_sealed = seal_content_kem_private(&content_master, &x_priv)?;
        let ml_priv_sealed = seal_content_kem_private(&content_master, &ml_priv)?;

        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        client
            .execute(
                "INSERT INTO cirislens.federation_content_kem_identity \
                    (id, key_kind, content_x25519_pubkey_b64, content_ml_kem_768_pubkey_b64, \
                     content_x25519_privkey_sealed_b64, content_ml_kem_768_privkey_sealed_b64) \
                 VALUES (0, 'software', $1, $2, $3, $4) \
                 ON CONFLICT (id) DO NOTHING",
                &[&x_pub_b64, &ml_pub_b64, &x_priv_sealed, &ml_priv_sealed],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-kem-identity insert: {e}"))
            })?;
        let row = client
            .query_one(
                "SELECT content_x25519_pubkey_b64, content_ml_kem_768_pubkey_b64 \
                 FROM cirislens.federation_content_kem_identity WHERE id = 0",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-kem-identity select: {e}"))
            })?;
        let x25519_pubkey_b64: String = row.safe_get_with::<String, _, _, _>(
            "content_x25519_pubkey_b64",
            crate::federation::BlobError::Backend,
        )?;
        let ml_kem_768_pubkey_b64: String = row.safe_get_with::<String, _, _, _>(
            "content_ml_kem_768_pubkey_b64",
            crate::federation::BlobError::Backend,
        )?;
        Ok(ContentKemIdentity {
            x25519_pubkey_b64,
            ml_kem_768_pubkey_b64,
        })
    }

    async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        use crate::federation::identity_aggregate::{
            unseal_content_kem_private, ContentKemPrivate,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        // Same row, same first-write-wins: mint if absent.
        let identity = self.load_or_init_content_kem_identity().await?;
        let content_master = self.load_or_init_content_master().await?;
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_one(
                "SELECT content_x25519_privkey_sealed_b64, content_ml_kem_768_privkey_sealed_b64 \
                   FROM cirislens.federation_content_kem_identity WHERE id = 0",
                &[],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "load_content_kem_private_halves: {e}"
                ))
            })?;
        let x_sealed: String = row.safe_get_with::<String, _, _, _>(
            "content_x25519_privkey_sealed_b64",
            crate::federation::BlobError::Backend,
        )?;
        let ml_sealed: String = row.safe_get_with::<String, _, _, _>(
            "content_ml_kem_768_privkey_sealed_b64",
            crate::federation::BlobError::Backend,
        )?;
        let x_priv_v = unseal_content_kem_private(&content_master, &x_sealed)?;
        let x25519_priv: [u8; 32] = x_priv_v.try_into().map_err(|v: Vec<u8>| {
            crate::federation::BlobError::Backend(format!(
                "load_content_kem_private_halves: x25519 private is {} bytes, expected 32",
                v.len()
            ))
        })?;
        let ml_kem_768_priv = unseal_content_kem_private(&content_master, &ml_sealed)?;
        let ml_kem_768_pub = B64.decode(&identity.ml_kem_768_pubkey_b64).map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "load_content_kem_private_halves: ml-kem pubkey base64: {e}"
            ))
        })?;
        Ok(ContentKemPrivate {
            x25519_priv,
            ml_kem_768_priv,
            ml_kem_768_pub,
        })
    }

    // v4.1 (CIRISPersist#142, Cut B) — atomic chunked-blob upload.
    // Validates the manifest + every chunk (per-Inline-chunk SHA + size,
    // total_size == sum, 1:1 alignment), then inserts the N chunk rows +
    // the chunk_dag manifest row in ONE transaction (all-or-nothing).

    // v55.0.0 (CIRISPersist#952) — the incremental plaintext DAG's finalize:
    // every chunk row the manifest names is read (FOR SHARE, so a concurrent
    // delete waits) in the SAME transaction that writes the manifest row.

    async fn seal_stream_with_scope(
        &self,
        stream_id: &str,
        spec: crate::federation::ManifestRowSpec,
        media_type: Option<&str>,
        cohort_scope: &str,
        floor: crate::federation::StorageFloor,
        binding: Option<crate::federation::EpochBinding>,
    ) -> Result<(), crate::federation::BlobError> {
        crate::federation::blob_admit::seal_stream_planned(
            self,
            stream_id,
            spec,
            media_type,
            cohort_scope,
            floor,
            binding,
        )
        .await
    }

    async fn manifest_children(
        &self,
        root_sha256: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                // v55.0.0 (CIRISPersist#1058) — the relation outlives an
                // evicted root (the purge plane walks it), so "names on this
                // node" is the HELD root's HELD children.
                "SELECT mc.child_index, mc.child_sha256 \
                   FROM cirislens.federation_manifest_children mc \
                  WHERE mc.root_sha256 = $1 \
                    AND EXISTS (SELECT 1 FROM cirislens.federation_blobs r \
                                 WHERE r.sha256 = mc.root_sha256) \
                    AND EXISTS (SELECT 1 FROM cirislens.federation_blobs c \
                                 WHERE c.sha256 = mc.child_sha256) \
                  ORDER BY mc.child_index ASC",
                &[&root_sha256.to_vec()],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("manifest_children: {e}"))
            })?;
        rows.iter()
            .map(|r| {
                let i: i64 =
                    r.safe_get_with("child_index", crate::federation::BlobError::Backend)?;
                let sha: Vec<u8> =
                    r.safe_get_with("child_sha256", crate::federation::BlobError::Backend)?;
                Ok((
                    u64::try_from(i).map_err(|_| {
                        crate::federation::BlobError::Backend("negative child_index".into())
                    })?,
                    crate::federation::stream_sth::root_hash_from_bytes(&sha)?,
                ))
            })
            .collect()
    }

    async fn record_manifest_child(
        &self,
        root_sha256: &[u8; 32],
        index: u64,
        child_sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        let (root, child) = (root_sha256.to_vec(), child_sha256.to_vec());
        let idx = i64::try_from(index).map_err(|_| {
            crate::federation::BlobError::InvalidArgument("child index exceeds i64".into())
        })?;
        let be = |e: tokio_postgres::Error| {
            crate::federation::BlobError::Backend(format!("record_manifest_child: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("begin tx: {e}")))?;
        let mut held = [false; 2];
        for (i, sha) in [&root, &child].into_iter().enumerate() {
            held[i] = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM cirislens.federation_blobs WHERE sha256 = $1) AS h",
                    &[sha],
                )
                .await
                .map_err(be)?
                .safe_get_with("h", crate::federation::BlobError::Backend)?;
        }
        let refusal: Option<(&str, Option<Vec<u8>>)> = if !held[0] {
            Some(("root", None))
        } else if !held[1] {
            Some(("child", None))
        } else {
            tx.execute(
                "INSERT INTO cirislens.federation_manifest_children \
                    (root_sha256, child_index, child_sha256) VALUES ($1, $2, $3) \
                 ON CONFLICT (root_sha256, child_index) DO NOTHING",
                &[&root, &idx, &child],
            )
            .await
            .map_err(be)?;
            let stored: Vec<u8> = tx
                .query_one(
                    "SELECT child_sha256 FROM cirislens.federation_manifest_children \
                      WHERE root_sha256 = $1 AND child_index = $2",
                    &[&root, &idx],
                )
                .await
                .map_err(be)?
                .safe_get_with("child_sha256", crate::federation::BlobError::Backend)?;
            (stored != child).then_some(("other", Some(stored)))
        };
        if refusal.is_none() {
            tx.commit().await.map_err(be)?;
        } else {
            let _ = tx.rollback().await;
        }
        crate::federation::blobs::manifest_child_record_outcome(
            root_sha256,
            index,
            child_sha256,
            refusal,
        )
    }

    async fn abandon_stream_floor(
        &self,
        stream_id: &str,
        owner_key_id: &str,
    ) -> Result<crate::federation::AbandonFloorReport, crate::federation::BlobError> {
        use crate::federation::types::cohort_scope::CryptoTier;
        let be = |what: &'static str| {
            move |e: tokio_postgres::Error| {
                crate::federation::BlobError::Backend(format!("abandon_stream_floor {what}: {e}"))
            }
        };
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("begin tx: {e}")))?;
        let head = tx
            .query_opt(
                "SELECT owner_key_id, (abandoned_at IS NOT NULL) AS abandoned \
                   FROM cirislens.federation_streams WHERE stream_id = $1 FOR UPDATE",
                &[&stream_id],
            )
            .await
            .map_err(be("head"))?;
        let Some(head) = head else {
            let _ = tx.rollback().await;
            return Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_unknown: no stream {stream_id} is held here"
            )));
        };
        let s_owner: Option<String> =
            head.safe_get_with("owner_key_id", crate::federation::BlobError::Backend)?;
        let abandoned: bool =
            head.safe_get_with("abandoned", crate::federation::BlobError::Backend)?;
        if s_owner.as_deref() != Some(owner_key_id) {
            let _ = tx.rollback().await;
            return Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_not_owned: stream {stream_id} belongs to another writer; only its owner \
                 abandons it (CIRISPersist#954)"
            )));
        }
        if abandoned {
            let _ = tx.rollback().await;
            return Ok(crate::federation::AbandonFloorReport {
                already: true,
                ..Default::default()
            });
        }
        let sealed: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM cirislens.federation_stream_chunks \
                                 WHERE stream_id = $1 AND sealed_at IS NOT NULL) AS s",
                &[&stream_id],
            )
            .await
            .map_err(be("sealed"))?
            .safe_get_with("s", crate::federation::BlobError::Backend)?;
        if sealed {
            let _ = tx.rollback().await;
            return Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_sealed: stream {stream_id} is sealed; a sealed DAG is evicted, not \
                 abandoned (CIRISPersist#954)"
            )));
        }
        let rows = tx
            .query(
                "SELECT c.chunk_sha, b.crypto_tier, b.size_bytes \
                   FROM cirislens.federation_stream_chunks c \
                   LEFT JOIN cirislens.federation_blobs b ON b.sha256 = c.chunk_sha \
                  WHERE c.stream_id = $1 ORDER BY c.seq ASC",
                &[&stream_id],
            )
            .await
            .map_err(be("list"))?;
        tx.execute(
            "UPDATE cirislens.federation_streams SET abandoned_at = NOW() WHERE stream_id = $1",
            &[&stream_id],
        )
        .await
        .map_err(be("stamp"))?;
        let dropped = tx
            .execute(
                "DELETE FROM cirislens.federation_stream_chunks WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(be("drop"))?;
        // #957 — the stream's (stream, epoch) counters go with its rows.
        tx.execute(
            "DELETE FROM cirislens.federation_stream_epoch_counts WHERE stream_id = $1",
            &[&stream_id],
        )
        .await
        .map_err(be("drop counters"))?;
        let mut report = crate::federation::AbandonFloorReport {
            already: false,
            chunks_dropped: dropped,
            ..Default::default()
        };
        for r in &rows {
            let sha: Vec<u8> =
                r.safe_get_with("chunk_sha", crate::federation::BlobError::Backend)?;
            let tier: Option<String> =
                r.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
            let size: Option<i64> =
                r.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
            let Some(tier) = tier
                .as_deref()
                .and_then(CryptoTier::parse_str)
                .filter(|t| *t != CryptoTier::Plaintext)
            else {
                continue;
            };
            for stmt in [
                "DELETE FROM cirislens.federation_blob_key_grants WHERE at_rest_sha256 = $1",
                "DELETE FROM cirislens.federation_community_blob_epoch WHERE at_rest_sha256 = $1",
            ] {
                tx.execute(stmt, &[&sha]).await.map_err(be("satellites"))?;
            }
            let n = tx
                .execute(
                    "DELETE FROM cirislens.federation_blobs WHERE sha256 = $1",
                    &[&sha],
                )
                .await
                .map_err(be("evict"))?;
            if n > 0 {
                report.bytes_evicted += size.unwrap_or(0).max(0) as u64;
                report.evicted.push((
                    crate::federation::stream_sth::root_hash_from_bytes(&sha)?,
                    tier,
                ));
            }
        }
        tx.commit().await.map_err(be("commit"))?;
        Ok(report)
    }

    async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        // One transaction at REPEATABLE READ: the listing and the STH are
        // one snapshot (I37). READ COMMITTED would give each statement its
        // own.
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("begin tx: {e}")))?;
        let rows = tx
            .query(
                "SELECT c.seq, c.chunk_sha, c.epoch, c.size_bytes, c.plaintext_size_bytes, \
                        b.crypto_tier, b.cohort_scope \
                   FROM cirislens.federation_stream_chunks c \
                   JOIN cirislens.federation_blobs b ON b.sha256 = c.chunk_sha \
                  WHERE c.stream_id = $1 \
                  ORDER BY c.seq ASC",
                &[&stream_id],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_chunks: {e}")))?;
        let sth_row = tx
            .query_one(
                "SELECT MAX(tree_size) AS t FROM cirislens.federation_stream_sth WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("stream_chunks sth: {e}"))
            })?;
        let sth: Option<i64> = sth_row.safe_get_with("t", crate::federation::BlobError::Backend)?;
        // #837 — the stream's own row, in the same snapshot.
        let head_row = tx
            .query_opt(
                "SELECT cohort_scope, community_key_id, owner_key_id \
                   FROM cirislens.federation_streams WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("stream_chunks head: {e}"))
            })?;
        tx.commit()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_chunks: {e}")))?;
        let stream = head_row
            .map(
                |h| -> Result<crate::federation::StreamHead, crate::federation::BlobError> {
                    Ok(crate::federation::StreamHead {
                        cohort_scope: h
                            .safe_get_with("cohort_scope", crate::federation::BlobError::Backend)?,
                        community_key_id: h.safe_get_with(
                            "community_key_id",
                            crate::federation::BlobError::Backend,
                        )?,
                        owner_key_id: h
                            .safe_get_with("owner_key_id", crate::federation::BlobError::Backend)?,
                    })
                },
            )
            .transpose()?;
        let mut chunks = Vec::with_capacity(rows.len());
        for r in &rows {
            chunks.push(pg_stream_chunk_ref(r)?);
        }
        Ok(crate::federation::StreamChunks {
            chunks,
            sth_tree_size: sth.map(|n| n.max(0) as u64),
            stream,
        })
    }

    async fn stream_chunk_at(
        &self,
        stream_id: &str,
        seq: u64,
    ) -> Result<Option<crate::federation::StreamChunkRef>, crate::federation::BlobError> {
        let seq_i64 = i64::try_from(seq).map_err(|_| {
            crate::federation::BlobError::InvalidArgument(
                "stream_chunk_at: seq exceeds i64 — federation_stream_chunks.seq is BIGINT".into(),
            )
        })?;
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT c.seq, c.chunk_sha, c.epoch, c.size_bytes, c.plaintext_size_bytes, \
                        b.crypto_tier, b.cohort_scope \
                   FROM cirislens.federation_stream_chunks c \
                   JOIN cirislens.federation_blobs b ON b.sha256 = c.chunk_sha \
                  WHERE c.stream_id = $1 AND c.seq = $2",
                &[&stream_id, &seq_i64],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_chunk_at: {e}")))?;
        row.as_ref().map(pg_stream_chunk_ref).transpose()
    }

    async fn dag_chunks_of_manifest(
        &self,
        manifest_sha: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("dag_chunks_of_manifest pool: {e}")))?;
        let sha = manifest_sha.to_vec();
        let rows = client
            .query(
                "SELECT DISTINCT seq, chunk_sha256 FROM cirislens.federation_dag_chunks \
                  WHERE manifest_sha256 = $1 ORDER BY seq",
                &[&sha],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("dag_chunks_of_manifest: {e}")))?;
        rows.iter()
            .map(|r| {
                let seq: i64 = r.safe_get_with("seq", BlobError::Backend)?;
                let c: Vec<u8> = r.safe_get_with("chunk_sha256", BlobError::Backend)?;
                let sha = <[u8; 32]>::try_from(c.as_slice()).map_err(|_| {
                    BlobError::Backend("dag_chunks_of_manifest: a 32-byte sha".into())
                })?;
                Ok((u64::try_from(seq).unwrap_or(0), sha))
            })
            .collect()
    }

    async fn list_unlinked_chunk_dags(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("list_unlinked_chunk_dags pool: {e}")))?;
        let after = after.map(|a| a.to_vec()).unwrap_or_default();
        let lim = i64::from(limit);
        let rows = client
            .query(
                "SELECT b.sha256 FROM cirislens.federation_blobs b \
                  WHERE b.storage_kind = 'chunk_dag' AND b.sha256 > $1 \
                    AND NOT EXISTS (SELECT 1 FROM cirislens.federation_dag_chunks d \
                                     WHERE d.manifest_sha256 = b.sha256) \
                  ORDER BY b.sha256 LIMIT $2",
                &[&after, &lim],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("list_unlinked_chunk_dags: {e}")))?;
        rows.iter()
            .map(|r| {
                let v: Vec<u8> = r.safe_get_with("sha256", BlobError::Backend)?;
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    BlobError::Backend("list_unlinked_chunk_dags: a 32-byte sha".into())
                })
            })
            .collect()
    }

    async fn held_blob_claim_window(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
        holder: &str,
    ) -> Result<Vec<([u8; 32], bool)>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("held_blob_claim_window pool: {e}")))?;
        let after = after.map(|a| a.to_vec()).unwrap_or_default();
        let lim = i64::from(limit);
        let dimension = crate::federation::custody_ack::CUSTODY_ACK_DIMENSION;
        let rows = client
            .query(
                &pg_held_blob_claim_window_sql(),
                &[&after, &lim, &holder, &dimension],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("held_blob_claim_window: {e}")))?;
        rows.iter()
            .map(|r| {
                let v: Vec<u8> = r.safe_get_with("sha256", BlobError::Backend)?;
                let claimed: bool = r.safe_get_with("claimed", BlobError::Backend)?;
                <[u8; 32]>::try_from(v.as_slice())
                    .map(|sha| (sha, claimed))
                    .map_err(|_| BlobError::Backend("held_blob_claim_window: a 32-byte sha".into()))
            })
            .collect()
    }

    async fn link_dag_chunks_if_exact(
        &self,
        manifest_sha: &[u8; 32],
        stream_id: &str,
        chunks: &[(u64, [u8; 32])],
    ) -> Result<bool, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let mut client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("link_dag_chunks_if_exact pool: {e}")))?;
        let mut want: Vec<(i64, Vec<u8>)> = chunks
            .iter()
            .map(|(seq, sha)| (i64::try_from(*seq).unwrap_or(i64::MAX), sha.to_vec()))
            .collect();
        want.sort();
        let manifest = manifest_sha.to_vec();
        let tx = client
            .transaction()
            .await
            .map_err(|e| BlobError::Backend(format!("link_dag_chunks_if_exact: begin: {e}")))?;
        // FOR SHARE: the stream's rows cannot move between the check and the link.
        let rows = tx
            .query(
                "SELECT seq, chunk_sha FROM cirislens.federation_stream_chunks \
                  WHERE stream_id = $1 ORDER BY seq FOR SHARE",
                &[&stream_id],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("link_dag_chunks_if_exact: read: {e}")))?;
        let mut held: Vec<(i64, Vec<u8>)> = Vec::with_capacity(rows.len());
        for r in &rows {
            held.push((
                r.safe_get_with("seq", BlobError::Backend)?,
                r.safe_get_with("chunk_sha", BlobError::Backend)?,
            ));
        }
        if held.is_empty() || held != want {
            return Ok(false);
        }
        #[cfg(test)]
        self.test_hooks()
            .pause_if_armed("dag_link_before_insert")
            .await;
        // v54.0.0 (Codex on PR #1050) — link EXACTLY the validated rows. `FOR
        // SHARE` above locks only the rows it returned; it cannot stop a new
        // `(stream_id, seq)` from committing after the comparison, and an
        // `INSERT … SELECT` re-reading the stream here would link that row too,
        // tying an unrelated chunk to this manifest's withdrawal and eviction.
        // `want` equals what was held, so the links are the manifest's own
        // chunks and nothing else; a later append is simply not linked.
        let (seqs, shas): (Vec<i64>, Vec<Vec<u8>>) = want.into_iter().unzip();
        tx.execute(
            "INSERT INTO cirislens.federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
             SELECT $1, w.seq, w.chunk_sha, $2 \
               FROM UNNEST($3::BIGINT[], $4::BYTEA[]) AS w(seq, chunk_sha) \
             ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
            &[&manifest, &stream_id, &seqs, &shas],
        )
        .await
        .map_err(|e| BlobError::Backend(format!("link_dag_chunks_if_exact: link: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| BlobError::Backend(format!("link_dag_chunks_if_exact: commit: {e}")))?;
        Ok(true)
    }

    async fn dag_link_backfill_cursor(
        &self,
    ) -> Result<Option<[u8; 32]>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("dag_link_backfill_cursor pool: {e}")))?;
        let row = client
            .query_opt(
                "SELECT after_sha256 FROM cirislens.dag_link_backfill_cursor WHERE singleton",
                &[],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("dag_link_backfill_cursor: {e}")))?;
        let Some(row) = row else { return Ok(None) };
        let v: Option<Vec<u8>> = row.safe_get_with("after_sha256", BlobError::Backend)?;
        v.map(|v| {
            <[u8; 32]>::try_from(v.as_slice())
                .map_err(|_| BlobError::Backend("dag_link_backfill_cursor: a 32-byte sha".into()))
        })
        .transpose()
    }

    async fn set_dag_link_backfill_cursor(
        &self,
        after: Option<[u8; 32]>,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("set_dag_link_backfill_cursor pool: {e}")))?;
        let after = after.map(|a| a.to_vec());
        client
            .execute(
                "INSERT INTO cirislens.dag_link_backfill_cursor (singleton, after_sha256, updated_at) \
                 VALUES (TRUE, $1, NOW()) \
                 ON CONFLICT (singleton) DO UPDATE \
                   SET after_sha256 = EXCLUDED.after_sha256, updated_at = EXCLUDED.updated_at",
                &[&after],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("set_dag_link_backfill_cursor: {e}")))?;
        Ok(())
    }

    async fn stream_positions_of_chunk(
        &self,
        chunk_sha: &[u8; 32],
    ) -> Result<Vec<(String, crate::federation::StreamChunkRef)>, crate::federation::BlobError>
    {
        let sha_vec = chunk_sha.to_vec();
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT c.stream_id, c.seq, c.chunk_sha, c.epoch, c.size_bytes, \
                        c.plaintext_size_bytes, b.crypto_tier, b.cohort_scope \
                   FROM cirislens.federation_stream_chunks c \
                   JOIN cirislens.federation_blobs b ON b.sha256 = c.chunk_sha \
                  WHERE c.chunk_sha = $1 \
                  ORDER BY c.stream_id, c.seq",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("stream_positions_of_chunk: {e}"))
            })?;
        rows.iter()
            .map(|r| {
                let stream_id: String =
                    r.safe_get_with("stream_id", crate::federation::BlobError::Backend)?;
                Ok((stream_id, pg_stream_chunk_ref(r)?))
            })
            .collect()
    }

    async fn promote_adopted_manifest_to_dag(
        &self,
        sha256: &[u8; 32],
        stream_id: &str,
        expected_chunk_count: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let expected = i64::try_from(expected_chunk_count).unwrap_or(i64::MAX);
        let sha_vec = sha256.to_vec();
        let sha_hex = hex::encode(sha256);
        let mut client = self
            .get_client()
            .await
            .map_err(|e| BlobError::Backend(e.to_string()))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| BlobError::Backend(format!("begin tx: {e}")))?;
        let row = tx
            .query_opt(
                "SELECT storage_kind, crypto_tier FROM cirislens.federation_blobs \
                 WHERE sha256 = $1 FOR UPDATE",
                &[&sha_vec],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("promote_adopted_manifest_to_dag row: {e}")))?;
        let Some(row) = row else {
            let _ = tx.rollback().await;
            return Err(BlobError::NotHeld {
                sha256_hex: sha_hex,
            });
        };
        let kind: String = row.safe_get_with("storage_kind", BlobError::Backend)?;
        let tier: String = row.safe_get_with("crypto_tier", BlobError::Backend)?;
        if kind == "chunk_dag" {
            // v53.1.0 (#979) — a DAG from before V176 gains its chunk relation
            // when a viewer promotes it again and the stream still holds
            // exactly its chunks.
            let n: i64 = tx
                .query_one(
                    "SELECT COUNT(*) AS n FROM cirislens.federation_stream_chunks WHERE stream_id = $1",
                    &[&stream_id],
                )
                .await
                .map_err(|e| BlobError::Backend(format!("promote backfill count: {e}")))?
                .safe_get_with("n", BlobError::Backend)?;
            if n == expected {
                tx.execute(
                    "INSERT INTO cirislens.federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
             SELECT $1, seq, chunk_sha, stream_id FROM cirislens.federation_stream_chunks \
             WHERE stream_id = $2 ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
                    &[&sha_vec, &stream_id],
                )
                .await
                .map_err(|e| BlobError::Backend(format!("promote backfill links: {e}")))?;
                tx.commit()
                    .await
                    .map_err(|e| BlobError::Backend(format!("promote backfill commit: {e}")))?;
            } else {
                let _ = tx.rollback().await;
            }
            return Ok(false);
        }
        if kind != "inline" {
            let _ = tx.rollback().await;
            return Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex} is a {kind:?} row: only an adopted inline envelope is promoted"
            )));
        }
        if tier == crate::federation::types::cohort_scope::CryptoTier::Plaintext.as_str() {
            let _ = tx.rollback().await;
            return Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex} is recorded at the plaintext tier: a plaintext DAG is stored \
                 through put_blob_chunks, never promoted"
            )));
        }
        // §12.3 carried across nodes: the manifest names N chunks; the adopted
        // stream must hold exactly N before the row becomes a DAG.
        let count_row = tx
            .query_one(
                "SELECT COUNT(*) AS n FROM cirislens.federation_stream_chunks WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                BlobError::Backend(format!("promote_adopted_manifest_to_dag count: {e}"))
            })?;
        let count: i64 = count_row.safe_get_with("n", BlobError::Backend)?;
        if count != expected {
            let _ = tx.rollback().await;
            return Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex}: stream {stream_id} holds {count} chunk row(s) but the manifest \
                 names {expected_chunk_count}; adopt every chunk at (stream_id, seq) first"
            )));
        }
        tx.execute(
            "UPDATE cirislens.federation_blobs SET storage_kind = 'chunk_dag' WHERE sha256 = $1",
            &[&sha_vec],
        )
        .await
        .map_err(|e| BlobError::Backend(format!("promote_adopted_manifest_to_dag update: {e}")))?;
        // v53.1.0 (#979) — the orchestration opened this manifest and checked
        // each chunk it names against these rows.
        tx.execute(
            "INSERT INTO cirislens.federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
             SELECT $1, seq, chunk_sha, stream_id FROM cirislens.federation_stream_chunks \
             WHERE stream_id = $2 ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
            &[&sha_vec, &stream_id],
        )
        .await
        .map_err(|e| BlobError::Backend(format!("promote dag chunk links: {e}")))?;
        tx.execute(
            "UPDATE cirislens.federation_stream_chunks SET sealed_at = NOW() WHERE stream_id = $1",
            &[&stream_id],
        )
        .await
        .map_err(|e| BlobError::Backend(format!("promote_adopted_manifest_to_dag seal: {e}")))?;
        tx.commit().await.map_err(|e| {
            BlobError::Backend(format!("promote_adopted_manifest_to_dag commit: {e}"))
        })?;
        Ok(true)
    }

    async fn blob_associations(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<(String, Option<String>)>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let client = self
            .checkout()
            .await
            .map_err(|e| BlobError::Backend(format!("blob_associations pool: {e}")))?;
        let rows = client
            .query(
                "SELECT cohort_scope, group_key_id FROM cirislens.federation_blob_associations \
                  WHERE sha256 = $1 ORDER BY cohort_scope, group_key_id",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| BlobError::Backend(format!("blob_associations: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let scope: String = r.safe_get_with("cohort_scope", BlobError::Backend)?;
            let group: String = r.safe_get_with("group_key_id", BlobError::Backend)?;
            out.push((scope, (!group.is_empty()).then_some(group)));
        }
        Ok(out)
    }

    async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = sha256.to_vec();
        let row = client
            .query_opt(
                "SELECT b.author_key_id, b.cohort_scope, e.community_key_id, b.group_key_id \
                   FROM cirislens.federation_blobs b \
                   LEFT JOIN cirislens.federation_community_blob_epoch e \
                          ON e.at_rest_sha256 = b.sha256 \
                  WHERE b.sha256 = $1",
                &[&sha_vec],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_provenance: {e}")))?;
        row.map(|r| {
            Ok(crate::federation::BlobProvenanceRow {
                author_key_id: r
                    .safe_get_with("author_key_id", crate::federation::BlobError::Backend)?,
                cohort_scope: r
                    .safe_get_with("cohort_scope", crate::federation::BlobError::Backend)?,
                community_key_id: r
                    .safe_get_with("community_key_id", crate::federation::BlobError::Backend)?,
                group_key_id: r
                    .safe_get_with("group_key_id", crate::federation::BlobError::Backend)?,
            })
        })
        .transpose()
    }

    async fn blob_first_seen_ms(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<i64>, crate::federation::BlobError> {
        let be =
            |e: String| crate::federation::BlobError::Backend(format!("blob_first_seen_ms: {e}"));
        let client = self.get_client().await.map_err(|e| be(e.to_string()))?;
        client
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM first_seen_at) * 1000)::BIGINT AS ms \
                   FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| be(e.to_string()))?
            .map(|r| r.safe_get_with("ms", crate::federation::BlobError::Backend))
            .transpose()
    }

    async fn blob_head(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobHead>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT storage_kind, crypto_tier, cohort_scope, size_bytes \
                   FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha256.to_vec()],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_head: {e}")))?;
        let Some(r) = row else {
            return Ok(None);
        };
        let storage_kind: String =
            r.safe_get_with("storage_kind", crate::federation::BlobError::Backend)?;
        let tier: String = r.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
        let cohort_scope: String =
            r.safe_get_with("cohort_scope", crate::federation::BlobError::Backend)?;
        let size: i64 = r.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
        let crypto_tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&tier)
            .ok_or_else(|| {
                crate::federation::BlobError::Backend(format!(
                    "blob_head: row carries unknown tier {tier:?}"
                ))
            })?;
        Ok(Some(crate::federation::BlobHead {
            storage_kind,
            crypto_tier,
            cohort_scope,
            size_bytes: size.max(0) as u64,
        }))
    }

    async fn seal_stream(&self, stream_id: &str) -> Result<[u8; 32], crate::federation::BlobError> {
        let cap = self.inline_bytes_cap();
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("begin tx: {e}")))?;

        // 0. #837 (§12.9) — the commons seal writes a FEDERATION manifest; a
        //    stream whose row says otherwise is not its to seal.
        let stream_row = tx
            .query_opt(
                "SELECT cohort_scope FROM cirislens.federation_streams WHERE stream_id = $1",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("seal_stream stream row: {e}"))
            })?;
        if let Some(r) = stream_row {
            let c: String =
                r.safe_get_with("cohort_scope", crate::federation::BlobError::Backend)?;
            if c != crate::federation::types::cohort_scope::FEDERATION {
                let _ = tx.rollback().await;
                return Err(crate::federation::BlobError::InvalidArgument(format!(
                    "seal_stream: stream {stream_id} belongs to cohort {c:?}; the commons seal \
                     writes a federation manifest — seal it through seal_stream_scoped \
                     (BLOB_ENCRYPTION_AT_REST.md §12.9, I41)"
                )));
            }
        }

        // 1. Read the seq-ordered chunk index for the stream, joined to
        //    each chunk ROW's recorded tier (#832 §12.3 / I32 — the commons
        //    seal refuses a sealed chunk row; the helper checks).
        let index_rows = tx
            .query(
                "SELECT c.chunk_sha, c.size_bytes, b.crypto_tier \
                   FROM cirislens.federation_stream_chunks c \
                   JOIN cirislens.federation_blobs b ON b.sha256 = c.chunk_sha \
                  WHERE c.stream_id = $1 \
                  ORDER BY c.seq ASC",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("seal_stream index read: {e}"))
            })?;
        let mut chunk_rows: Vec<(
            [u8; 32],
            i64,
            crate::federation::types::cohort_scope::CryptoTier,
        )> = Vec::with_capacity(index_rows.len());
        for r in &index_rows {
            let sha_vec: Vec<u8> =
                r.safe_get_with("chunk_sha", crate::federation::BlobError::Backend)?;
            if sha_vec.len() != 32 {
                return Err(crate::federation::BlobError::Backend(format!(
                    "seal_stream: chunk_sha is {} bytes, expected 32",
                    sha_vec.len()
                )));
            }
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&sha_vec);
            let size: i64 = r.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
            let tier: String =
                r.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
            let tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&tier)
                .ok_or_else(|| {
                    crate::federation::BlobError::Backend(format!(
                        "seal_stream: chunk row carries unknown tier {tier:?}"
                    ))
                })?;
            chunk_rows.push((sha, size, tier));
        }

        // 2. Build the sealed manifest + the chunk_dag manifest row.
        //    (Empty stream → InvalidArgument inside the helper.)
        let (_manifest, manifest_row) =
            crate::federation::blobs::prepare_sealed_manifest_row(stream_id, &chunk_rows, cap)?;

        // 3. Write ONLY the manifest row (the chunk rows already exist —
        //    put_blob_chunk inserted them; seal does not re-insert).
        let manifest_sha_vec = manifest_row.sha256.to_vec();
        let media_type_null: Option<String> = None;
        tx.execute(
            "INSERT INTO cirislens.federation_blobs (\
                sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type\
             ) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (sha256) DO NOTHING",
            &[
                &manifest_sha_vec,
                &manifest_row.storage_kind,
                &manifest_row.bytes_inline,
                &manifest_row.external_ref,
                &manifest_row.size_bytes,
                &media_type_null,
            ],
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("seal_stream manifest insert: {e}"))
        })?;

        // 4. Stamp sealed_at on the stream's index rows (informational).
        tx.execute(
            "UPDATE cirislens.federation_stream_chunks \
                SET sealed_at = NOW() \
              WHERE stream_id = $1",
            &[&stream_id],
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("seal_stream sealed_at: {e}"))
        })?;

        tx.commit().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("seal_stream commit: {e}"))
        })?;
        Ok(manifest_row.sha256)
    }

    async fn latest_stream_sth(
        &self,
        stream_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::federation::BlobError>
    {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let row_opt = client
            .query_opt(
                "SELECT tree_size, root_hash, signed_at, signature_blob, witness_signatures \
                   FROM cirislens.federation_stream_sth \
                  WHERE stream_id = $1 \
                  ORDER BY tree_size DESC \
                  LIMIT 1",
                &[&stream_id],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("latest_stream_sth select: {e}"))
            })?;
        let Some(row) = row_opt else {
            return Ok(None);
        };
        let tree_size_i64: i64 =
            row.safe_get_with("tree_size", crate::federation::BlobError::Backend)?;
        let tree_size = u64::try_from(tree_size_i64).map_err(|_| {
            crate::federation::BlobError::Backend("latest_stream_sth: negative tree_size".into())
        })?;
        let root_vec: Vec<u8> =
            row.safe_get_with("root_hash", crate::federation::BlobError::Backend)?;
        let root_hash = crate::federation::stream_sth::root_hash_from_bytes(&root_vec)?;
        let signed_at: chrono::DateTime<chrono::Utc> =
            row.safe_get_with("signed_at", crate::federation::BlobError::Backend)?;
        let signature_blob: Vec<u8> =
            row.safe_get_with("signature_blob", crate::federation::BlobError::Backend)?;
        let signature = crate::federation::stream_sth::deserialize_signature(&signature_blob)?;
        let witness_value: serde_json::Value =
            row.safe_get_with("witness_signatures", crate::federation::BlobError::Backend)?;
        let witness_signatures = crate::federation::stream_sth::deserialize_witness_signatures(
            &witness_value.to_string(),
        )?;
        Ok(Some(ciris_verify_core::transparency::SignedTreeHead {
            log_id: crate::federation::stream_sth::log_id_for_stream(stream_id),
            tree_size,
            root_hash,
            // v62.0.0 (PIN-fix2) — the stored instant, into Verify's.
            timestamp: crate::verify::utc::to_verify(signed_at).map_err(|e| {
                crate::federation::BlobError::Backend(format!("latest_stream_sth: {e}"))
            })?,
            signature,
            witness_signatures,
        }))
    }

    async fn stream_inclusion_proof(
        &self,
        stream_id: &str,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Option<ciris_verify_core::transparency::MerkleProof>, crate::federation::BlobError>
    {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let chunk_hashes = pg_load_stream_chunk_hashes(&client, stream_id).await?;
        crate::federation::stream_sth::inclusion_proof(&chunk_hashes, leaf_index, tree_size)
    }

    async fn stream_consistency_proof(
        &self,
        stream_id: &str,
        from_size: u64,
        to_size: u64,
    ) -> Result<
        Option<ciris_verify_core::transparency::ConsistencyProof>,
        crate::federation::BlobError,
    > {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let chunk_hashes = pg_load_stream_chunk_hashes(&client, stream_id).await?;
        crate::federation::stream_sth::consistency_proof(&chunk_hashes, from_size, to_size)
    }

    async fn put_delivery_receipt(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::BlobError> {
        crate::federation::blob_admit::put_delivery_receipt_planned(self, receipt).await
    }

    async fn list_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<Vec<crate::federation::stream_receipt::DeliveryReceipt>, crate::federation::BlobError>
    {
        Ok(self
            .list_stored_delivery_receipts_for(stream_id, limit)
            .await?
            .into_iter()
            .map(|s| s.receipt)
            .collect())
    }

    async fn list_stored_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<
        Vec<crate::federation::stream_receipt::StoredDeliveryReceipt>,
        crate::federation::BlobError,
    > {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let rows = client
            .query(
                "SELECT subscriber_key_id, epoch, k, chunk_root, signature_blob, received_at \
                   FROM cirislens.federation_stream_delivery_receipts \
                  WHERE stream_id = $1 \
                  ORDER BY k ASC, subscriber_key_id ASC \
                  LIMIT $2",
                &[&stream_id, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "list_stored_delivery_receipts_for query: {e}"
                ))
            })?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let subscriber_key_id: String =
                row.safe_get_with("subscriber_key_id", crate::federation::BlobError::Backend)?;
            let epoch_i64: i64 =
                row.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
            let k_i64: i64 = row.safe_get_with("k", crate::federation::BlobError::Backend)?;
            let root_vec: Vec<u8> =
                row.safe_get_with("chunk_root", crate::federation::BlobError::Backend)?;
            let signature_blob: Vec<u8> =
                row.safe_get_with("signature_blob", crate::federation::BlobError::Backend)?;
            let received_at: chrono::DateTime<chrono::Utc> =
                row.safe_get_with("received_at", crate::federation::BlobError::Backend)?;
            let chunk_root = crate::federation::stream_sth::root_hash_from_bytes(&root_vec)?;
            let composite_signature =
                crate::federation::stream_receipt::stored_receipt_composite(signature_blob)?;
            let receipt = crate::federation::stream_receipt::DeliveryReceipt {
                stream_id: stream_id.to_string(),
                subscriber_key_id,
                epoch: u64::try_from(epoch_i64).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "list_stored_delivery_receipts_for: negative epoch".into(),
                    )
                })?,
                k: u64::try_from(k_i64).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "list_stored_delivery_receipts_for: negative k".into(),
                    )
                })?,
                chunk_root,
                composite_signature,
            };
            out.push(crate::federation::stream_receipt::StoredDeliveryReceipt {
                receipt,
                received_at,
            });
        }
        Ok(out)
    }

    async fn get_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobBody>, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = sha256.to_vec();
        // v3.4.0 (CIRISPersist#123) — single UPDATE … RETURNING to
        // bump the access tracker AND fetch the row in one
        // round-trip. NULL row_opt = blob absent.
        let row_opt = client
            .query_opt(
                "UPDATE cirislens.federation_blobs \
                    SET access_count = access_count + 1, \
                        last_accessed_at = NOW() \
                  WHERE sha256 = $1 \
                  RETURNING storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                            crypto_tier",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_blob update+select: {e}"))
            })?;
        let Some(row) = row_opt else {
            return Ok(None);
        };
        let storage_kind: String =
            row.safe_get_with("storage_kind", crate::federation::BlobError::Backend)?;
        let crypto_tier: String =
            row.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
        match storage_kind.as_str() {
            "inline" => {
                let bytes: Vec<u8> =
                    row.safe_get_with("bytes_inline", crate::federation::BlobError::Backend)?;
                Ok(Some(crate::federation::BlobBody::Inline(bytes)))
            }
            // #832 (§12.2 / I33) — a SEALED manifest is opaque at the storage
            // layer: the tier COLUMN says the bytes are an envelope, so hand
            // them out as inline bytes for a relay to forward. Only the read
            // door opens them. Dispatch is on the column, never the bytes.
            "chunk_dag" if crypto_tier != "plaintext" => {
                let bytes: Vec<u8> =
                    row.safe_get_with("bytes_inline", crate::federation::BlobError::Backend)?;
                Ok(Some(crate::federation::BlobBody::Inline(bytes)))
            }
            // v4.1 (Cut B) — parse the JCS manifest from bytes_inline.
            "chunk_dag" => {
                let manifest_bytes: Vec<u8> =
                    row.safe_get_with("bytes_inline", crate::federation::BlobError::Backend)?;
                let manifest =
                    crate::federation::blobs::ChunkManifest::from_manifest_bytes(&manifest_bytes)?;
                Ok(Some(crate::federation::BlobBody::ChunkDag(manifest)))
            }
            "s3" | "external_url" => {
                let uri: String =
                    row.safe_get_with("external_ref", crate::federation::BlobError::Backend)?;
                let size_bytes_i64: i64 =
                    row.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
                let size_bytes = u64::try_from(size_bytes_i64).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "size_bytes column went negative — schema CHECK violated".into(),
                    )
                })?;
                let media_type: Option<String> =
                    row.safe_get_with("media_type", crate::federation::BlobError::Backend)?;
                Ok(Some(crate::federation::BlobBody::External(
                    crate::federation::ExternalRef {
                        uri,
                        size_bytes,
                        media_type,
                    },
                )))
            }
            other => Err(crate::federation::BlobError::Backend(format!(
                "unknown storage_kind: {other}"
            ))),
        }
    }

    async fn get_blob_range(
        &self,
        sha256: &[u8; 32],
        range_start: u64,
        range_end_inclusive: u64,
    ) -> Result<Option<crate::federation::BlobRange>, crate::federation::BlobError> {
        // v4.1 (CIRISPersist#142, Cut A) — byte-range read, RFC 9110
        // §14.4 semantics. Inline → server-side `substring(... FROM ..
        // FOR ..)` (no full-buffer load). External → the ref + clamped
        // range; persist NEVER dereferences the URI.
        if range_start > range_end_inclusive {
            return Err(crate::federation::BlobError::InvalidArgument(
                "range_start > range_end".into(),
            ));
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = sha256.to_vec();
        // 1. UPDATE … RETURNING to bump the access tracker AND fetch the
        //    row head (storage_kind + size + external metadata) in one
        //    round-trip. NULL row_opt = blob absent.
        let row_opt = client
            .query_opt(
                "UPDATE cirislens.federation_blobs \
                    SET access_count = access_count + 1, \
                        last_accessed_at = NOW() \
                  WHERE sha256 = $1 \
                  RETURNING storage_kind, size_bytes, external_ref, media_type, crypto_tier",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_blob_range update+select: {e}"))
            })?;
        let Some(row) = row_opt else {
            return Ok(None);
        };
        let storage_kind: String =
            row.safe_get_with("storage_kind", crate::federation::BlobError::Backend)?;
        let crypto_tier: String =
            row.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
        // #832 (§12.2 / I33) — a sealed manifest row is opaque bytes at this
        // layer (its size_bytes IS the envelope length); serve a substring
        // exactly as for an inline row. Decided by the tier COLUMN. This
        // path never decrypts (I36).
        let opaque_manifest = storage_kind == "chunk_dag" && crypto_tier != "plaintext";
        let dispatch_kind = if opaque_manifest {
            "inline"
        } else {
            storage_kind.as_str()
        };
        let size_bytes_i64: i64 =
            row.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
        let size = u64::try_from(size_bytes_i64).map_err(|_| {
            crate::federation::BlobError::Backend(
                "size_bytes column went negative — schema CHECK violated".into(),
            )
        })?;
        // 2. range_start at/past size → RangeNotSatisfiable.
        if range_start >= size {
            return Err(crate::federation::BlobError::RangeNotSatisfiable { range_start, size });
        }
        // 3. Clamp the inclusive end to size-1.
        let end = range_end_inclusive.min(size - 1);
        let len = end - range_start + 1; // >= 1
        match dispatch_kind {
            "inline" => {
                // Server-side substring — PG `substring` is 1-indexed, so
                // FROM = range_start + 1. NEVER loads the whole
                // bytes_inline column. PG `substring(bytea FROM int FOR
                // int)` infers the position args as int4, so bind i32 (not
                // i64 → int8, which fails parameter serialization). Inline
                // blobs are bounded by MAX_BODY_BYTES (16 MiB), so the
                // positions always fit i32.
                let from_i32 = i32::try_from(range_start + 1).map_err(|_| {
                    crate::federation::BlobError::Backend("range_start exceeds i32".into())
                })?;
                let for_i32 = i32::try_from(len).map_err(|_| {
                    crate::federation::BlobError::Backend("range length exceeds i32".into())
                })?;
                let slice_row = client
                    .query_one(
                        "SELECT substring(bytes_inline FROM $2 FOR $3) AS slice \
                             FROM cirislens.federation_blobs WHERE sha256 = $1",
                        &[&sha_vec, &from_i32, &for_i32],
                    )
                    .await
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!("get_blob_range substr: {e}"))
                    })?;
                let slice: Vec<u8> =
                    slice_row.safe_get_with("slice", crate::federation::BlobError::Backend)?;
                Ok(Some(crate::federation::BlobRange::Inline(slice)))
            }
            // v4.1 (Cut B) — chunk DAG: pull the manifest, walk the
            // prefix-sum, fetch + slice the covering chunk(s).
            "chunk_dag" => {
                let manifest_row = client
                    .query_one(
                        "SELECT bytes_inline FROM cirislens.federation_blobs WHERE sha256 = $1",
                        &[&sha_vec],
                    )
                    .await
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!(
                            "get_blob_range chunk_dag manifest fetch: {e}"
                        ))
                    })?;
                let manifest_bytes: Vec<u8> = manifest_row
                    .safe_get_with("bytes_inline", crate::federation::BlobError::Backend)?;
                let manifest =
                    crate::federation::blobs::ChunkManifest::from_manifest_bytes(&manifest_bytes)?;
                let assembled = crate::federation::blobs::assemble_chunk_dag_range(
                    self,
                    &manifest,
                    range_start,
                    end,
                )
                .await?;
                Ok(Some(crate::federation::BlobRange::Inline(assembled)))
            }
            "s3" | "external_url" => {
                let uri: String =
                    row.safe_get_with("external_ref", crate::federation::BlobError::Backend)?;
                let media_type: Option<String> =
                    row.safe_get_with("media_type", crate::federation::BlobError::Backend)?;
                Ok(Some(crate::federation::BlobRange::External {
                    external_ref: crate::federation::ExternalRef {
                        uri,
                        size_bytes: size,
                        media_type,
                    },
                    range_start,
                    range_end_inclusive: end,
                }))
            }
            other => Err(crate::federation::BlobError::Backend(format!(
                "unknown storage_kind: {other}"
            ))),
        }
    }

    async fn has_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        let sha_vec = sha256.to_vec();
        // v3.4.0 (CIRISPersist#123) — UPDATE … RETURNING also serves
        // as existence check. RETURNING 1 returns 0 rows when no row
        // matches; the access-count bump happens iff the row exists.
        let row_opt = client
            .query_opt(
                "UPDATE cirislens.federation_blobs \
                    SET access_count = access_count + 1, \
                        last_accessed_at = NOW() \
                  WHERE sha256 = $1 \
                  RETURNING 1::int4 AS one",
                &[&sha_vec],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("has_blob query: {e}")))?;
        Ok(row_opt.is_some())
    }

    // v3.5.2 (CIRISPersist#130) — local-truth holder query, no freshness
    // window. See the trait docstring for the split with `list_holders`.

    async fn evict_actor(
        &self,
        _attesting_key_id: &str,
        _signer: &crate::signing::LocalSigner,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::BlobError::Backend(
            "evict_actor: not re-sourced in v62 (unsupported)".to_owned(),
        ))
    }
}

/// #832 / #838 — one stream index row joined to its chunk row, as
/// `stream_chunks` and `stream_chunk_at` read it, into the shared ref. The
/// tier string is the row's word; an unknown one is corruption.
fn pg_stream_chunk_ref(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::StreamChunkRef, crate::federation::BlobError> {
    let seq: i64 = r.safe_get_with("seq", crate::federation::BlobError::Backend)?;
    let sha_vec: Vec<u8> = r.safe_get_with("chunk_sha", crate::federation::BlobError::Backend)?;
    if sha_vec.len() != 32 {
        return Err(crate::federation::BlobError::Backend(format!(
            "stream_chunks: chunk_sha is {} bytes, expected 32",
            sha_vec.len()
        )));
    }
    let mut chunk_sha = [0u8; 32];
    chunk_sha.copy_from_slice(&sha_vec);
    let epoch: i64 = r.safe_get_with("epoch", crate::federation::BlobError::Backend)?;
    let size: i64 = r.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
    let plain: i64 = r.safe_get_with(
        "plaintext_size_bytes",
        crate::federation::BlobError::Backend,
    )?;
    let tier: String = r.safe_get_with("crypto_tier", crate::federation::BlobError::Backend)?;
    let cohort_scope: String =
        r.safe_get_with("cohort_scope", crate::federation::BlobError::Backend)?;
    let crypto_tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&tier)
        .ok_or_else(|| {
            crate::federation::BlobError::Backend(format!(
                "stream_chunks: chunk row carries unknown tier {tier:?}"
            ))
        })?;
    Ok(crate::federation::StreamChunkRef {
        seq: seq.max(0) as u64,
        chunk_sha,
        epoch: epoch.max(0) as u64,
        size_bytes: size.max(0) as u64,
        plaintext_size: plain.max(0) as u64,
        crypto_tier,
        cohort_scope,
    })
}

/// v4.1 (CIRISPersist#142, Cut C1b) — load a stream's chunk hashes in
/// `seq ASC` order (the leaves of the stream's RFC 6962 log). Shared by
/// `put_stream_sth` (the anti-equivocation gate) and the proof methods.
async fn pg_load_stream_chunk_hashes(
    client: &deadpool_postgres::Object,
    stream_id: &str,
) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
    let rows = client
        .query(
            "SELECT chunk_sha FROM cirislens.federation_stream_chunks \
              WHERE stream_id = $1 ORDER BY seq ASC",
            &[&stream_id],
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("load stream chunk hashes: {e}"))
        })?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let sha_vec: Vec<u8> =
            r.safe_get_with("chunk_sha", crate::federation::BlobError::Backend)?;
        out.push(crate::federation::stream_sth::root_hash_from_bytes(
            &sha_vec,
        )?);
    }
    // v52.0.0 (#953) — no stream rows, and the id names an inline blob this
    // node holds: the log is that blob's one leaf.
    if out.is_empty() {
        if let Some(sha) = crate::federation::stream_sth::inline_blob_of_stream_id(stream_id) {
            let row = client
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM cirislens.federation_blobs \
                      WHERE sha256 = $1 AND storage_kind = 'inline')",
                    &[&sha.to_vec()],
                )
                .await
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("load inline blob leaf: {e}"))
                })?;
            let held: bool = row.safe_get_with(0usize, crate::federation::BlobError::Backend)?;
            if held {
                out.push(sha);
            }
        }
    }
    Ok(out)
}

// ─── Eviction sweeper helpers (v3.4.0, CIRISPersist#123) ───────────

impl PostgresBackend {
    /// v3.4.0 (CIRISPersist#123) — fetch the next `limit` eviction
    /// candidates ordered ASC by the full decay-weighted score
    /// `(access_count + 1) * exp(-ln(2) * Δt_secs / half_life_secs)`.
    /// Postgres ships `exp()` and `ln()` in its math stdlib, so the
    /// full ranking lives in SQL — single round-trip, no Rust-side
    /// re-sort.
    ///
    /// The `+1` matches [`crate::federation::EvictionDecay::score`]
    /// so SQL- and Rust-side rankings agree on the same tie-break.
    pub async fn sweep_candidates(
        &self,
        limit: i64,
        half_life_days: f64,
    ) -> Result<Vec<crate::federation::EvictionCandidate>, crate::federation::BlobError> {
        let half_life_secs = half_life_days.max(f64::EPSILON) * 86_400.0;
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("pool get: {e}")))?;
        let rows = client
            .query(
                "SELECT sha256, size_bytes, access_count, last_accessed_at, media_type, \
                        author_key_id \
                 FROM cirislens.federation_blobs \
                 ORDER BY \
                   (access_count + 1)::float8 * \
                   exp(-ln(2.0) * \
                       EXTRACT(EPOCH FROM (NOW() - last_accessed_at))::float8 / $1::float8) \
                   ASC, \
                   last_accessed_at ASC \
                 LIMIT $2",
                &[&half_life_secs, &limit],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("sweep_candidates query: {e}"))
            })?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let sha_vec: Vec<u8> =
                row.safe_get_with("sha256", crate::federation::BlobError::Backend)?;
            if sha_vec.len() != 32 {
                continue;
            }
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&sha_vec);
            let size_bytes: i64 =
                row.safe_get_with("size_bytes", crate::federation::BlobError::Backend)?;
            let access_count: i64 =
                row.safe_get_with("access_count", crate::federation::BlobError::Backend)?;
            let last_accessed_at: chrono::DateTime<chrono::Utc> =
                row.safe_get_with("last_accessed_at", crate::federation::BlobError::Backend)?;
            let media_type: Option<String> =
                row.safe_get_with("media_type", crate::federation::BlobError::Backend)?;
            let author_key_id: Option<String> =
                row.safe_get_with("author_key_id", crate::federation::BlobError::Backend)?;
            out.push(crate::federation::EvictionCandidate {
                sha256: sha,
                size_bytes: size_bytes.max(0) as u64,
                access_count: access_count.max(0) as u64,
                last_accessed_at,
                // #846 (§5): provenance is the ROW's author (V144),
                // classified Engine-side by `is_proxy_content`.
                author_key_id,
                // v13.0.0 (§Q B5, #370): the corpus-class token the
                // Engine matches against the installed pinned_class set.
                media_type,
            });
        }
        Ok(out)
    }

    /// v13.0.0 (§Q B5 / CIRISPersist#370) — total bytes currently held by
    /// blobs whose `media_type` is one of `media_types` (the installed
    /// `pinned_class` set). This is the §Q "consumption accounting is
    /// edge-internal — recomputed from held content" number the sweep uses
    /// to hold the `pin_reserve_bytes` floor; it is NEVER taken from the
    /// wire. Empty set ⇒ 0.
    pub async fn pinned_blob_bytes(
        &self,
        media_types: &[String],
    ) -> Result<u64, crate::federation::BlobError> {
        if media_types.is_empty() {
            return Ok(0);
        }
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("pool get: {e}")))?;
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT AS total \
                 FROM cirislens.federation_blobs WHERE media_type = ANY($1)",
                &[&media_types],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("pinned_blob_bytes query: {e}"))
            })?;
        let total: i64 = row.safe_get_with("total", crate::federation::BlobError::Backend)?;
        Ok(total.max(0) as u64)
    }

    /// v3.4.0 (CIRISPersist#123) — delete one `federation_blobs` row
    /// by SHA. Returns `true` iff a row was removed.
    pub async fn delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Never).await
    }

    /// v62.0.0 (wave T2) — [`Self::delete_blob`] unless a `custody:ack:v1`
    /// `here` row cites the blob, judged in the same transaction (see the
    /// sqlite twin).
    pub async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Claimed)
            .await
    }

    async fn delete_blob_guarded(
        &self,
        sha256: &[u8; 32],
        keep: KeepBlobWhere,
    ) -> Result<bool, crate::federation::BlobError> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("pool get: {e}")))?;
        let sha_vec = sha256.to_vec();
        // v43.0.0 (§11.5, I19) — the epoch binding dies with the blob, in one
        // transaction; v53.0.0 (CIRISEdge#763) the at-rest key grants do not
        // (an eviction removes bytes, not keys — see the sqlite twin).
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("delete_blob tx: {e}")))?;
        // v62.0.0 (wave T2) — the guard and the delete are one transaction:
        // a claim committed before the guard keeps the bytes. A claim that
        // commits after it re-stores its own bytes (`put_blob`).
        if keep == KeepBlobWhere::Claimed {
            let sha_hex = hex::encode(sha256);
            let claimed: bool = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM cirislens.federation_attestations \
                      WHERE dimension COLLATE \"C\" = $1 \
                        AND (attestation_envelope::jsonb->'evidence_refs'->>0) = $2 \
                        AND (attestation_envelope::jsonb->>'custody_state') = 'here')",
                    &[
                        &crate::federation::custody_ack::CUSTODY_ACK_DIMENSION,
                        &sha_hex,
                    ],
                )
                .await
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("delete_blob claim guard: {e}"))
                })?
                .safe_get_with::<bool, _, _, _>(0, crate::federation::BlobError::Backend)?;
            if claimed {
                return Ok(false);
            }
        }
        if keep == KeepBlobWhere::Stated {
            let stated: bool = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM cirislens.ceg_statements WHERE address = $1 \
                      AND family <> $2)",
                    &[
                        &format!("sha256:{}", hex::encode(sha256)),
                        &super::backend::custody_family(),
                    ],
                )
                .await
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("delete_blob row guard: {e}"))
                })?
                .safe_get_with::<bool, _, _, _>(0, crate::federation::BlobError::Backend)?;
            if stated {
                return Ok(false);
            }
        }
        // v52.0.0 (#954) — a v3 root's children die with it (see the sqlite
        // twin); v55.0.0 (CIRISPersist#1058) only those no other held root
        // relates, and the relation stays (the purge plane's child -> root
        // walk, I835).
        let children: Vec<Vec<u8>> = tx
            .query(
                "SELECT mc.child_sha256 FROM cirislens.federation_manifest_children mc \
                  WHERE mc.root_sha256 = $1 \
                    AND NOT EXISTS (SELECT 1 FROM cirislens.federation_manifest_children o \
                                      JOIN cirislens.federation_blobs b \
                                        ON b.sha256 = o.root_sha256 \
                                     WHERE o.child_sha256 = mc.child_sha256 \
                                       AND o.root_sha256 <> $1)",
                &[&sha_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("delete_blob children: {e}"))
            })?
            .iter()
            .map(|r| r.safe_get_with("child_sha256", crate::federation::BlobError::Backend))
            .collect::<Result<_, _>>()?;
        for sha in children.iter().chain(std::iter::once(&sha_vec)) {
            tx.execute(
                "DELETE FROM cirislens.federation_community_blob_epoch WHERE at_rest_sha256 = $1",
                &[sha],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("delete_blob satellites: {e}"))
            })?;
        }
        for sha in &children {
            tx.execute(
                "DELETE FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[sha],
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("delete_blob child: {e}"))
            })?;
        }
        // v54.0.0 (#995 row 4) — the rooms die with the row.
        tx.execute(
            "DELETE FROM cirislens.federation_blob_associations WHERE sha256 = $1",
            &[&sha_vec],
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("delete_blob associations: {e}"))
        })?;
        let n = tx
            .execute(
                "DELETE FROM cirislens.federation_blobs WHERE sha256 = $1",
                &[&sha_vec],
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("delete_blob: {e}")))?;
        tx.commit().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("delete_blob commit: {e}"))
        })?;
        Ok(n > 0)
    }
}

// ─── BlackholeRules impl (v3.2.0, CIRISPersist#120) ────────────────
//
// Operator-driven per-Reticulum-identity deny-list. Sibling to the
// FederationDirectory + BlobStorage traits — different concern (a
// transport-address deny-list, not a cryptographic-identity directory),
// same backend pool.
//
// All five methods route every column read through
// `PgRowExt::safe_get_with` (pre-commit hook bans bare `row.get(`).
// `record_hit` is a single-statement UPDATE — no transaction wrap,
// commutative-counter semantic (a race between two writers is
// double-incrementing, which is the desired hot-path behavior; the
// counter is observation, not consensus).

#[async_trait::async_trait]
impl crate::federation::BlackholeRules for PostgresBackend {
    async fn blackhole_list(
        &self,
    ) -> Result<Vec<crate::federation::BlackholeRecord>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let rows = client
            .query(
                "SELECT identity_hash, until, reason, added_at, hits, persist_row_hash \
                 FROM cirislens.blackhole_rules \
                 ORDER BY added_at ASC",
                &[],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("blackhole_list: {e}")))?;
        rows.into_iter().map(pg_row_to_blackhole_record).collect()
    }

    async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let now = crate::host::clock::now();
        // Compute the would-be `persist_row_hash` for the FRESH-insert
        // arm (added_at = now). The conflict path recomputes against
        // the existing row's added_at; do that inside the SQL via a
        // RETURNING + second UPDATE? No — simpler: pre-fetch the
        // existing added_at within the same client (no transaction
        // needed since upserts are operator-scale, not hot-path).
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(|e| {
            crate::federation::Error::Backend(format!("blackhole_upsert begin tx: {e}"))
        })?;

        let identity_vec = identity_hash.to_vec();
        let existing_row = tx
            .query_opt(
                "SELECT added_at FROM cirislens.blackhole_rules \
                 WHERE identity_hash = $1",
                &[&identity_vec],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_upsert existence: {e}"))
            })?;

        let reason_owned = reason.map(str::to_owned);
        let added_at = match &existing_row {
            Some(r) => r.safe_get_with("added_at", crate::federation::Error::Backend)?,
            None => now,
        };
        let new_hash = crate::federation::blackhole::compute_blackhole_row_hash(
            identity_hash,
            &until,
            &reason_owned,
            &added_at,
        )?;

        if existing_row.is_some() {
            tx.execute(
                "UPDATE cirislens.blackhole_rules SET \
                    until = $2, reason = $3, persist_row_hash = $4 \
                 WHERE identity_hash = $1",
                &[&identity_vec, &until, &reason_owned, &new_hash],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_upsert update: {e}"))
            })?;
        } else {
            tx.execute(
                "INSERT INTO cirislens.blackhole_rules \
                    (identity_hash, until, reason, added_at, hits, persist_row_hash) \
                 VALUES ($1, $2, $3, $4, 0, $5)",
                &[&identity_vec, &until, &reason_owned, &added_at, &new_hash],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_upsert insert: {e}"))
            })?;
        }
        tx.commit().await.map_err(|e| {
            crate::federation::Error::Backend(format!("blackhole_upsert commit: {e}"))
        })?;
        Ok(())
    }

    async fn blackhole_remove(&self, identity_hash: &[u8]) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let identity_vec = identity_hash.to_vec();
        client
            .execute(
                "DELETE FROM cirislens.blackhole_rules WHERE identity_hash = $1",
                &[&identity_vec],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("blackhole_remove: {e}")))?;
        Ok(())
    }

    async fn blackhole_record_hit(
        &self,
        identity_hash: &[u8],
    ) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let identity_vec = identity_hash.to_vec();
        // Single-statement UPDATE; no transaction wrap. When no row
        // exists the rows-affected count is 0 — silent no-op.
        client
            .execute(
                "UPDATE cirislens.blackhole_rules \
                 SET hits = hits + 1 \
                 WHERE identity_hash = $1",
                &[&identity_vec],
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("blackhole_record_hit: {e}")))?;
        Ok(())
    }

    async fn blackhole_prune_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let n = client
            .execute(
                "DELETE FROM cirislens.blackhole_rules \
                 WHERE until IS NOT NULL AND until < $1",
                &[&now],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_prune_expired: {e}"))
            })?;
        Ok(n)
    }
}

/// Hydrate a `cirislens.blackhole_rules` row into a
/// [`crate::federation::BlackholeRecord`].
fn pg_row_to_blackhole_record(
    row: tokio_postgres::Row,
) -> Result<crate::federation::BlackholeRecord, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    Ok(crate::federation::BlackholeRecord {
        identity_hash: row.safe_get_with("identity_hash", mk_err)?,
        until: row.safe_get_with("until", mk_err)?,
        reason: row.safe_get_with("reason", mk_err)?,
        added_at: row.safe_get_with("added_at", mk_err)?,
        hits: row.safe_get_with("hits", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

// ─── OutboundQueue impl (v0.4.0, CIRISPersist#16) ──────────────────
//
// Postgres-backed durable substrate for CIRISEdge::send_durable().
// State-machine + ACK-matching + sweep primitives. Same architectural
// shape as FederationDirectory: trait carries the contract, this
// impl provides the postgres-specific queries.

impl crate::outbound::OutboundQueue for PostgresBackend {
    async fn enqueue_outbound(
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
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let body_sha256_vec: Vec<u8> = body_sha256.to_vec();
        let row = client
            .query_one(
                "INSERT INTO cirislens.edge_outbound_queue (\
                    sender_key_id, destination_key_id, message_type, \
                    edge_schema_version, envelope_bytes, body_sha256, \
                    body_size_bytes, status, next_attempt_after, \
                    max_attempts, ttl_seconds, requires_ack, \
                    ack_timeout_seconds\
                 ) VALUES (\
                    $1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9, $10, $11, $12\
                 ) RETURNING queue_id::text",
                &[
                    &sender_key_id,
                    &destination_key_id,
                    &message_type,
                    &edge_schema_version,
                    &envelope_bytes,
                    &body_sha256_vec,
                    &body_size_bytes,
                    &initial_next_attempt_after,
                    &max_attempts,
                    &ttl_seconds,
                    &requires_ack,
                    &ack_timeout_seconds,
                ],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("enqueue_outbound: {e}")))?;
        row.safe_get_with(0, crate::outbound::Error::Backend)
    }

    async fn claim_pending_outbound(
        &self,
        batch_size: i64,
        claim_duration_seconds: i64,
        claimed_by: &str,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let mut client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("begin tx: {e}")))?;

        // FOR UPDATE SKIP LOCKED is the multi-instance dispatch
        // primitive — concurrent workers see disjoint batches
        // (CIRISEdge OQ-06). Subquery picks claim candidates;
        // outer UPDATE marks them sending + writes claim metadata.
        let now = crate::host::clock::now();
        let claim_until = now + chrono::Duration::seconds(claim_duration_seconds);
        let rows = tx
            .query(
                "WITH picked AS (\
                    SELECT queue_id FROM cirislens.edge_outbound_queue \
                     WHERE status = 'pending' AND next_attempt_after <= $1 \
                     ORDER BY next_attempt_after ASC \
                     LIMIT $2 \
                     FOR UPDATE SKIP LOCKED\
                 ) \
                 UPDATE cirislens.edge_outbound_queue q \
                 SET status = 'sending', \
                     last_attempt_at = $1, \
                     attempt_count = attempt_count + 1, \
                     claimed_until = $3, claimed_by = $4 \
                 FROM picked \
                 WHERE q.queue_id = picked.queue_id \
                 RETURNING q.queue_id::text, sender_key_id, destination_key_id, \
                          message_type, edge_schema_version, envelope_bytes, \
                          body_sha256, body_size_bytes, status, enqueued_at, \
                          next_attempt_after, last_attempt_at, transport_delivered_at, \
                          delivered_at, abandoned_at, abandoned_reason, attempt_count, \
                          max_attempts, ttl_seconds, last_error_class, last_error_detail, \
                          last_transport, requires_ack, ack_timeout_seconds, \
                          ack_envelope_bytes, ack_received_at, claimed_until, claimed_by",
                &[&now, &batch_size, &claim_until, &claimed_by],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("claim_pending_outbound: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("commit claim: {e}")))?;

        rows.into_iter().map(pg_row_to_outbound_row).collect()
    }

    async fn mark_transport_delivered(
        &self,
        queue_id: &crate::outbound::QueueId,
        transport: &str,
    ) -> Result<(), crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        // Branch on requires_ack within the SQL: 'delivered' immediately
        // when no ACK required; 'awaiting_ack' otherwise. CHECK
        // constraints enforce delivered_at correctness on terminal.
        // v54.0.0 (#996, found by I577) — `$1` is CAST: inside the CASE
        // Postgres deduced it as text against the timestamptz column above
        // ("inconsistent types deduced for parameter $1"), so this door
        // failed on every call on postgres and no row ever left `sending`.
        let n = client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = CASE WHEN requires_ack THEN 'awaiting_ack' ELSE 'delivered' END, \
                     transport_delivered_at = $1::timestamptz, \
                     delivered_at = CASE WHEN requires_ack THEN NULL ELSE $1::timestamptz END, \
                     last_transport = $2, \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = $3::text::uuid AND status = 'sending'",
                &[&now, &transport, &queue_id],
            )
            .await
            .map_err(|e| {
                crate::outbound::Error::Backend(format!("mark_transport_delivered: {e}"))
            })?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'sending'"
            )));
        }
        Ok(())
    }

    async fn mark_transport_failed(
        &self,
        queue_id: &crate::outbound::QueueId,
        error_class: &str,
        error_detail: &str,
        transport: &str,
        next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::OutboundFailureOutcome, crate::outbound::Error> {
        let mut client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("begin tx: {e}")))?;

        // Read current state to decide retry vs abandon. Lock the
        // row so concurrent dispatcher workers can't race.
        let row = tx
            .query_opt(
                "SELECT attempt_count, max_attempts, enqueued_at, ttl_seconds \
                 FROM cirislens.edge_outbound_queue \
                 WHERE queue_id = $1::text::uuid AND status = 'sending' \
                 FOR UPDATE",
                &[&queue_id],
            )
            .await
            .map_err(|e| {
                crate::outbound::Error::Backend(format!("mark_transport_failed lookup: {e}"))
            })?
            .ok_or_else(|| {
                crate::outbound::Error::InvalidTransition(format!(
                    "queue_id {queue_id} not in 'sending'"
                ))
            })?;

        let mk_err = crate::outbound::Error::Backend;
        let attempt_count: i32 = row.safe_get_with(0, mk_err)?;
        let max_attempts: i32 = row.safe_get_with(1, mk_err)?;
        let enqueued_at: chrono::DateTime<chrono::Utc> = row.safe_get_with(2, mk_err)?;
        let ttl_seconds: i64 = row.safe_get_with(3, mk_err)?;

        let now = crate::host::clock::now();
        let ttl_expired = (now - enqueued_at) > chrono::Duration::seconds(ttl_seconds);
        let attempts_exhausted = attempt_count >= max_attempts;

        let outcome = if ttl_expired || attempts_exhausted {
            let reason = if ttl_expired {
                "ttl_expired"
            } else {
                "max_attempts"
            };
            tx.execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'abandoned', \
                     abandoned_at = $1, abandoned_reason = $2, \
                     last_error_class = $3, last_error_detail = $4, \
                     last_transport = $5, \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = $6::text::uuid",
                &[
                    &now,
                    &reason,
                    &error_class,
                    &error_detail,
                    &transport,
                    &queue_id,
                ],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("mark abandoned: {e}")))?;
            crate::outbound::OutboundFailureOutcome::Abandoned
        } else {
            tx.execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'pending', \
                     next_attempt_after = $1, \
                     last_error_class = $2, last_error_detail = $3, \
                     last_transport = $4, \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = $5::text::uuid",
                &[
                    &next_attempt_after,
                    &error_class,
                    &error_detail,
                    &transport,
                    &queue_id,
                ],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("mark retrying: {e}")))?;
            crate::outbound::OutboundFailureOutcome::Retrying {
                attempt: attempt_count,
            }
        };

        tx.commit().await.map_err(|e| {
            crate::outbound::Error::Backend(format!("commit mark_transport_failed: {e}"))
        })?;
        Ok(outcome)
    }

    async fn mark_replay_resolved(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        // Treat as delivered — receiver already accepted the body
        // (replay window expired before our ACK arrived). Idempotent
        // across non-terminal states.
        client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'delivered', delivered_at = $1, \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = $2::text::uuid AND status NOT IN ('delivered', 'abandoned')",
                &[&now, &queue_id],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("mark_replay_resolved: {e}")))?;
        Ok(())
    }

    async fn match_ack_to_outbound(
        &self,
        in_reply_to_sha256: &[u8; 32],
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let hash_vec: Vec<u8> = in_reply_to_sha256.to_vec();
        let row_opt = client
            .query_opt(
                "SELECT queue_id::text, sender_key_id, destination_key_id, \
                        message_type, edge_schema_version, envelope_bytes, \
                        body_sha256, body_size_bytes, status, enqueued_at, \
                        next_attempt_after, last_attempt_at, transport_delivered_at, \
                        delivered_at, abandoned_at, abandoned_reason, attempt_count, \
                        max_attempts, ttl_seconds, last_error_class, last_error_detail, \
                        last_transport, requires_ack, ack_timeout_seconds, \
                        ack_envelope_bytes, ack_received_at, claimed_until, claimed_by \
                 FROM cirislens.edge_outbound_queue \
                 WHERE body_sha256 = $1 AND status = 'awaiting_ack' \
                 LIMIT 1",
                &[&hash_vec],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("match_ack_to_outbound: {e}")))?;
        match row_opt {
            None => Ok(None),
            Some(row) => Ok(Some(pg_row_to_outbound_row(row)?)),
        }
    }

    async fn mark_ack_received(
        &self,
        queue_id: &crate::outbound::QueueId,
        ack_envelope_bytes: &[u8],
    ) -> Result<(), crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        let n = client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'delivered', \
                     ack_envelope_bytes = $1, ack_received_at = $2, \
                     delivered_at = $2 \
                 WHERE queue_id = $3::text::uuid AND status = 'awaiting_ack'",
                &[&ack_envelope_bytes, &now, &queue_id],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("mark_ack_received: {e}")))?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'awaiting_ack'"
            )));
        }
        Ok(())
    }

    async fn sweep_ack_timeouts(&self) -> Result<i64, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        // Walk awaiting_ack rows where the ack_timeout has expired.
        // Treat each as a transport failure (attempt_count++,
        // retry-or-abandon). Reschedule next_attempt_after to now +
        // 60s baseline; the retry policy is otherwise driven by
        // attempt_count vs max_attempts and enqueued_at vs ttl.
        let n = client.execute(
            "WITH timed_out AS (\
                SELECT queue_id, attempt_count, max_attempts, enqueued_at, ttl_seconds \
                FROM cirislens.edge_outbound_queue \
                WHERE status = 'awaiting_ack' \
                  AND transport_delivered_at + (ack_timeout_seconds || ' seconds')::interval < $1 \
                FOR UPDATE\
             ), \
             abandoned AS (\
                UPDATE cirislens.edge_outbound_queue q \
                SET status = 'abandoned', \
                    abandoned_at = $1, \
                    abandoned_reason = CASE \
                        WHEN ($1 - q.enqueued_at) > (q.ttl_seconds || ' seconds')::interval THEN 'ttl_expired' \
                        ELSE 'max_attempts' END, \
                    last_error_class = 'ack_timeout', \
                    last_error_detail = 'no ACK before ack_timeout_seconds expired' \
                FROM timed_out t \
                WHERE q.queue_id = t.queue_id \
                  AND (t.attempt_count >= t.max_attempts \
                       OR ($1 - t.enqueued_at) > (t.ttl_seconds || ' seconds')::interval) \
                RETURNING q.queue_id\
             ), \
             retried AS (\
                UPDATE cirislens.edge_outbound_queue q \
                SET status = 'pending', \
                    next_attempt_after = $1 + interval '60 seconds', \
                    last_error_class = 'ack_timeout', \
                    last_error_detail = 'no ACK before ack_timeout_seconds expired' \
                FROM timed_out t \
                WHERE q.queue_id = t.queue_id \
                  AND t.attempt_count < t.max_attempts \
                  AND ($1 - t.enqueued_at) <= (t.ttl_seconds || ' seconds')::interval \
                RETURNING q.queue_id\
             ) \
             SELECT (SELECT COUNT(*) FROM abandoned) + (SELECT COUNT(*) FROM retried)",
            &[&now],
        )
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("sweep_ack_timeouts: {e}")))?;
        Ok(n as i64)
    }

    async fn sweep_ttl_expired(&self) -> Result<i64, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        let n = client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'abandoned', \
                     abandoned_at = $1, \
                     abandoned_reason = 'ttl_expired', \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE status NOT IN ('delivered', 'abandoned') \
                   AND ($1 - enqueued_at) > (ttl_seconds || ' seconds')::interval",
                &[&now],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("sweep_ttl_expired: {e}")))?;
        Ok(n as i64)
    }

    async fn sweep_expired_claims(&self) -> Result<i64, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        let n = client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'pending', \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE status = 'sending' AND claimed_until < $1",
                &[&now],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("sweep_expired_claims: {e}")))?;
        Ok(n as i64)
    }

    async fn outbound_status(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let row_opt = client
            .query_opt(
                "SELECT queue_id::text, sender_key_id, destination_key_id, \
                        message_type, edge_schema_version, envelope_bytes, \
                        body_sha256, body_size_bytes, status, enqueued_at, \
                        next_attempt_after, last_attempt_at, transport_delivered_at, \
                        delivered_at, abandoned_at, abandoned_reason, attempt_count, \
                        max_attempts, ttl_seconds, last_error_class, last_error_detail, \
                        last_transport, requires_ack, ack_timeout_seconds, \
                        ack_envelope_bytes, ack_received_at, claimed_until, claimed_by \
                 FROM cirislens.edge_outbound_queue \
                 WHERE queue_id = $1::text::uuid",
                &[&queue_id],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("outbound_status: {e}")))?;
        match row_opt {
            None => Ok(None),
            Some(row) => Ok(Some(pg_row_to_outbound_row(row)?)),
        }
    }

    async fn list_outbound(
        &self,
        filter: crate::outbound::OutboundFilter,
        limit: i64,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        // Build the WHERE clause dynamically. Bind each filter param;
        // skip when None. Order by enqueued_at ASC so oldest pending
        // surfaces first.
        let mut sql = String::from(
            "SELECT queue_id::text, sender_key_id, destination_key_id, \
                    message_type, edge_schema_version, envelope_bytes, \
                    body_sha256, body_size_bytes, status, enqueued_at, \
                    next_attempt_after, last_attempt_at, transport_delivered_at, \
                    delivered_at, abandoned_at, abandoned_reason, attempt_count, \
                    max_attempts, ttl_seconds, last_error_class, last_error_detail, \
                    last_transport, requires_ack, ack_timeout_seconds, \
                    ack_envelope_bytes, ack_received_at, claimed_until, claimed_by \
             FROM cirislens.edge_outbound_queue WHERE 1=1",
        );
        let mut params: Vec<Box<dyn ToSql + Sync + Send>> = Vec::new();
        let mut idx = 1usize;
        let status_str = filter.status.map(|s| s.as_str().to_string());
        if let Some(s) = status_str.as_ref() {
            sql.push_str(&format!(" AND status = ${idx}"));
            params.push(Box::new(s.clone()));
            idx += 1;
        }
        if let Some(ref dst) = filter.destination_key_id {
            sql.push_str(&format!(" AND destination_key_id = ${idx}"));
            params.push(Box::new(dst.clone()));
            idx += 1;
        }
        if let Some(ref src) = filter.sender_key_id {
            sql.push_str(&format!(" AND sender_key_id = ${idx}"));
            params.push(Box::new(src.clone()));
            idx += 1;
        }
        if let Some(ref mt) = filter.message_type {
            sql.push_str(&format!(" AND message_type = ${idx}"));
            params.push(Box::new(mt.clone()));
            idx += 1;
        }
        if let Some(ts) = filter.enqueued_after {
            sql.push_str(&format!(" AND enqueued_at >= ${idx}"));
            params.push(Box::new(ts));
            idx += 1;
        }
        sql.push_str(&format!(" ORDER BY enqueued_at ASC LIMIT ${idx}"));
        params.push(Box::new(limit));

        let params_refs: Vec<&(dyn ToSql + Sync)> = params
            .iter()
            .map(|b| b.as_ref() as &(dyn ToSql + Sync))
            .collect();
        let rows = client
            .query(&sql, &params_refs)
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("list_outbound: {e}")))?;
        rows.into_iter().map(pg_row_to_outbound_row).collect()
    }

    async fn outbound_counts(
        &self,
    ) -> Result<
        std::collections::HashMap<crate::outbound::OutboundStatus, u64>,
        crate::outbound::Error,
    > {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let rows = client
            .query(
                "SELECT status, COUNT(*) AS n FROM cirislens.edge_outbound_queue GROUP BY status",
                &[],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("outbound_counts: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let status: String = r.safe_get_with("status", crate::outbound::Error::Backend)?;
            let n: i64 = r.safe_get_with("n", crate::outbound::Error::Backend)?;
            out.push((status, n));
        }
        crate::outbound::counts_from_rows(out)
    }

    async fn cancel_outbound(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'abandoned', \
                     abandoned_at = $1, abandoned_reason = 'operator_cancel', \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = $2::text::uuid AND status NOT IN ('delivered', 'abandoned')",
                &[&now, &queue_id],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("cancel_outbound: {e}")))?;
        Ok(())
    }

    async fn replay_abandoned(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("pool: {e}")))?;
        let now = crate::host::clock::now();
        let n = client
            .execute(
                "UPDATE cirislens.edge_outbound_queue \
                 SET status = 'pending', \
                     attempt_count = 0, \
                     next_attempt_after = $1, \
                     abandoned_at = NULL, abandoned_reason = NULL, \
                     last_error_class = NULL, last_error_detail = NULL \
                 WHERE queue_id = $2::text::uuid AND status = 'abandoned'",
                &[&now, &queue_id],
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("replay_abandoned: {e}")))?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'abandoned'"
            )));
        }
        Ok(())
    }
}

/// v0.4.0 (CIRISPersist#16) — Convert a postgres row from
/// `cirislens.edge_outbound_queue` to OutboundRow. Used by every
/// read path (claim, status, list, match_ack).
fn pg_row_to_outbound_row(
    row: tokio_postgres::Row,
) -> Result<crate::outbound::OutboundRow, crate::outbound::Error> {
    use crate::outbound::{AbandonedReason, OutboundStatus};
    // v0.5.4 (CIRISPersist#28) — typed NULL-safety via safe_get_with;
    // outbound::Error::Backend swallows the deserialize message.
    let mk_err = crate::outbound::Error::Backend;
    let status_str: String = row.safe_get_with("status", crate::outbound::Error::Backend)?;
    let status = OutboundStatus::from_wire_str(&status_str).ok_or_else(|| {
        crate::outbound::Error::Backend(format!(
            "unknown status in edge_outbound_queue: {status_str}"
        ))
    })?;
    let abandoned_reason_str: Option<String> =
        row.safe_get_with("abandoned_reason", crate::outbound::Error::Backend)?;
    let abandoned_reason = match abandoned_reason_str.as_deref() {
        Some(s) => Some(AbandonedReason::from_wire_str(s).ok_or_else(|| {
            crate::outbound::Error::Backend(format!("unknown abandoned_reason: {s}"))
        })?),
        None => None,
    };
    let body_sha256_vec: Vec<u8> =
        row.safe_get_with("body_sha256", crate::outbound::Error::Backend)?;
    if body_sha256_vec.len() != 32 {
        return Err(crate::outbound::Error::Backend(format!(
            "body_sha256 wrong length: {} (expected 32)",
            body_sha256_vec.len()
        )));
    }
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(&body_sha256_vec);

    Ok(crate::outbound::OutboundRow {
        queue_id: row.safe_get_with("queue_id", mk_err)?,
        sender_key_id: row.safe_get_with("sender_key_id", mk_err)?,
        destination_key_id: row.safe_get_with("destination_key_id", mk_err)?,
        message_type: row.safe_get_with("message_type", mk_err)?,
        edge_schema_version: row.safe_get_with("edge_schema_version", mk_err)?,
        envelope_bytes: row.safe_get_with("envelope_bytes", mk_err)?,
        body_sha256,
        body_size_bytes: row.safe_get_with("body_size_bytes", mk_err)?,
        status,
        enqueued_at: row.safe_get_with("enqueued_at", mk_err)?,
        next_attempt_after: row.safe_get_with("next_attempt_after", mk_err)?,
        last_attempt_at: row.safe_get_with("last_attempt_at", mk_err)?,
        transport_delivered_at: row.safe_get_with("transport_delivered_at", mk_err)?,
        delivered_at: row.safe_get_with("delivered_at", mk_err)?,
        abandoned_at: row.safe_get_with("abandoned_at", mk_err)?,
        abandoned_reason,
        attempt_count: row.safe_get_with("attempt_count", mk_err)?,
        max_attempts: row.safe_get_with("max_attempts", mk_err)?,
        ttl_seconds: row.safe_get_with("ttl_seconds", mk_err)?,
        last_error_class: row.safe_get_with("last_error_class", mk_err)?,
        last_error_detail: row.safe_get_with("last_error_detail", mk_err)?,
        last_transport: row.safe_get_with("last_transport", mk_err)?,
        requires_ack: row.safe_get_with("requires_ack", mk_err)?,
        ack_timeout_seconds: row.safe_get_with("ack_timeout_seconds", mk_err)?,
        ack_envelope_bytes: row.safe_get_with("ack_envelope_bytes", mk_err)?,
        ack_received_at: row.safe_get_with("ack_received_at", mk_err)?,
        claimed_until: row.safe_get_with("claimed_until", mk_err)?,
        claimed_by: row.safe_get_with("claimed_by", mk_err)?,
    })
}

/// v56.0.0 (CIRISPersist#1001) — the typed bounded read's one statement
/// ([`render_sql`](crate::federation::attestation_query::render_sql)) on any
/// client: the directory's executor, and the delegation-cycle gate's walk on
/// the transaction that holds its advisory lock (I602).
async fn pg_execute_attestation_query<C>(
    client: &C,
    q: &crate::federation::attestation_query::AttestationQuery,
) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    use crate::federation::attestation_query::{render_sql, Dialect};
    let stmt = render_sql(
        q,
        Dialect::Postgres,
        "cirislens.federation_attestations",
        PG_ATTESTATION_COLUMNS,
    );
    let params = pg_params(stmt.binds);
    let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
        params.iter().map(|p| p.as_ref() as _).collect();
    let rows = client
        .query(&stmt.sql, &params_ref[..])
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("execute_attestation_query: {e}"))
        })?;
    let bytes = pg_envelope_bytes(&rows);
    let rows = rows
        .into_iter()
        .map(pg_row_to_attestation)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(crate::federation::attestation_query::QueryRows {
        rows,
        bytes,
        backend: crate::observe::StoreBackend::Postgres,
    })
}

/// v54.0.0 (Codex on PR #1050) — the seed that namespaces the
/// `signed_wire_index` per-record advisory lock
/// (`hashtextextended(kind || chr(31) || record_key, seed)`) away from every
/// other advisory key this crate takes. The ASCII bytes of `"wireidx"`.
const WIRE_INDEX_LOCK_SEED: i64 = 0x0077_6972_6569_6478;

/// v54.0.0 (Codex round 2 on PR #1050) — how many times one re-index writes
/// and re-reads before it reports the record as still changing. Each extra
/// pass is caused by a write that committed during the previous one, and that
/// write's own re-index follows it, so the bound is never the only repair.
const WIRE_INDEX_SETTLE_ATTEMPTS: usize = 8;

/// v21.1.0 (CIRISPersist#507b) — upsert one `(kind, content_hash) ->
/// record_key` row into `signed_wire_index`. Shared by every signed-record
/// write chokepoint's post-write hook and by `rebuild_signed_wire_index`.
/// Generic over `GenericClient` (matches `pg_project_attestation_subjects` /
/// `pg_project_consent_peer_set`) so a caller mid-transaction can pass its
/// `&Transaction` and get the upsert in the SAME commit as the primary write.
async fn pg_upsert_wire_index<C>(
    client: &C,
    kind: &str,
    content_hash: &str,
    record_key: &str,
) -> Result<(), crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    // v54.0.0 (CIRISPersist#995 row 5) — a record has ONE current content
    // hash: drop the mappings its earlier bytes left (V183 makes this a seek).
    client
        .execute(
            "DELETE FROM cirislens.signed_wire_index \
             WHERE kind = $1 AND record_key = $3 AND content_hash <> $2",
            &[&kind, &content_hash, &record_key],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("signed_wire_index prune: {e}")))?;
    client
        .execute(
            "INSERT INTO cirislens.signed_wire_index (kind, content_hash, record_key) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (kind, content_hash) DO UPDATE SET record_key = EXCLUDED.record_key",
            &[&kind, &content_hash, &record_key],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("signed_wire_index upsert: {e}")))?;
    Ok(())
}

/// v31.0.0 (CIRISPersist#645) — serialize a signature-covered envelope for a
/// **TEXT** column, byte-identically to the SQLite leg.
///
/// V122 turned every one of these columns from JSONB into TEXT. Binding a
/// `serde_json::Value` straight at a JSONB column is what let Postgres reparse
/// the envelope into `numeric` and hand back `100` where the producer wrote
/// `1e+2` — measured, and it moved `wire_index::content_hash_of`. Going through
/// `to_string` here is the whole fix on the write side: the bytes stored are
/// the bytes `serde_json` produces, which is exactly what SQLite has always
/// stored, so identical input yields identical rows on both backends.
fn pg_envelope_text(
    value: &serde_json::Value,
    column: &str,
) -> Result<String, crate::federation::Error> {
    serde_json::to_string(value)
        .map_err(|e| crate::federation::Error::Backend(format!("{column} encode: {e}")))
}

/// The read half of [`pg_envelope_text`] — parse a TEXT envelope column back
/// into the `Value` the read surface returns. Tolerates the pre-V122 rendering
/// (`jsonb::text` spacing and key order): the parse normalizes both, so a
/// legacy row and a freshly written one yield the identical `Value` and hence
/// the identical content hash. What it cannot restore is a number token the
/// old JSONB column already rewrote — see V122.
fn pg_envelope_value(
    text: &str,
    column: &str,
) -> Result<serde_json::Value, crate::federation::Error> {
    serde_json::from_str(text)
        .map_err(|e| crate::federation::Error::Backend(format!("{column} decode: {e}")))
}

// v0.5.4 (CIRISPersist#28) — three federation directory row decoders
// were infallible; bumped to Result<_, federation::Error> so a NULL in
// any column surfaces as a typed Backend error instead of a panic.
// Call sites collect via `::<Result<Vec<_>, _>>()`.
fn pg_row_to_key_record(
    row: tokio_postgres::Row,
) -> Result<crate::federation::KeyRecord, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let original_content_hash: Vec<u8> = row.safe_get_with("original_content_hash", mk_err)?;
    // v1.3.0 (CIRISPersist#46): `roles` column is TEXT[] on PG; NULL
    // / absent column maps to empty Vec. `safe_get_with` returns
    // Option<Vec<String>> via the schema column type — when the SELECT
    // didn't include `roles`, the column lookup errors, which we
    // swallow into an empty list. SELECT statements that need the
    // roles MUST include the column explicitly.
    let roles: Vec<String> = row
        .try_get::<_, Option<Vec<String>>>("roles")
        .ok()
        .flatten()
        .unwrap_or_default();
    // v2.5.0 (CIRISPersist#102 Ask 8): attestation_evidence is JSONB
    // NULL. `try_get::<_, Option<_>>` returns Ok(None) on NULL and
    // Err on missing-column; the outer `.ok().flatten()` collapses
    // both to `None`. Older SELECTs that didn't pull the column
    // (pre-v2.5.0 read paths) just see None.
    // v62.0.0 (round 3, E7) — the edition-2 key projection binds "no
    // evidence" as JSONB `null` (`projection::attestation_evidence_of`); that
    // is `None`, not `Some(Null)` (the sqlite read agrees).
    let attestation_evidence: Option<serde_json::Value> = row
        .try_get::<_, Option<serde_json::Value>>("attestation_evidence")
        .ok()
        .flatten()
        .filter(|v| !v.is_null());
    // v13.0.0 (CIRISPersist#365, CC 3.4.7.2): consent_role is the V020
    // `TEXT NOT NULL DEFAULT 'unregistered'` column. Tolerant read
    // (matching roles/attestation_evidence above) — a SELECT that didn't
    // pull the column maps to None, and the stored 'unregistered'
    // default maps to wire None (`consent_role::wire_from_stored`).
    let consent_role: Option<String> = row
        .try_get::<_, Option<String>>("consent_role")
        .ok()
        .flatten()
        .as_deref()
        .and_then(crate::federation::types::consent_role::wire_from_stored)
        .map(str::to_owned);
    // v13.2.0 (CIRISPersist#383): additional_scrubs is the V096
    // `TEXT NOT NULL DEFAULT '[]'` column holding the 2nd..Nth anchor scrub
    // signatures as a JSON array. MUST decode the column (never Vec::new()) —
    // else a stored strict-majority canonical record reads back as 0 additional scrubs
    // and loses its quorum. Tolerant read (matching roles/consent_role above):
    // a SELECT that didn't pull the column, a NULL, or an empty/malformed
    // string all map to an empty set. SELECTs that need it MUST include it.
    let additional_scrubs: Vec<crate::federation::types::ScrubSig> = row
        .try_get::<_, Option<String>>("additional_scrubs")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Ok(crate::federation::KeyRecord {
        key_id: row.safe_get_with("key_id", mk_err)?,
        pubkey_ed25519_base64: row.safe_get_with("pubkey_ed25519_base64", mk_err)?,
        pubkey_ml_dsa_65_base64: row.safe_get_with("pubkey_ml_dsa_65_base64", mk_err)?,
        algorithm: row.safe_get_with("algorithm", mk_err)?,
        identity_type: row.safe_get_with("identity_type", mk_err)?,
        identity_ref: row.safe_get_with("identity_ref", mk_err)?,
        valid_from: row.safe_get_with("valid_from", mk_err)?,
        valid_until: row.safe_get_with("valid_until", mk_err)?,
        // v31.0.0 (#644) — TEXT since V122, decoded through the shared parser.
        registration_envelope: pg_envelope_value(
            &row.safe_get_with::<String, _, _, _>("registration_envelope", mk_err)?,
            "registration_envelope",
        )?,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.safe_get_with("scrub_signature_classical", mk_err)?,
        scrub_signature_pqc: row.safe_get_with("scrub_signature_pqc", mk_err)?,
        scrub_key_id: row.safe_get_with("scrub_key_id", mk_err)?,
        scrub_timestamp: row.safe_get_with("scrub_timestamp", mk_err)?,
        pqc_completed_at: row.safe_get_with("pqc_completed_at", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
        capability_roles: roles,
        attestation_evidence,
        consent_role,
        additional_scrubs,
    })
}

/// v56.0.0 (CIRISPersist#934 step 1) — the attestation plane's executor on
/// postgres. Storage only: the decision is
/// [`plan_put_attestation`](crate::federation::attestation_admit::plan_put_attestation).
#[async_trait::async_trait]
impl crate::federation::attestation_admit::AttestationStore for PostgresBackend {
    fn admission_cx(&self) -> crate::federation::attestation_admit::AdmissionCx<'_> {
        crate::federation::attestation_admit::AdmissionCx {
            quota: &self.peer_write_quota,
            admission_gate: self.admission_gate(),
            self_key_id: self.self_key_id(),
            schema_resolver: self.schema_resolver(),
        }
    }

    async fn attesting_identity_type(
        &self,
        key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT identity_type FROM cirislens.federation_keys WHERE key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("lookup attesting identity_type: {e}"))
            })?
            .map(|r| r.safe_get_with("identity_type", crate::federation::Error::Backend))
            .transpose()
    }

    async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        // v61 (CIRISPersist#1157) — the SAME row, by id and signed content
        // (BYTEA here; a hash that is not hex names no held row).
        let Ok(och) = hex::decode(original_content_hash) else {
            return Ok(false);
        };
        let exists = client
            .query_opt(
                "SELECT 1 AS one FROM cirislens.federation_attestations \
                 WHERE attestation_id::text = $1 \
                   AND original_content_hash = $2 \
                 LIMIT 1",
                &[&attestation_id, &och],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("dedup lookup structural composer: {e}"))
            })?;
        Ok(exists.is_some())
    }

    async fn repair_withdraws_depth(
        &self,
        attestation_id: &str,
        depth: usize,
    ) -> Result<(), crate::federation::Error> {
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .execute(
                "INSERT INTO cirislens.federation_withdraws_admission_depths \
                 (attestation_id, depth) \
                 SELECT attestation_id, $2 FROM cirislens.federation_attestations \
                  WHERE attestation_id = $1 \
                 ON CONFLICT (attestation_id) DO NOTHING",
                &[&attestation_id, &(depth as i32)],
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("withdraws depth repair: {e}")))
    }

    async fn store_planned_local_attestation(
        &self,
        planned: crate::federation::attestation_admit::PlannedLocalAttestation,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        let crate::federation::attestation_admit::PlannedLocalAttestation {
            row,
            dimension,
            replace,
            withdraws_depth,
        } = planned;
        let attesting_key_id = row.attesting_key_id.clone();
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
        if replace {
            // v45.0.0 (#871) — a replaced row's rendition leaves the V149
            // index with it (no FK: the index is keyed by the rendition's
            // digest, the row by its id).
            tx.execute(
                "DELETE FROM cirislens.blob_renditions WHERE source_attestation_id IN (\
                    SELECT attestation_id::text FROM cirislens.federation_attestations \
                     WHERE attesting_key_id = $1 AND tier = 'local' \
                       AND attestation_envelope::jsonb->>'dimension' = $2)",
                &[&attesting_key_id, &dimension],
            )
            .await
            .map_err(|e| Error::Backend(format!("local upsert rendition delete: {e}")))?;
            tx.execute(
                "DELETE FROM cirislens.federation_attestations \
                  WHERE attesting_key_id = $1 AND tier = 'local' \
                    AND attestation_envelope::jsonb->>'dimension' = $2",
                &[&attesting_key_id, &dimension],
            )
            .await
            .map_err(|e| Error::Backend(format!("local upsert delete: {e}")))?;
        }
        pg_insert_local_attestation_row(&tx, &row, withdraws_depth).await?;
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("local attestation commit: {e}")))?;
        Ok(())
    }

    async fn store_planned_hard_case(
        &self,
        planned: crate::federation::attestation_admit::PlannedHardCase,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
        pg_store_hard_case(&tx, &planned).await?;
        tx.commit()
            .await
            .map_err(|e| Error::Backend(format!("record_hard_case commit: {e}")))
    }

    async fn trace_agent_id_hash(
        &self,
        trace_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::Error;
        let client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        client
            .query_opt(
                "SELECT agent_id_hash FROM cirislens.trace_events WHERE trace_id = $1 \
                 ORDER BY event_id LIMIT 1",
                &[&trace_id],
            )
            .await
            .map_err(|e| Error::Backend(format!("trace_agent_id_hash: {e}")))?
            .map(|r| r.safe_get_with::<String, _, _, _>(0, Error::Backend))
            .transpose()
    }

    async fn set_aside_form_refused(
        &self,
        row: &crate::federation::Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        let err = |e: tokio_postgres::Error| {
            crate::federation::Error::Backend(format!("set_aside_form_refused: {e}"))
        };
        let mut client = self
            .get_client()
            .await
            .map_err(crate::store::Error::into_federation)?;
        let tx = client.transaction().await.map_err(err)?;
        let gone = tx
            .execute(
                "DELETE FROM cirislens.federation_attestations \
                 WHERE attestation_id = $1 AND persist_row_hash = $2",
                &[&row.attestation_id, &row.persist_row_hash],
            )
            .await
            .map_err(err)?;
        if gone == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO cirislens.federation_attestations_form_refused \
             (attestation_id, attesting_key_id, persist_row_hash, refused_member, \
              refused_value, refused_at) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (attestation_id) DO NOTHING",
            &[
                &row.attestation_id,
                &row.attesting_key_id,
                &row.persist_row_hash,
                &member,
                &value,
                &at,
            ],
        )
        .await
        .map_err(err)?;
        tx.commit().await.map_err(err)?;
        Ok(true)
    }
}

impl PostgresBackend {}

/// v17.4.0 — the `fa.`-aliased `federation_attestations` column list for the
/// postgres `scores` read handles (JOINed to `cirislens.attestation_subjects
/// s`). Casts match [`pg_row_to_attestation`]'s by-name reads
/// (`attestation_id::text`, `weight::float8`). Output column names are
/// unprefixed so ORDER BY / DISTINCT reference them directly.
const PG_SCORES_FA_COLS: &str = crate::federation::attestation_query::POSTGRES_FA_COLUMNS;

/// v17.4.0 — shared WHERE predicate builder for the postgres `scores` read
/// handles. Emits the subject / dimension(exact+prefix) / type / attester /
/// pqc / confidence / valid_at / window / tier / attester_filter axes plus the
/// §4.3 scope gate, over aliases `s` (`attestation_subjects`) and `fa`
/// (`federation_attestations`). The returned `where_parts` is always non-empty
/// (tier + scope always emit).
/// v30.0.0 (CIRISPersist#596 item 2) — the postgres twin of
/// [`sqlite_selection_axes`](crate::store::sqlite::sqlite_selection_axes)'s job:
/// `window` / `tier` / `attester_filter` emitted ONCE, so `list_attestations`
/// and `list_scores` cannot disagree about what a filter means.
///
/// Both backends dropped all three from `list_attestations` identically —
/// parity held, in the sense that both were wrong the same way. `alias` is the
/// table prefix (`"fa."` where the query joins, `""` where it does not).
/// v46.4.0 (CIRISPersist#891, `FSD/DRIVE_QUERY_AND_CHUNK_ADOPT.md` §3) — the
/// **cohort axes** for Postgres, in ONE spelling called from both read paths
/// (`pg_selection_axes`, `pg_scores_shared_predicates`). The sqlite twin is
/// `sqlite_cohort_axes`; a cohort axis pushed at one site and forgotten at
/// another is a filter that means two things through two doors.
fn pg_cohort_axes(
    filter: &crate::read::AttestationFilter,
    alias: &str,
    where_parts: &mut Vec<String>,
    params: &mut Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
) {
    if let Some(cs) = &filter.cohort_scope {
        params.push(Box::new(cs.clone()));
        where_parts.push(format!("{alias}cohort_scope = ${}", params.len()));
    }
}

fn pg_selection_axes(
    filter: &crate::read::AttestationFilter,
    alias: &str,
    tier_none_means_federation: bool,
    where_parts: &mut Vec<String>,
    params: &mut Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
) {
    use crate::read::{AttesterSet, Tier};
    if let Some((start, end)) = filter.window {
        params.push(Box::new(start));
        let ps = params.len();
        params.push(Box::new(end));
        let pe = params.len();
        where_parts.push(format!(
            "({alias}asserted_at >= ${ps} AND {alias}asserted_at < ${pe})"
        ));
    }
    match filter.tier {
        Some(Tier::Federation) => where_parts.push(format!("{alias}tier = 'federation'")),
        Some(Tier::Local) => where_parts.push(format!("{alias}tier = 'local'")),
        Some(Tier::Any) => {}
        None => {
            if tier_none_means_federation {
                where_parts.push(format!("{alias}tier = 'federation'"));
            }
        }
    }
    if let Some(AttesterSet::Explicit(keys)) = &filter.attester_filter {
        if keys.is_empty() {
            // An explicit EMPTY set selects nothing; emitting no predicate
            // would select everything.
            where_parts.push("FALSE".to_owned());
        } else {
            params.push(Box::new(keys.clone()));
            where_parts.push(format!("{alias}attesting_key_id = ANY(${})", params.len()));
        }
    }
    pg_cohort_axes(filter, alias, where_parts, params);
}

/// v17.4.0 (V106) — maintain the `cirislens.attestation_subjects` projection
/// for `row` on the given client/transaction. Expands `subject_key_ids[]` into
/// one projection row per element at `tier`; upsert on the (subject,
/// attestation) PK keeps it idempotent.
// v30.6.0 (CIRISPersist#622) — takes the id as `&str`, not `&uuid::Uuid`. The
// projection table's FK moved to TEXT in V121 alongside its parent, so a UUID
// here would be the one remaining place a genesis-shaped id could not reach.
async fn pg_project_attestation_subjects<C>(
    client: &C,
    row: &crate::federation::Attestation,
    attestation_id: &str,
    tier: &str,
) -> Result<(), tokio_postgres::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    let dimension = crate::federation::admission::envelope_dimension(&row.attestation_envelope);
    for subj in &row.subject_key_ids {
        client
            .execute(
                "INSERT INTO cirislens.attestation_subjects \
                    (subject_key_id, dimension, asserted_at, attestation_id, tier, cohort_scope) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (subject_key_id, attestation_id) DO UPDATE SET \
                    dimension = EXCLUDED.dimension, asserted_at = EXCLUDED.asserted_at, \
                    tier = EXCLUDED.tier, cohort_scope = EXCLUDED.cohort_scope",
                &[
                    subj,
                    &dimension,
                    &row.asserted_at,
                    &attestation_id,
                    &tier,
                    &row.cohort_scope,
                ],
            )
            .await?;
    }
    Ok(())
}

/// v45.0.0 (CIRISPersist#871, FSD §5) — maintain the V149
/// `cirislens.blob_renditions` projection for `row` on the given
/// client/transaction: when
/// [`crate::federation::renditions::rendition_of_row`] answers `Some`,
/// upsert it keyed by `rendition_sha256` (`ON CONFLICT DO UPDATE`). A row
/// that projects nothing is left alone. Generic over `GenericClient` like
/// `pg_project_consent_peer_set`, so a door mid-transaction passes its
/// `&Transaction` and the projection lands in the SAME commit as the row.
///
/// **Call sites (the door bodies, in the SAME client/transaction as the row
/// insert):** `put_attestation_with_origin` (beside
/// `pg_project_consent_peer_set`) and `pg_write_local_attestation` (beside
/// its `pg_project_attestation_subjects`, before `tx.commit()`). The
/// promotion door (`enter_mesh`) updates the row IN PLACE under its id, so
/// the projection written at the local door is already the federation
/// row's. The retraction fold that removes a row's projection lives in
/// `pg_project_consent_peer_set`; the local upsert-replace retires the
/// replaced row's; `purge_attestation_projections` the purged row's.
async fn pg_project_rendition_row<C>(
    client: &C,
    row: &crate::federation::Attestation,
) -> Result<(), crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    let Some(r) = crate::federation::renditions::rendition_of_row(row) else {
        return Ok(());
    };
    let rendition = hex::decode(&r.rendition_sha256_hex)
        .map_err(|e| crate::federation::Error::Backend(format!("rendition sha256 hex: {e}")))?;
    let original = hex::decode(&r.original_sha256_hex)
        .map_err(|e| crate::federation::Error::Backend(format!("original sha256 hex: {e}")))?;
    let size = i64::try_from(r.size).unwrap_or(i64::MAX);
    let width = r.width.and_then(|w| i32::try_from(w).ok());
    let height = r.height.and_then(|h| i32::try_from(h).ok());
    client
        .execute(
            "INSERT INTO cirislens.blob_renditions \
                (rendition_sha256, original_sha256, format, size, width, height, role, \
                 source_attestation_id, cohort_scope) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (rendition_sha256) DO UPDATE SET \
                original_sha256 = EXCLUDED.original_sha256, \
                format = EXCLUDED.format, \
                size = EXCLUDED.size, \
                width = EXCLUDED.width, \
                height = EXCLUDED.height, \
                role = EXCLUDED.role, \
                source_attestation_id = EXCLUDED.source_attestation_id, \
                cohort_scope = EXCLUDED.cohort_scope",
            &[
                &rendition,
                &original,
                &r.format,
                &size,
                &width,
                &height,
                &r.role,
                &r.source_attestation_id,
                &r.cohort_scope,
            ],
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("blob_renditions projection: {e}"))
        })?;
    Ok(())
}

/// v53.1.5 — the `federation_attestations` column list in
/// [`pg_row_to_attestation`]'s order (`weight::float8` — see
/// `list_attestations_for`), for the reads that build their statement.
const PG_ATTESTATION_COLUMNS: &str = "attestation_id::text, attesting_key_id, attested_key_id, \
    attestation_type, weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
    original_content_hash, scrub_signature_classical, scrub_signature_pqc, scrub_key_id, \
    scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, \
    withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs";

/// v62.0.0 (HEAD-7) — `held_blob_claim_window`'s statement (`$1` the
/// cursor, `$2` the window, `$3` the holder, `$4` the custody dimension).
/// A LATERAL `LIMIT 1` per window row, never `EXISTS`: postgres turns an
/// `EXISTS` over this correlation into a HASHED subplan that reads the
/// holder's whole custody slice (CHECKED: 10,800 rows for a 256-row window
/// on 18,000 seeded reports). Plan (CHECKED, `EXPLAIN (ANALYZE, BUFFERS)`
/// on V300 with 20,000 blobs, statistics fresh): `Nested Loop Left Join` /
/// `Limit` over `Index Only Scan using federation_blobs_pkey (sha256 > $1)`
/// / per row `Limit` over `Index Scan using
/// federation_attestations_dimension_citation` (`dimension` and
/// `evidence_refs[0]` in the index condition), 256 loops, 1,500 buffers.
pub(crate) fn pg_held_blob_claim_window_sql() -> String {
    // v62.0.5 — an inline blob over Edge's wire limit (a trace body held only
    // where it was ingested) is never listed: its holding is not advertised.
    // The filter sits inside the window so `LIMIT` counts only listed blobs.
    format!(
        "SELECT b.sha256, c.one IS NOT NULL AS claimed \
       FROM (SELECT sha256 FROM cirislens.federation_blobs WHERE sha256 > $1 \
              AND NOT (storage_kind = 'inline' AND size_bytes > {}) \
              ORDER BY sha256 LIMIT $2) b \
       LEFT JOIN LATERAL ( \
            SELECT 1 AS one FROM cirislens.federation_attestations a \
             WHERE a.attesting_key_id = $3 AND a.dimension COLLATE \"C\" = $4 \
               AND (a.attestation_envelope::jsonb->'evidence_refs'->>0) = encode(b.sha256, 'hex') \
               AND a.tier = 'federation' \
             LIMIT 1) c ON true",
        crate::federation::trace_blob_floor::EDGE_MAX_BLOB_LEN
    )
}

/// v61 — `list_composers_referencing_any`'s statement (`$1` the id set,
/// `$2..$4` the composer types, then the attested axis and the attesting
/// axis, each when pinned, in that order), spelled once so the plan witness
/// reads the statement the door runs.
pub(crate) fn pg_composers_referencing_any_sql(attested: bool, attesting: bool) -> String {
    let mut axes = String::new();
    let mut next = 5;
    if attested {
        axes.push_str(&format!(" AND attested_key_id = ${next}"));
        next += 1;
    }
    if attesting {
        axes.push_str(&format!(" AND attesting_key_id = ${next}"));
    }
    format!(
        "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
         WHERE tier = 'federation' \
           AND attestation_type IN ($2, $3, $4) \
           AND (attestation_envelope::jsonb->>'references_attestation_id') = ANY($1){axes} \
         ORDER BY asserted_at DESC"
    )
}

/// v61 — `list_attestations`' statement and params, built once so the
/// plan witnesses EXPLAIN the statement the door runs.
#[allow(clippy::type_complexity)]
pub(crate) fn pg_list_attestations_sql(
    filter: &crate::read::AttestationFilter,
    cursor: Option<&crate::read::AttestationCursor>,
    limit: i64,
    scope: &crate::scope::CallerScope,
) -> Result<
    (
        String,
        Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
    ),
    crate::read::Error,
> {
    let mut where_parts: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
    // v30.9.0 (CIRISPersist#627) — singular ∪ set, pushed down as `= ANY`, never looped.
    {
        let keys = crate::ceg::list::federation::merge_key_predicate(
            filter.attesting_key_id.as_ref(),
            &filter.attesting_key_ids,
        );
        // v62.0.0 (FSD §6.4, P10) — one key binds as equality, so the
        // planner sees one (key, dimension) slice and V216's page order.
        if let [one] = keys.as_slice() {
            params.push(Box::new(one.clone()));
            where_parts.push(format!("attesting_key_id = ${}", params.len()));
        } else if !keys.is_empty() {
            params.push(Box::new(keys));
            where_parts.push(format!("attesting_key_id = ANY(${})", params.len()));
        }
    }
    // v30.9.0 (CIRISPersist#627) — singular ∪ set, pushed down as `= ANY`, never looped.
    {
        let keys = crate::ceg::list::federation::merge_key_predicate(
            filter.attested_key_id.as_ref(),
            &filter.attested_key_ids,
        );
        if let [one] = keys.as_slice() {
            params.push(Box::new(one.clone()));
            where_parts.push(format!("attested_key_id = ${}", params.len()));
        } else if !keys.is_empty() {
            params.push(Box::new(keys));
            where_parts.push(format!("attested_key_id = ANY(${})", params.len()));
        }
    }
    if let Some(t) = &filter.attestation_type {
        params.push(Box::new(t.clone()));
        where_parts.push(format!("attestation_type = ${}", params.len()));
    }
    if let Some(pqc) = filter.pqc_completed {
        where_parts.push(if pqc {
            "pqc_completed_at IS NOT NULL".to_owned()
        } else {
            "pqc_completed_at IS NULL".to_owned()
        });
    }
    // v4.5 (CEG §10.1.5.4) — open-vocab dimension-prefix filter.
    // v42.1.0 (#817, #818) — a half-open BYTE RANGE over V106's generated
    // `dimension` column, matching the SQLite builder's shape exactly so the
    // two dialects cannot answer this filter differently again.
    //
    // `COLLATE "C"` is LOAD-BEARING, not decoration. `>=`/`<` compare under
    // the database collation, and ours (`en_US.utf8`) is linguistic, not
    // byte order: measured on the test cluster, BOTH `'config:Z'` and
    // `'config:-x'` fall OUTSIDE `['config:', 'config;')` under the default
    // collation, though both are `config:`-prefixed rows. C collation is
    // byte order, which is also what CC 3.1.7 R3 means by a dimension being
    // a byte string. V137 indexes this same collated expression — the
    // predicate and the index must agree or the planner cannot use it.
    if !filter.dimension_prefixes.is_empty() {
        let mut ors: Vec<String> = Vec::new();
        for p in &filter.dimension_prefixes {
            match crate::ceg::list::federation::dimension_prefix_bounds(p) {
                Some((lo, hi)) => {
                    params.push(Box::new(lo));
                    let a = params.len();
                    params.push(Box::new(hi));
                    let b = params.len();
                    ors.push(format!(
                        "(dimension COLLATE \"C\" >= ${a} AND dimension COLLATE \"C\" < ${b})"
                    ));
                }
                None => {
                    // No representable upper bound. `=` is a byte compare
                    // under a deterministic collation, so this is still
                    // case-correct; it is only unindexed.
                    params.push(Box::new(p.clone()));
                    let a = params.len();
                    ors.push(format!(
                        "substr(dimension, 1, {}) = ${a}",
                        p.chars().count()
                    ));
                }
            }
        }
        where_parts.push(format!("({})", ors.join(" OR ")));
    }
    // v17.5.2 (#461) — EXACT dimension match. Was silently a no-op in
    // list_attestations (only `dimension_prefixes` was ever applied; a
    // caller-supplied `dimension_exact` — or a mistaken `{"dimension":…}`
    // key — filtered nothing), forcing a fetch-then-fold-in-Python. Mirrors
    // `list_scores`' `dimension_exact`; AND-composed with any prefix set.
    // v42.1.0 (#817) — V106's generated column, `COLLATE "C"` so the one
    // V137 index serves the exact shape as well as the range shape.
    if let Some(d) = &filter.dimension_exact {
        params.push(Box::new(d.clone()));
        where_parts.push(format!("dimension COLLATE \"C\" = ${}", params.len()));
    }
    // v4.5 — point-in-time validity.
    if let Some(va) = filter.valid_at {
        params.push(Box::new(va));
        let p = params.len();
        where_parts.push(format!(
            "(asserted_at <= ${p} AND (expires_at IS NULL OR expires_at > ${p}))"
        ));
    }
    // v4.5 — confidence floor (NUMERIC weight compared via float8;
    // NULL weight excluded when a floor is set).
    if let Some(floor) = filter.confidence_floor {
        params.push(Box::new(floor));
        where_parts.push(format!(
            "(weight IS NOT NULL AND weight::float8 >= ${})",
            params.len()
        ));
    }
    // v4.5 — subject membership (subject_key_ids JSONB array ? element).
    if let Some(subj) = &filter.subject_key_id {
        params.push(Box::new(subj.clone()));
        where_parts.push(format!("(subject_key_ids ? ${})", params.len()));
    }
    // v30.0.0 (CIRISPersist#596 item 2) — window / tier / attester_filter,
    // dropped by this builder on BOTH backends until now. Same emitter as
    // `list_scores`; unaliased because this query does not join. `tier:
    // None` keeps this handle's historical meaning (no predicate).
    pg_selection_axes(filter, "", false, &mut where_parts, &mut params);
    // §4.3 scope gate — federation_attestations carries cohort_scope
    // (V056) + attested_key_id (target identity, V055).
    {
        let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg_with_dimension(
            scope,
            "cohort_scope",
            "attested_key_id",
            Some("cohort_target"),
            Some("dimension"),
            params.len(),
        );
        where_parts.push(frag);
        params.extend(sparams);
    }
    // V4.4 §3 (PR #889 review) — a LOCAL-tier row is visible to its
    // producing occurrence alone; the collective never reaches it.
    {
        let (frag, sparams) = crate::store::scope_bind::local_tier_predicate_pg(
            scope,
            "tier",
            "attesting_key_id",
            params.len(),
        );
        where_parts.push(frag);
        params.extend(sparams);
    }
    // v49.0.0 (CIRISPersist#909) — the lifecycle view (see the sqlite
    // twin): `Live` hides rows retracted by a still-hiding composer.
    if let Some((sql, types)) = crate::federation::attestation_query::lifecycle_predicate(
        filter.lifecycle,
        crate::federation::attestation_query::Dialect::Postgres,
        "federation_attestations",
        params.len() + 1,
    ) {
        for t in types {
            params.push(Box::new(t));
        }
        where_parts.push(sql);
    }
    if let Some(c) = cursor {
        if c.version != "v1" {
            return Err(crate::read::Error::InvalidCursor(format!(
                "AttestationCursor version {} unsupported; v0.5.5 ships v1",
                c.version
            )));
        }
        params.push(Box::new(c.last_asserted_at));
        let p_at = params.len();
        params.push(Box::new(c.last_attestation_id.clone()));
        let p_id = params.len();
        where_parts.push(format!(
            "(asserted_at, attestation_id::text) < (${p_at}, ${p_id})"
        ));
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };
    params.push(Box::new(limit));
    let p_limit = params.len();
    let sql = format!(
            // weight::float8 AS weight — see list_attestations_for.
            "SELECT attestation_id::text AS attestation_id, attesting_key_id, attested_key_id, \
                    attestation_type, weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
             FROM cirislens.federation_attestations \
             {where_sql} \
             ORDER BY asserted_at DESC, attestation_id DESC \
             LIMIT ${p_limit}"
        );
    Ok((sql, params))
}

/// v53.1.5 — the #817/#818 dimension-prefix predicate over V106's stored
/// column, `COLLATE "C"` so the byte range is what the V137 / V178 indexes
/// serve; `substr` when no upper bound is representable. Pushes its params
/// and returns the clause.
fn pg_dimension_prefix_clause(
    prefix: &str,
    params: &mut Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
) -> String {
    match crate::ceg::list::federation::dimension_prefix_bounds(prefix) {
        Some((lo, hi)) => {
            params.push(Box::new(lo));
            let a = params.len();
            params.push(Box::new(hi));
            let b = params.len();
            format!("(dimension COLLATE \"C\" >= ${a} AND dimension COLLATE \"C\" < ${b})")
        }
        None => {
            params.push(Box::new(prefix.to_owned()));
            let a = params.len();
            format!("substr(dimension, 1, {}) = ${a}", prefix.chars().count())
        }
    }
}

/// CIRISPersist#1014 — the `attestation_envelope` TEXT octets (V122) of
/// `rows`, read from each row's buffer before decode (a borrowed `&str`, no
/// copy): the `bytes` an attestation door reports to
/// [`crate::observe::record_read`].
fn pg_envelope_bytes(rows: &[tokio_postgres::Row]) -> u64 {
    rows.iter()
        .map(|r| {
            r.try_get::<_, &str>("attestation_envelope")
                .map_or(0, |t| t.len() as u64)
        })
        .sum()
}

fn pg_row_to_attestation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::Attestation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let original_content_hash: Vec<u8> = row.safe_get_with("original_content_hash", mk_err)?;
    // v3.7.0 (CIRISPersist#146, CEG 0.6) — subject_key_ids JSONB is
    // stored as a JSON array of strings; deserialize directly.
    let subject_key_ids: serde_json::Value = row.safe_get_with("subject_key_ids", mk_err)?;
    let subject_key_ids: Vec<String> = serde_json::from_value(subject_key_ids)
        .map_err(|e| crate::federation::Error::Backend(format!("subject_key_ids decode: {e}")))?;
    let withdraws_admission_rule: Option<i16> =
        row.safe_get_with("withdraws_admission_rule", mk_err)?;
    // v24.0.0 (CIRISPersist#556) — the V113 `additional_scrubs` JSON-array TEXT
    // column (TEXT, not JSONB — V096 parity, so sqlite and postgres round-trip
    // byte-identical scrub sets). Read STRICTLY, like every other column here:
    // a SELECT that forgets it must fail LOUDLY rather than hydrate a row whose
    // scrub set silently shrank and then get re-hashed by promote / attach_pqc
    // / set_cohort_scope (the #541 preserve-set≢verified-set class through a
    // read path).
    let additional_scrubs_text: String = row.safe_get_with("additional_scrubs", mk_err)?;
    let additional_scrubs: Vec<crate::federation::types::ScrubSig> =
        serde_json::from_str(&additional_scrubs_text).map_err(|e| {
            crate::federation::Error::Backend(format!("additional_scrubs decode: {e}"))
        })?;
    Ok(crate::federation::Attestation {
        attestation_id: row.safe_get_with("attestation_id", mk_err)?,
        attesting_key_id: row.safe_get_with("attesting_key_id", mk_err)?,
        attested_key_id: row.safe_get_with("attested_key_id", mk_err)?,
        attestation_type: row.safe_get_with("attestation_type", mk_err)?,
        weight: row.safe_get_with("weight", mk_err)?,
        asserted_at: row.safe_get_with("asserted_at", mk_err)?,
        expires_at: row.safe_get_with("expires_at", mk_err)?,
        // v31.0.0 (#644) — TEXT since V122, decoded through the shared parser.
        attestation_envelope: pg_envelope_value(
            &row.safe_get_with::<String, _, _, _>("attestation_envelope", mk_err)?,
            "attestation_envelope",
        )?,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.safe_get_with("scrub_signature_classical", mk_err)?,
        scrub_signature_pqc: row.safe_get_with("scrub_signature_pqc", mk_err)?,
        scrub_key_id: row.safe_get_with("scrub_key_id", mk_err)?,
        scrub_timestamp: row.safe_get_with("scrub_timestamp", mk_err)?,
        pqc_completed_at: row.safe_get_with("pqc_completed_at", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
        subject_key_ids,
        withdraws_admission_rule: withdraws_admission_rule.map(|v| v as u8),
        cohort_scope: row.safe_get_with("cohort_scope", mk_err)?,
        // v4.4.0 (CIRISPersist#171) — tier (DEFAULT 'federation' for
        // pre-V066 rows) + promoted_at.
        tier: row.safe_get_with("tier", mk_err)?,
        promoted_at: row.safe_get_with("promoted_at", mk_err)?,
        additional_scrubs,
    })
}

fn pg_row_to_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::Revocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let original_content_hash: Vec<u8> = row.safe_get_with("original_content_hash", mk_err)?;
    Ok(crate::federation::Revocation {
        revocation_id: row.safe_get_with("revocation_id", mk_err)?,
        revoked_key_id: row.safe_get_with("revoked_key_id", mk_err)?,
        revoked_key_sha256_ed25519_raw: row
            .safe_get_with("revoked_key_sha256_ed25519_raw", mk_err)?,
        revoking_key_id: row.safe_get_with("revoking_key_id", mk_err)?,
        reason: row.safe_get_with("reason", mk_err)?,
        revoked_at: row.safe_get_with("revoked_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        // v31.0.0 (#644) — TEXT since V122, decoded through the shared parser.
        revocation_envelope: pg_envelope_value(
            &row.safe_get_with::<String, _, _, _>("revocation_envelope", mk_err)?,
            "revocation_envelope",
        )?,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.safe_get_with("scrub_signature_classical", mk_err)?,
        scrub_signature_pqc: row.safe_get_with("scrub_signature_pqc", mk_err)?,
        scrub_key_id: row.safe_get_with("scrub_key_id", mk_err)?,
        scrub_timestamp: row.safe_get_with("scrub_timestamp", mk_err)?,
        pqc_completed_at: row.safe_get_with("pqc_completed_at", mk_err)?,
        observed_region: row.safe_get_with("observed_region", mk_err)?,
        // v25.1.0 (CIRISPersist#570 ask 4) — the history bound. NULL is the
        // pre-v25.1 meaning: all-or-nothing.
        revoked_after: row.safe_get_with("revoked_after", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

/// v3.12.0 (CIRISPersist#153 Ask 1) — Postgres row →
/// [`crate::federation::IdentityOccurrence`].
fn pg_row_to_identity_occurrence(
    row: tokio_postgres::Row,
) -> Result<crate::federation::IdentityOccurrence, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let enc_x25519: Option<String> = row.safe_get_with("pubkey_x25519_base64", mk_err)?;
    let enc_ml_kem: Option<String> = row.safe_get_with("pubkey_ml_kem_768_base64", mk_err)?;
    Ok(crate::federation::IdentityOccurrence {
        identity_key_id: row.safe_get_with("identity_key_id", mk_err)?,
        occurrence_key_id: row.safe_get_with("occurrence_key_id", mk_err)?,
        device_class: row.safe_get_with("device_class", mk_err)?,
        hardware_attestation: row.safe_get_with("hardware_attestation", mk_err)?,
        asserted_at: row.safe_get_with("asserted_at", mk_err)?,
        valid_until: row.safe_get_with("valid_until", mk_err)?,
        encryption_pubkeys: match (enc_x25519, enc_ml_kem) {
            (Some(x25519_base64), Some(ml_kem_768_base64)) => {
                Some(crate::federation::EncryptionPubkeys {
                    x25519_base64,
                    ml_kem_768_base64,
                })
            }
            _ => None,
        },
        // #418 — nullable (grandfathered rows are NULL). v31.0.0 (#644): TEXT
        // since V122, so this parses rather than reparsing a JSONB round-trip.
        transport_binding: {
            let tb: Option<String> = row.safe_get_with("transport_binding", mk_err)?;
            tb.map(|t| serde_json::from_str(&t))
                .transpose()
                .map_err(|e| {
                    crate::federation::Error::Backend(format!("transport_binding decode: {e}"))
                })?
        },
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

/// v14.1.0 (#418 replication read) — Postgres row →
/// [`crate::federation::SignedIdentityOccurrence`]. Reconstructs the signature
/// container from the stored JSONB `{attesting_key_id, signed_envelope,
/// signature}` columns. The extra columns are read before delegating to
/// [`pg_row_to_identity_occurrence`], which consumes `row`. Callers gate on
/// non-NULL sig columns.
fn pg_row_to_signed_identity_occurrence(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedIdentityOccurrence, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let attesting_key_id: String = row.safe_get_with("attesting_key_id", mk_err)?;
    // v31.0.0 (#644) — the V102 trio is TEXT since V122.
    let signed_envelope = pg_envelope_value(
        &row.safe_get_with::<String, _, _, _>("signed_envelope", mk_err)?,
        "signed_envelope",
    )?;
    // v62.0.0 (wave O1) — an edition-2 bind has no earlier signature: its
    // authority is the statement its envelope carries (`ceg_statement`).
    let signature_text: Option<String> = row.safe_get_with("signature", mk_err)?;
    let signature = match signature_text {
        Some(t) => serde_json::from_str(&t)
            .map_err(|e| crate::federation::Error::Backend(format!("signature decode: {e}")))?,
        None => crate::federation::edition2::occurrence::edition2_signature_placeholder(),
    };
    let identity_occurrence = pg_row_to_identity_occurrence(row)?;
    Ok(crate::federation::SignedIdentityOccurrence {
        identity_occurrence,
        attesting_key_id,
        signed_envelope,
        signature,
    })
}

/// v3.12.0 (CIRISPersist#153 Ask 2) — Postgres row →
/// [`crate::federation::Family`]. `members` deserialized from JSONB
/// via serde.
fn pg_row_to_family(
    row: tokio_postgres::Row,
) -> Result<crate::federation::Family, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let members_value: serde_json::Value = row.safe_get_with("members", mk_err)?;
    let members: Vec<crate::federation::FamilyMember> = serde_json::from_value(members_value)
        .map_err(|e| crate::federation::Error::Backend(format!("members deserialize: {e}")))?;
    Ok(crate::federation::Family {
        prev_head_digest: row.safe_get_with("prev_head_digest", mk_err)?,
        charter_digest: row.safe_get_with("charter_digest", mk_err)?,
        family_key_id: row.safe_get_with("family_key_id", mk_err)?,
        family_name: row.safe_get_with("family_name", mk_err)?,
        members,
        founded_at: row.safe_get_with("founded_at", mk_err)?,
        consensus_protocol: row.safe_get_with("consensus_protocol", mk_err)?,
        consensus_protocol_entrenched: row
            .safe_get_with("consensus_protocol_entrenched", mk_err)?,
        dissolved_at: row.safe_get_with("dissolved_at", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

/// #302 — pg row → `ActiveHalt`.
fn pg_row_to_active_halt(
    row: tokio_postgres::Row,
) -> Result<crate::federation::types::ActiveHalt, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    Ok(crate::federation::types::ActiveHalt {
        family_key_id: row.safe_get_with("family_key_id", mk_err)?,
        active_halt_id: row.safe_get_with("active_halt_id", mk_err)?,
        set_at: row.safe_get_with("set_at", mk_err)?,
        latch_json: row.safe_get_with("latch_json", mk_err)?,
    })
}

fn pg_row_to_community(
    row: tokio_postgres::Row,
) -> Result<crate::federation::Community, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let members_value: serde_json::Value = row.safe_get_with("members", mk_err)?;
    let members: Vec<crate::federation::CommunityMember> = serde_json::from_value(members_value)
        .map_err(|e| crate::federation::Error::Backend(format!("members deserialize: {e}")))?;
    let policy_blob: Option<serde_json::Value> = row.safe_get_with("policy_blob", mk_err)?;
    Ok(crate::federation::Community {
        prev_head_digest: row.safe_get_with("prev_head_digest", mk_err)?,
        charter_digest: row.safe_get_with("charter_digest", mk_err)?,
        community_key_id: row.safe_get_with("community_key_id", mk_err)?,
        community_name: row.safe_get_with("community_name", mk_err)?,
        members,
        founded_at: row.safe_get_with("founded_at", mk_err)?,
        consensus_protocol: row.safe_get_with("consensus_protocol", mk_err)?,
        policy_blob,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

// ─── v4.8.0 (CIRISPersist#161) — membership-revocation row decoders +
//     a shared FK-aware error mapper for the three revocation inserts.

/// v62.0.0 (CC 2.7) — did a statement fail on a FOREIGN KEY (SQLSTATE 23503)?
/// Read off the database error's code, never its `Display`: tokio-postgres
/// renders every database error as the bare `db error`, so a text test for
/// "foreign key" never fires (five store arms were dead for that reason
/// until v62).
pub(crate) fn pg_is_fk_violation(e: &tokio_postgres::Error) -> bool {
    e.as_db_error()
        .is_some_and(|db| *db.code() == tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
}

/// v62.0.0 — did a statement fail on a UNIQUE constraint (SQLSTATE 23505)?
/// The code, never the text (see [`pg_is_fk_violation`]).
#[cfg(test)] // its one caller is the P9 witness (link_not_held_invariants)
pub(crate) fn pg_is_unique_violation(e: &tokio_postgres::Error) -> bool {
    e.as_db_error()
        .is_some_and(|db| *db.code() == tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
}

/// v62.0.0 (CC 2.7) — a store step's error on the federation planes: a
/// foreign-key refusal is the typed WAIT
/// [`Error::LinkNotHeld`](crate::federation::Error::LinkNotHeld) under
/// `plane` (sqlite answers the same kind for the same step), anything else
/// is `Backend` with the database's own account.
pub(crate) fn pg_federation_insert_err(
    plane: &'static str,
    op: &str,
    e: &tokio_postgres::Error,
) -> crate::federation::Error {
    let detail = pg_error_detail(e);
    if pg_is_fk_violation(e) {
        crate::federation::Error::link_not_held(plane, format!("{op}: {detail}"))
    } else {
        crate::federation::Error::Backend(format!("{op}: {detail}"))
    }
}

/// v24.0.0 (CIRISPersist#557) — render a `tokio_postgres::Error` with the
/// payload the server actually sent.
///
/// **`tokio_postgres`'s `Display` is the two-word string `"db error"`.** Every
/// fact that identifies the failure — SQLSTATE, message, the offending
/// constraint, column and table — lives in the structured `DbError` behind
/// `as_db_error()`, and is dropped on the floor by `e.to_string()`. A refusal
/// that names nothing is a diagnostics failure by house rule (#545: a refusal
/// must name the failing thing), and this one cost a full debugging cycle: the
/// v24.0.0 pg witness failed with `Backend("insert attestation: db error")` and
/// there was nothing in it to act on.
///
/// Used by every attestation write path. Falls back to `Display` for the
/// non-database errors (connection closed, TLS, serialization) where there is
/// no `DbError` to unpack.
fn pg_error_detail(e: &tokio_postgres::Error) -> String {
    let Some(db) = e.as_db_error() else {
        return e.to_string();
    };
    let mut out = format!("SQLSTATE {}: {}", db.code().code(), db.message());
    for (label, value) in [
        ("detail", db.detail()),
        ("hint", db.hint()),
        ("constraint", db.constraint()),
        ("column", db.column()),
        ("table", db.table()),
    ] {
        if let Some(v) = value {
            out.push_str(&format!(" [{label}: {v}]"));
        }
    }
    out
}

/// v58.0.0 — write an erasure's tombstone header (finalized at once) and its
/// tombstone, inside the erasure's transaction.
async fn pg_put_erasure_execution(
    tx: &tokio_postgres::Transaction<'_>,
    e: &crate::federation::steward_purge::PurgeExecution,
    tombstones: &[crate::federation::steward_purge::PurgeTombstone],
) -> Result<(), crate::federation::Error> {
    use crate::federation::Error;
    let position = pg_next_plane_position(tx, "purge_executions").await?;
    let count = i64::try_from(e.record_count).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO cirislens.purge_executions (notice_id, selection_digest, \
            claimant_key_id, record_count, notice_jcs, cosignatures_json, executed_by, \
            origin, executed_at, admitted_at, finalized_at, legal_basis) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (notice_id) DO NOTHING",
        &[
            &e.notice_id,
            &e.selection_digest,
            &e.claimant_key_id,
            &count,
            &e.notice_jcs,
            &e.cosignatures_json,
            &e.executed_by,
            &e.origin,
            &e.executed_at,
            &position,
            &e.finalized_at,
            &e.legal_basis,
        ],
    )
    .await
    .map_err(|err| Error::Backend(format!("erasure purge header: {err}")))?;
    for t in tombstones {
        let ordinal = i64::try_from(t.ordinal).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO cirislens.purge_tombstones \
                (notice_id, plane, record_ref, ordinal, derived_from) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (notice_id, plane, record_ref) DO NOTHING",
            &[
                &t.notice_id,
                &t.plane.as_str(),
                &t.record_ref,
                &ordinal,
                &t.derived_from,
            ],
        )
        .await
        .map_err(|err| Error::Backend(format!("erasure purge tombstone: {err}")))?;
    }
    Ok(())
}

/// v62.0.0 (v62 P8-fix14; lead ruling (a)) — the postgres twin of
/// `sqlite_stamp_restatement_key`: an edition-2 row's restatement key in the
/// plain `restatement_key` column, beside the row, in the writer's
/// transaction; never an envelope member.
async fn pg_stamp_restatement_key(
    tx: &tokio_postgres::Transaction<'_>,
    row: &crate::federation::Attestation,
) -> Result<(), crate::federation::Error> {
    if let Some(key) = crate::federation::crossing::restatement_key_of_row(row) {
        tx.execute(
            "UPDATE cirislens.federation_attestations SET restatement_key = $1 \
             WHERE attestation_id = $2 AND restatement_key IS NULL",
            &[&key, &row.attestation_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("restatement key: {e}")))?;
    }
    Ok(())
}

/// v58.0.0 (CIRISPersist#991) — insert a key-plane row (federation tier,
/// minted by `federation::key_plane` from the signed object it carries)
/// inside `tx`, with its serve position. One signed object, one id: a
/// re-insert is a no-op.
async fn pg_insert_plane_row(
    tx: &tokio_postgres::Transaction<'_>,
    row: &crate::federation::Attestation,
) -> Result<u64, crate::federation::Error> {
    use crate::federation::Error;
    let original_content_hash: Vec<u8> = hex::decode(&row.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex decode: {e}")))?;
    let attestation_envelope_text = serde_json::to_string(&row.attestation_envelope)
        .map_err(|e| Error::Backend(format!("attestation_envelope encode: {e}")))?;
    // v61 (CIRISPersist#991) — a group-plane row carries its
    // co-signatures; a key-plane row carries none (`[]`).
    let additional_scrubs = serde_json::to_string(&row.additional_scrubs)
        .map_err(|e| Error::Backend(format!("additional_scrubs encode: {e}")))?;
    let admitted_at = pg_next_plane_position(tx, "federation_attestations").await?;
    let n = tx
        .execute(
            "INSERT INTO cirislens.federation_attestations (\
            attestation_id, attesting_key_id, attested_key_id, attestation_type, \
            weight, asserted_at, expires_at, attestation_envelope, \
            original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
            scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
            subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
            additional_scrubs, admitted_at\
         ) VALUES ($1, $2, $3, $4, NULL, $5, NULL, $6, $7, $8, $9, $10, $11, $12, $13, \
                   '[]'::jsonb, NULL, $14, $15, NULL, $17, $16) \
         ON CONFLICT (attestation_id) DO NOTHING",
            &[
                &row.attestation_id,
                &row.attesting_key_id,
                &row.attested_key_id,
                &row.attestation_type,
                &row.asserted_at,
                &attestation_envelope_text,
                &original_content_hash,
                &row.scrub_signature_classical,
                &row.scrub_signature_pqc,
                &row.scrub_key_id,
                &row.scrub_timestamp,
                &row.pqc_completed_at,
                &row.persist_row_hash,
                &row.cohort_scope,
                &row.tier,
                &admitted_at,
                &additional_scrubs,
            ],
        )
        .await
        .map_err(map_attestation_pg_err("insert key-plane row", row))?;
    pg_stamp_restatement_key(tx, row).await?;
    Ok(n)
}

/// v59.0.0 (CIRISPersist#1099) — one V199 row as the receipt it is.
fn pg_cosign_receipt(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::cosign::CosignReceipt, crate::federation::Error> {
    let col = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("V214 row decode: {e}"))
    };
    Ok(crate::federation::cosign::CosignReceipt {
        quorum_key: r.try_get(0).map_err(col)?,
        group_kind: r.try_get(1).map_err(col)?,
        group_key_id: r.try_get(2).map_err(col)?,
        proposer_key_id: r.try_get(3).map_err(col)?,
        received_at: r.try_get(4).map_err(col)?,
        settled_at: r.try_get(5).map_err(col)?,
        outcome: r.try_get(6).map_err(col)?,
    })
}

fn pg_self_roster_receipt(
    r: &tokio_postgres::Row,
) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
    let col = |e: tokio_postgres::Error| {
        crate::federation::Error::Backend(format!("V199 row decode: {e}"))
    };
    Ok(crate::federation::self_roster::SelfRosterReceipt {
        proposal_id: r.try_get(0).map_err(col)?,
        identity_key_id: r.try_get(1).map_err(col)?,
        received_at: r.try_get(2).map_err(col)?,
        settled_at: r.try_get(3).map_err(col)?,
        outcome: r.try_get(4).map_err(col)?,
    })
}

/// v58.0.0 (CIRISPersist#991) — is V198 applied? A schema before it (only a
/// test's `run_migrations_through` builds one) has no key-plane pointer, and
/// the key plane is not on it: the row step is a no-op there.
async fn pg_key_plane_present<C>(client: &C) -> Result<bool, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    client
        .query_opt(
            "SELECT 1 FROM information_schema.columns \
              WHERE table_schema = 'cirislens' AND table_name = 'federation_keys' \
                AND column_name = 'attestation_id'",
            &[],
        )
        .await
        .map(|r| r.is_some())
        .map_err(|e| crate::federation::Error::Backend(format!("key plane schema probe: {e}")))
}

/// v58.0.0 (CIRISPersist#991) — delete every `key:record:v1` row of `key_id`
/// (its own claims), ahead of a door that deletes or replaces the key: the
/// row names the key as its attester, so it must leave first.
async fn pg_drop_key_record_rows(
    tx: &tokio_postgres::Transaction<'_>,
    key_id: &str,
) -> Result<u64, crate::federation::Error> {
    tx.execute(
        "DELETE FROM cirislens.federation_attestations \
          WHERE attesting_key_id = $1 AND attested_key_id = $1 AND dimension = $2",
        &[&key_id, &crate::federation::key_plane::KEY_RECORD_DIMENSION],
    )
    .await
    .map_err(|e| crate::federation::Error::Backend(format!("drop key:record rows: {e}")))
}

/// v60.0.0 (CIRISPersist#934 step 3) — a key record's encoded columns: the
/// envelope as TEXT, the roles array (empty → NULL), the V096 scrub set,
/// the content hash as bytes.
struct PgKeyColumns {
    envelope: String,
    original_content_hash: Vec<u8>,
    roles: Option<Vec<String>>,
    additional_scrubs: String,
}

/// The encoded columns of `r`.
fn pg_key_columns(
    r: &crate::federation::KeyRecord,
) -> Result<PgKeyColumns, crate::federation::Error> {
    use crate::federation::Error;
    Ok(PgKeyColumns {
        envelope: pg_envelope_text(&r.registration_envelope, "registration_envelope")?,
        original_content_hash: hex::decode(&r.original_content_hash).map_err(|e| {
            Error::InvalidArgument(format!("original_content_hash hex decode: {e}"))
        })?,
        roles: (!r.capability_roles.is_empty()).then(|| r.capability_roles.clone()),
        additional_scrubs: serde_json::to_string(&r.additional_scrubs)
            .map_err(|e| Error::Backend(format!("additional_scrubs serialize: {e}")))?,
    })
}

/// v62.0.0 (slice J0) — upsert one edition-2 key projection
/// (`federation::edition2::projection`) in the caller's transaction. A key id
/// held by an earlier-form row is refused `Conflict`; an unchanged
/// projection writes nothing (idempotence: byte-identical, no new serve
/// position).
async fn pg_upsert_edition2_key<C>(
    tx: &C,
    key: &crate::federation::edition2::projection::KeyProjection,
    position: chrono::DateTime<chrono::Utc>,
) -> Result<(), crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    use crate::federation::edition2::projection::EDITION_TWO;
    use crate::federation::Error;
    let be = |e: tokio_postgres::Error| Error::Backend(format!("edition-2 key projection: {e}"));
    let held: Option<i16> = tx
        .query_opt(
            "SELECT edition FROM cirislens.federation_keys WHERE key_id = $1 FOR UPDATE",
            &[&key.key_id],
        )
        .await
        .map_err(be)?
        .map(|r| r.safe_get_with(0, Error::Backend))
        .transpose()?;
    if held.is_some_and(|e| e != EDITION_TWO) {
        return Err(Error::Conflict(format!(
            "federation_keys {} is held by an earlier-form row; an edition-2 key's projection \
             never overwrites it",
            key.key_id
        )));
    }
    // v63.0.0 (V313) — the row is slim: the envelope names the statement
    // row, the composite signature is left to that row (the column is NOT
    // NULL, so it is the empty string).
    let envelope = pg_envelope_text(
        &crate::federation::edition2::projection::slim_key_envelope(&key.record_row_id),
        "registration_envelope",
    )?;
    let no_signature = String::new();
    let hash = hex::decode(&key.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex: {e}")))?;
    let record_row_id = key.record_row_id.to_vec();
    let kid = key.kid.to_vec();
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 16] = [
        &key.key_id,
        &key.pubkey_ed25519_base64,
        &key.pubkey_ml_dsa_65_base64,
        &key.identity_type,
        &key.valid_from,
        &key.valid_until,
        &envelope,
        &hash,
        &no_signature,
        &key.scrub_key_id,
        &key.scrub_timestamp,
        &key.persist_row_hash,
        &key.attestation_evidence,
        &record_row_id,
        &kid,
        &position,
    ];
    if held.is_none() {
        tx.execute(
            "INSERT INTO cirislens.federation_keys (key_id, pubkey_ed25519_base64, \
                pubkey_ml_dsa_65_base64, algorithm, identity_type, identity_ref, valid_from, \
                valid_until, registration_envelope, original_content_hash, \
                scrub_signature_classical, scrub_key_id, scrub_timestamp, persist_row_hash, \
                attestation_evidence, consent_role, edition, record_row_id, kid, admitted_at, \
                pqc_completed_at) \
             VALUES ($1, $2, $3, 'hybrid', $4, $1, $5, $6, $7, $8, $9, $10, $11, $12, $13, \
                'unregistered', 2, $14, $15, $16, $11)",
            &params,
        )
        .await
        .map_err(be)?;
    } else {
        tx.execute(
            "UPDATE cirislens.federation_keys SET pubkey_ed25519_base64 = $2, \
                pubkey_ml_dsa_65_base64 = $3, identity_type = $4, valid_from = $5, \
                valid_until = $6, registration_envelope = $7, original_content_hash = $8, \
                scrub_signature_classical = $9, scrub_key_id = $10, scrub_timestamp = $11, \
                persist_row_hash = $12, attestation_evidence = $13, record_row_id = $14, \
                kid = $15, mutated_at = $16, pqc_completed_at = $11 \
             WHERE key_id = $1 AND edition = 2 AND ( \
                pubkey_ed25519_base64 IS DISTINCT FROM $2 OR \
                pubkey_ml_dsa_65_base64 IS DISTINCT FROM $3 OR identity_type IS DISTINCT FROM $4 \
                OR valid_from IS DISTINCT FROM $5 OR valid_until IS DISTINCT FROM $6 OR \
                registration_envelope IS DISTINCT FROM $7 OR \
                original_content_hash IS DISTINCT FROM $8 OR \
                scrub_signature_classical IS DISTINCT FROM $9 OR \
                scrub_key_id IS DISTINCT FROM $10 OR scrub_timestamp IS DISTINCT FROM $11 OR \
                persist_row_hash IS DISTINCT FROM $12 OR \
                attestation_evidence IS DISTINCT FROM $13 OR \
                record_row_id IS DISTINCT FROM $14 OR kid IS DISTINCT FROM $15 OR \
                pqc_completed_at IS DISTINCT FROM $11)",
            &params,
        )
        .await
        .map_err(be)?;
    }
    Ok(())
}

/// v62.0.0 (slice J0) — insert one honoured edition-2 revocation's projection
/// once (`ON CONFLICT DO NOTHING` on its row id), in the caller's
/// transaction, at THIS node's next revocation admission position.
async fn pg_insert_edition2_revocation<C>(
    tx: &C,
    rev: &crate::federation::edition2::projection::RevocationProjection,
) -> Result<(), crate::federation::Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    use crate::federation::Error;
    let be =
        |e: tokio_postgres::Error| Error::Backend(format!("edition-2 revocation projection: {e}"));
    let envelope = pg_envelope_text(&rev.revocation_envelope, "revocation_envelope")?;
    let hash = hex::decode(&rev.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex: {e}")))?;
    let last: Option<chrono::DateTime<chrono::Utc>> = tx
        .query_one(
            "SELECT MAX(admitted_at) FROM cirislens.federation_revocations",
            &[],
        )
        .await
        .map_err(be)?
        .safe_get_with(0, Error::Backend)?;
    let admitted_at =
        crate::federation::types::monotonic_admission_instant(crate::host::clock::now(), last);
    tx.execute(
        "INSERT INTO cirislens.federation_revocations (revocation_id, revoked_key_id, \
            revoking_key_id, reason, revoked_at, effective_at, revocation_envelope, \
            original_content_hash, scrub_signature_classical, scrub_key_id, scrub_timestamp, \
            revoked_after, persist_row_hash, admitted_at, revoked_key_sha256_ed25519_raw) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         ON CONFLICT (revocation_id) DO NOTHING",
        &[
            &rev.revocation_id,
            &rev.revoked_key_id,
            &rev.revoking_key_id,
            &rev.reason,
            &rev.revoked_at,
            &rev.effective_at,
            &envelope,
            &hash,
            &rev.scrub_signature_classical,
            &rev.scrub_key_id,
            &rev.scrub_timestamp,
            &rev.revoked_after,
            &rev.persist_row_hash,
            &admitted_at,
            &rev.revoked_key_sha256_ed25519_raw,
        ],
    )
    .await
    .map_err(be)?;
    Ok(())
}

/// v58.0.0 (CIRISPersist#991) — the live `federation_keys` projection and
/// every `key:record:v1` row, for the rebuild gate.
async fn pg_key_projection_rebuild<C>(
    client: &C,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    use crate::federation::Error;
    let mut live = Vec::new();
    for r in client
        .query(
            // v62.0.0 (slice J0) — an edition-2 projection is a read model of
            // `ceg_statements`, never a `key:record:v1` row's projection.
            "SELECT * FROM cirislens.federation_keys WHERE edition = 1 ORDER BY key_id",
            &[],
        )
        .await
        .map_err(|e| Error::Backend(format!("projection_rebuild keys: {e}")))?
    {
        let attestation_id: Option<String> = r.safe_get_with("attestation_id", Error::Backend)?;
        let mut record = pg_row_to_key_record(r)?;
        record.consent_role = None;
        live.push((record, attestation_id));
    }
    let rows = pg_plane_rows(client, crate::federation::key_plane::KEY_RECORD_DIMENSION).await?;
    Ok(crate::federation::key_plane::key_projection_rebuild(
        live, &rows,
    ))
}

/// v58.0.0 (CIRISPersist#991) — every row on the plane with `dimension`.
async fn pg_plane_rows<C>(
    client: &C,
    dimension: &str,
) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    client
        .query(
            &format!(
                "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
                  WHERE dimension = $1 ORDER BY attestation_id"
            ),
            &[&dimension],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("plane rows {dimension}: {e}")))?
        .into_iter()
        .map(pg_row_to_attestation)
        .collect()
}

/// v58.0.0 (CIRISPersist#991) — the live `federation_revocations` projection
/// and every `key:revocation:v1` row, for the rebuild gate.
async fn pg_revocation_projection_rebuild<C>(
    client: &C,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    use crate::federation::Error;
    let mut live = Vec::new();
    for r in client
        .query(
            // v62.0.0 (slice J0) — an edition-2 revocation's projection has no
            // earlier-form row.
            "SELECT * FROM cirislens.federation_revocations WHERE NOT EXISTS (SELECT 1 FROM \
             cirislens.federation_keys k WHERE k.key_id = \
             cirislens.federation_revocations.revoking_key_id AND k.edition = 2) \
             ORDER BY revocation_id",
            &[],
        )
        .await
        .map_err(|e| Error::Backend(format!("projection_rebuild revocations: {e}")))?
    {
        let attestation_id: Option<String> = r.safe_get_with("attestation_id", Error::Backend)?;
        live.push((pg_row_to_revocation(r)?, attestation_id));
    }
    let rows = pg_plane_rows(
        client,
        crate::federation::key_plane::KEY_REVOCATION_DIMENSION,
    )
    .await?;
    Ok(crate::federation::key_plane::revocation_projection_rebuild(
        live, &rows,
    ))
}

/// v58.0.0 (CIRISPersist#991, CC 3.3.6) — **the `identity:occurrence:v1` row
/// follows its occurrence**, inside `tx`: the pair's row is the row its stored
/// SIGNED occurrence plans to (`key_plane::occurrence_row_if_hybrid`; the
/// signature was verified at the door) — inserted, the pair's previous row
/// deleted, the pointer moved; none for an unsigned (trusted-local) or
/// Ed25519-only occurrence, or one whose signer is not held.
async fn pg_sync_occurrence_row(
    tx: &tokio_postgres::Transaction<'_>,
    identity_key_id: &str,
    occurrence_key_id: &str,
) -> Result<(), crate::federation::Error> {
    if !pg_key_plane_present(tx).await? {
        return Ok(());
    }
    use crate::federation::Error;
    let stored = tx
        .query_opt(
            "SELECT * FROM cirislens.federation_identity_occurrences \
              WHERE identity_key_id = $1 AND occurrence_key_id = $2",
            &[&identity_key_id, &occurrence_key_id],
        )
        .await
        .map_err(|e| Error::Backend(format!("sync occurrence row: {e}")))?;
    let (signed, current) = match stored {
        None => (None, None),
        Some(r) => {
            let current: Option<String> = r.safe_get_with("attestation_id", Error::Backend)?;
            let signature: Option<String> = r.safe_get_with("signature", Error::Backend)?;
            let signed = match signature {
                Some(_) => Some(pg_row_to_signed_identity_occurrence(r)?),
                None => None,
            };
            (signed, current)
        }
    };
    let planned = match signed.as_ref() {
        Some(s) => {
            let held = tx
                .query_opt(
                    "SELECT 1 FROM cirislens.federation_keys WHERE key_id = $1",
                    &[&s.attesting_key_id],
                )
                .await
                .map_err(|e| Error::Backend(format!("sync occurrence signer: {e}")))?
                .is_some();
            if held {
                crate::federation::key_plane::occurrence_row_if_hybrid(s)
            } else {
                None
            }
        }
        None => None,
    };
    if let (Some(cur), Some(p)) = (current.as_deref(), planned.as_ref()) {
        if cur == p.attestation_id {
            return Ok(());
        }
    }
    if let Some(cur) = current.as_deref() {
        tx.execute(
            "DELETE FROM cirislens.federation_attestations WHERE attestation_id = $1",
            &[&cur],
        )
        .await
        .map_err(|e| Error::Backend(format!("sync occurrence drop row: {e}")))?;
    }
    if let Some(row) = planned {
        pg_insert_plane_row(tx, &row).await?;
        tx.execute(
            "UPDATE cirislens.federation_identity_occurrences SET attestation_id = $3 \
              WHERE identity_key_id = $1 AND occurrence_key_id = $2",
            &[&identity_key_id, &occurrence_key_id, &row.attestation_id],
        )
        .await
        .map_err(|e| Error::Backend(format!("sync occurrence pointer: {e}")))?;
    }
    Ok(())
}

/// v58.0.0 (CIRISPersist#991) — the live SIGNED occurrences and every
/// `identity:occurrence:v1` row, for the rebuild gate.
async fn pg_occurrence_projection_rebuild<C>(
    client: &C,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    use crate::federation::Error;
    let mut live = Vec::new();
    for r in client
        .query(
            "SELECT * FROM cirislens.federation_identity_occurrences \
              WHERE signature IS NOT NULL ORDER BY identity_key_id, occurrence_key_id",
            &[],
        )
        .await
        .map_err(|e| Error::Backend(format!("projection_rebuild occurrences: {e}")))?
    {
        let attestation_id: Option<String> = r.safe_get_with("attestation_id", Error::Backend)?;
        live.push((pg_row_to_signed_identity_occurrence(r)?, attestation_id));
    }
    let rows = pg_plane_rows(
        client,
        crate::federation::key_plane::IDENTITY_OCCURRENCE_DIMENSION,
    )
    .await?;
    Ok(crate::federation::key_plane::occurrence_projection_rebuild(
        live, &rows,
    ))
}

/// v56.0.0 (CIRISPersist#934 door 2), lifted in v57.0.0 so the hard_case and
/// detection writers store their rows through the same statement — insert
/// one local-tier row inside `tx`: the row (`ON CONFLICT DO NOTHING`, so a
/// held id is a no-op), its subject and rendition projections, and a
/// `withdraws` depth. Returns the number of rows the INSERT wrote.
async fn pg_insert_local_attestation_row(
    tx: &tokio_postgres::Transaction<'_>,
    row: &crate::federation::Attestation,
    withdraws_depth: Option<usize>,
) -> Result<u64, crate::federation::Error> {
    use crate::federation::Error;
    // v24.0.0 (CIRISPersist#556) — see the `put_attestation` twin.
    let additional_scrubs_json = serde_json::to_string(&row.additional_scrubs)
        .map_err(|e| Error::Backend(format!("additional_scrubs serialize: {e}")))?;
    let subject_key_ids_json = serde_json::to_value(&row.subject_key_ids)
        .map_err(|e| Error::Backend(format!("subject_key_ids serialize: {e}")))?;
    // bytea: durable row hex "" → []; transit row = SHA-256 digest bytes.
    let original_content_hash: Vec<u8> = hex::decode(&row.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex decode: {e}")))?;
    // v31.0.0 (#644) — attestation_envelope is TEXT since V122.
    let attestation_envelope_text = serde_json::to_string(&row.attestation_envelope)
        .map_err(|e| Error::Backend(format!("attestation_envelope encode: {e}")))?;
    // v36.0.0 (#668) — serve position (V130). A local-tier row is not
    // served by `list_attestations_since` (tier filter), but the column
    // is NOT NULL on this dialect and one column has one meaning on the
    // shared table (#541's preserve-set rule).
    let admitted_at = pg_next_plane_position(tx, "federation_attestations").await?;
    let inserted = tx
        .execute(
            "INSERT INTO cirislens.federation_attestations (\
                attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                weight, asserted_at, expires_at, attestation_envelope, \
                original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
                additional_scrubs, admitted_at\
             ) VALUES ($1, $2, $3, $4, $5::float8::numeric, $6, $7, $8, $9, $10, $11, $12, \
                       $13, $14, $15, $16, $17, $18, 'local', NULL, $19, $20) \
             ON CONFLICT (attestation_id) DO NOTHING",
            &[
                &row.attestation_id,
                &row.attesting_key_id,
                &row.attested_key_id,
                &row.attestation_type,
                &row.weight,
                &row.asserted_at,
                &row.expires_at,
                &attestation_envelope_text,
                &original_content_hash,
                &row.scrub_signature_classical,
                &row.scrub_signature_pqc,
                &row.scrub_key_id,
                &row.scrub_timestamp,
                &row.pqc_completed_at,
                &row.persist_row_hash,
                &subject_key_ids_json,
                &None::<i16>,
                &row.cohort_scope,
                // v24.0.0 (CIRISPersist#556) — a local-tier row defers its
                // signature, so this is `[]` in practice; bound anyway so the
                // local and federation writers cover the SAME column set (a
                // preserve set that differs by writer is #541).
                &additional_scrubs_json,
                &admitted_at,
            ],
        )
        .await
        .map_err(map_attestation_pg_err("insert local attestation", row))?;
    pg_stamp_restatement_key(tx, row).await?;
    // v17.4.0 (V106) — subject projection at `local` tier. On the
    // upsert-replace path the prior projection rows were dropped by the
    // DELETE above (FK ON DELETE CASCADE), so no stale rows survive.
    pg_project_attestation_subjects(
        tx,
        row,
        &row.attestation_id,
        crate::federation::types::attestation_tier::LOCAL,
    )
    .await
    .map_err(|e| Error::Backend(format!("local attestation projection: {e}")))?;
    // v45.0.0 (CIRISPersist#871, FSD §5) — the V149 `blob_renditions`
    // projection at the local door, in the same transaction.
    pg_project_rendition_row(tx, row).await?;
    // v50.0.0 (review H2, final check, 3d) — a local-tier `withdraws`
    // becomes a federation row in place at `enter_mesh`; its depth is
    // recorded now, in the same transaction.
    if let Some(depth) = withdraws_depth {
        let depth = depth as i32;
        tx.execute(
            "INSERT INTO cirislens.federation_withdraws_admission_depths \
             (attestation_id, depth) VALUES ($1, $2) \
             ON CONFLICT (attestation_id) DO UPDATE SET depth = EXCLUDED.depth",
            &[&row.attestation_id, &depth],
        )
        .await
        .map_err(|e| Error::Backend(format!("withdraws admission depth: {e}")))?;
    }
    Ok(inserted)
}

/// The V130 serve position for a write on `client` (the
/// [`PostgresBackend::next_plane_position`] allocator, for a free fn inside a
/// transaction).
async fn pg_next_plane_position<C>(
    client: &C,
    table: &str,
) -> Result<chrono::DateTime<chrono::Utc>, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    let last: Option<chrono::DateTime<chrono::Utc>> = client
        .query_one(
            &format!("SELECT MAX(admitted_at) FROM cirislens.{table}"),
            &[],
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("last {table} serve position: {e}"))
        })?
        .get(0);
    Ok(crate::federation::types::monotonic_admission_instant(
        crate::host::clock::now(),
        last,
    ))
}

/// v57.0.0 (CIRISPersist#988 item 2) — **the hard_case writer**, inside `tx`:
/// the planned row (insert-if-absent on its event-derived id) and, when it
/// landed, its projection. A re-recorded event writes nothing.
///
/// v61.1.0 (61.1 review H3, as ruled) — when the v1 id is held by a row
/// ANOTHER key signed, this node's record is written under its emitter-bound
/// id instead, logged and counted, and the act commits (the sqlite writer's
/// rule, [`HeldOccupant`](crate::federation::hard_case::HeldOccupant)).
async fn pg_store_hard_case(
    tx: &tokio_postgres::Transaction<'_>,
    planned: &crate::federation::attestation_admit::PlannedHardCase,
) -> Result<(), crate::federation::Error> {
    use crate::federation::hard_case::{held_occupant, HeldOccupant};
    if pg_insert_local_attestation_row(tx, &planned.row, None).await? == 0 {
        let held = pg_hard_case_signer(tx, &planned.row.attestation_id).await?;
        if held_occupant(held.as_deref(), &planned.row.attesting_key_id)
            == HeldOccupant::AlreadyHeld
        {
            return Ok(());
        }
        let Some(bound) = planned.emitter_bound.as_deref() else {
            return Ok(());
        };
        if pg_insert_local_attestation_row(tx, &bound.row, None).await? == 0 {
            // This node's fallback record is already held: a re-record.
            return Ok(());
        }
        crate::federation::hard_case::record_foreign_occupant_fallback(
            &bound.projection.event_id,
            &planned.row.attestation_id,
            held.as_deref().unwrap_or(""),
            &bound.row.attesting_key_id,
        );
        return pg_project_hard_case(
            tx,
            "cirislens.hard_case_events",
            &bound.row.attestation_id,
            &bound.projection,
        )
        .await;
    }
    pg_project_hard_case(
        tx,
        "cirislens.hard_case_events",
        &planned.row.attestation_id,
        &planned.projection,
    )
    .await
}

/// v61.1.0 (H3) — the signer of the row held at `attestation_id`, if any.
async fn pg_hard_case_signer(
    tx: &tokio_postgres::Transaction<'_>,
    attestation_id: &str,
) -> Result<Option<String>, crate::federation::Error> {
    tx.query_opt(
        "SELECT attesting_key_id FROM cirislens.federation_attestations \
         WHERE attestation_id::text = $1",
        &[&attestation_id],
    )
    .await
    .map_err(|e| crate::federation::Error::Backend(format!("hard_case occupant read: {e}")))?
    .map(|r| r.safe_get_with(0, crate::federation::Error::Backend))
    .transpose()
}

/// v57.0.0 (CIRISPersist#988 item 2) — an in-transaction emitter's record:
/// plan the row (pure) with the attester resolved before the transaction and
/// write it inside `tx`. Without an attester an act refuses (the transaction
/// rolls back) and an observation records nothing
/// ([`crate::federation::attestation_admit::HardCaseEmitter`]).
async fn pg_record_hard_case_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    attester: &Result<crate::federation::attestation_admit::HardCaseAttester, String>,
    emitter: crate::federation::attestation_admit::HardCaseEmitter,
    event: &crate::federation::HardCaseEvent,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), crate::federation::Error> {
    let attester = match attester {
        Ok(a) => a,
        Err(e) => {
            return emitter
                .without_attester(&event.event_id, e)
                .map_err(crate::federation::Error::Backend)
        }
    };
    let planned = crate::federation::attestation_admit::plan_hard_case_row(
        event,
        attester,
        crate::federation::attestation_admit::PlanInstants {
            fold_at: received_at,
            received_at,
        },
    )?;
    pg_store_hard_case(tx, &planned).await
}

/// v57.0.0 (CIRISPersist#988 item 2) — one `hard_case_events`-shaped row into
/// `table` (the live table, or the rebuild's scratch copy): the one statement
/// both write.
async fn pg_project_hard_case<C>(
    client: &C,
    table: &str,
    attestation_id: &str,
    event: &crate::federation::HardCaseEvent,
) -> Result<(), crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    // v61.1.0 (H3, as ruled) — one row per `event_id`, the one
    // `projection_outranks` names (the sqlite writer's rule; the rebuild's
    // scratch table carries no key, so this is asked in Rust).
    let held = client
        .query_opt(
            &format!("SELECT attestation_id FROM {table} WHERE event_id = $1"),
            &[&event.event_id],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("project hard_case read: {e}")))?
        .map(|r| r.safe_get_with::<Option<String>, _, _, _>(0, crate::federation::Error::Backend))
        .transpose()?;
    if let Some(held) = held {
        if !crate::federation::hard_case::projection_outranks(
            &event.event_id,
            attestation_id,
            held.as_deref(),
        ) {
            return Ok(());
        }
        client
            .execute(
                &format!("DELETE FROM {table} WHERE event_id = $1"),
                &[&event.event_id],
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("project hard_case replace: {e}"))
            })?;
    }
    client
        .execute(
            &format!(
                "INSERT INTO {table} \
                    (event_id, kind, target_key_id, subject_key_id, detail, emitted_at, \
                     attestation_id, emitter_key_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
            ),
            &[
                &event.event_id,
                &event.kind,
                &event.target_key_id,
                &event.subject_key_id,
                &event.detail,
                &event.emitted_at,
                &attestation_id,
                &event.emitter_key_id,
            ],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("project hard_case: {e}")))?;
    Ok(())
}

/// v57.0.0 (CIRISPersist#988 item 3) — one `detection_events`-shaped row into
/// `table` (the live table, or the rebuild's scratch copy): the one statement
/// both write. The V080 tombstone is the same statement over a tombstoned
/// body.
async fn pg_project_detection<C>(
    client: &C,
    table: &str,
    attestation_id: &str,
    p: &crate::derived::detection_row::DetectionProjection,
) -> Result<(), crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    client
        .execute(
            &format!(
                "INSERT INTO {table} (\
                    detection_id, trace_id, body_sha256, detector, severity, \
                    cohort_cell, conformity_variant, conformity_payload, \
                    lens_core_version, ratchet_calibration_version, \
                    canonical_bytes, ed25519_sig, ml_dsa_65_sig, signing_key_id, ts, \
                    erased_at, attestation_id\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                           $16, $17)"
            ),
            &[
                &p.detection_id,
                &p.trace_id,
                &p.body_sha256,
                &p.detector,
                &p.severity.as_db_str(),
                &p.cohort_cell,
                &p.conformity_variant.as_db_str(),
                &p.conformity_payload,
                &p.lens_core_version,
                &p.ratchet_calibration_version,
                &p.canonical_bytes,
                &p.ed25519_sig,
                &p.ml_dsa_65_sig,
                &p.signing_key_id,
                &p.ts,
                &p.erased_at,
                &attestation_id,
            ],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("project detection: {e}")))?;
    Ok(())
}

/// v57.0.0 (CLM-silo-projection-rebuildable) — every row of `table`, in
/// `order`, rendered as `row_to_json(t)::text`: Postgres's own text form of
/// every column, so equal strings are equal rows.
/// v60.0.0 (CIRISPersist#988 item 1) — the ledger table a projection writes,
/// live (`None`) or a rebuild's scratch table.
fn pg_ledger_table(
    ledger: crate::federation::ledger_projection::Ledger,
    scratch: Option<&str>,
) -> String {
    use crate::federation::ledger_projection::Ledger;
    scratch.map(str::to_owned).unwrap_or_else(|| {
        match ledger {
            Ledger::Credits => "cirisnode.credits_ledger",
            Ledger::Expertise => "cirisnode.expertise_ledger",
        }
        .to_owned()
    })
}

/// v60.0.0 (CIRISPersist#988 item 1) — the ledger writer: read the row held
/// on the projection's key, and replace it when the projection supersedes it
/// ([`supersedes`](crate::federation::ledger_projection::supersedes)). The
/// live put step and the rebuild both write through this.
async fn pg_project_ledger<C>(
    client: &C,
    scratch: Option<&str>,
    p: &crate::federation::ledger_projection::LedgerProjection,
) -> Result<(), crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    use crate::federation::ledger_projection::{self as lp, LedgerBody};
    use crate::federation::Error;
    let table = pg_ledger_table(p.ledger(), scratch);
    let (c, d, l, subj) = p.key();
    let credits = matches!(p.body, LedgerBody::Credits(_));
    let key_sql = if credits {
        "contributor_id = $1 AND domain = $2 AND language = $3 AND subject = $4"
    } else {
        "contributor_id = $1 AND domain = $2 AND language = $3"
    };
    let key: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = if credits {
        vec![&c, &d, &l, &subj]
    } else {
        vec![&c, &d, &l]
    };
    let held = client
        .query_opt(
            &format!(
                "SELECT attestation_id, last_updated_at FROM {table} WHERE {key_sql} FOR UPDATE"
            ),
            &key,
        )
        .await
        .map_err(|e| Error::Backend(format!("ledger read: {e}")))?;
    let held: Option<(Option<String>, chrono::DateTime<chrono::Utc>)> = match held {
        None => None,
        Some(r) => Some((
            r.safe_get_with(0, Error::Backend)?,
            r.safe_get_with(1, Error::Backend)?,
        )),
    };
    let held_view = held.as_ref().map(|(id, at)| (id.as_deref(), *at));
    if !lp::supersedes(held_view, p) {
        return Ok(());
    }
    client
        .execute(&format!("DELETE FROM {table} WHERE {key_sql}"), &key)
        .await
        .map_err(|e| Error::Backend(format!("ledger delete: {e}")))?;
    match &p.body {
        LedgerBody::Credits(x) => {
            client
                .execute(
                    &format!(
                        "INSERT INTO {table} (contributor_id, domain, language, subject, balance, \
                        last_update_contribution, last_updated_at, created_at, attestation_id) \
                     VALUES ($1, $2, $3, $4, ($5::text)::numeric, $6, $7, $7, $8)"
                    ),
                    &[
                        &x.contributor_id,
                        &x.domain,
                        &x.language,
                        &x.subject,
                        &x.balance,
                        &x.source_contribution,
                        &p.asserted_at,
                        &p.attestation_id,
                    ],
                )
                .await
        }
        LedgerBody::Expertise(x) => {
            client
                .execute(
                    &format!(
                    "INSERT INTO {table} (contributor_id, domain, language, expertise, is_active, \
                        last_updated_at, last_update_contribution, created_at, attestation_id) \
                     VALUES ($1, $2, $3, ($4::text)::numeric, $5, $6, $7, $6, $8)"
                ),
                    &[
                        &x.contributor_id,
                        &x.domain,
                        &x.language,
                        &x.expertise,
                        &x.is_active,
                        &p.asserted_at,
                        &x.source_contribution,
                        &p.attestation_id,
                    ],
                )
                .await
        }
    }
    .map_err(|e| Error::Backend(format!("ledger insert: {e}")))?;
    Ok(())
}

/// v60.0.0 (CIRISPersist#988 item 1) — a ledger's from-rows rebuild: every
/// row on the family, through [`project_ledger_row`](crate::federation::ledger_projection::project_ledger_row)
/// and the live writer, into a scratch table of the live table's shape; both
/// rendered as `row_to_json(..)::text` and sorted.
async fn pg_ledger_projection_rebuild(
    client: &mut deadpool_postgres::Object,
    projection: crate::federation::silo_projection::SiloProjection,
    node_key_id: Option<&str>,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, crate::federation::Error> {
    use crate::federation::ledger_projection::{self as lp, Ledger};
    use crate::federation::silo_projection::SiloProjection;
    use crate::federation::Error;
    let (ledger, family, scratch) = if projection == SiloProjection::CreditsLedger {
        (
            Ledger::Credits,
            lp::CREDITS_PREFIX,
            "_rebuild_credits_ledger",
        )
    } else {
        (
            Ledger::Expertise,
            lp::EXPERTISE_PREFIX,
            "_rebuild_expertise_ledger",
        )
    };
    let live_table = pg_ledger_table(ledger, None);
    let tx = client
        .transaction()
        .await
        .map_err(|e| Error::Backend(format!("begin tx: {e}")))?;
    tx.batch_execute(&format!(
        "CREATE TEMP TABLE {scratch} (LIKE {live_table} INCLUDING DEFAULTS) ON COMMIT DROP"
    ))
    .await
    .map_err(|e| Error::Backend(format!("ledger rebuild scratch: {e}")))?;
    let rows = tx
        .query(
            &format!(
                "SELECT {PG_ATTESTATION_COLUMNS} FROM cirislens.federation_attestations \
                 WHERE substr(dimension, 1, length($1)) = $1 ORDER BY attestation_id"
            ),
            &[&family],
        )
        .await
        .map_err(|e| Error::Backend(format!("ledger rebuild rows: {e}")))?;
    for r in rows {
        let row = pg_row_to_attestation(r)?;
        if let Some(p) = lp::project_ledger_row(&row, node_key_id) {
            if p.ledger() == ledger {
                pg_project_ledger(&*tx, Some(scratch), &p).await?;
            }
        }
    }
    let mut live = pg_render_table(&*tx, &live_table, "contributor_id").await?;
    let mut rebuilt = pg_render_table(&*tx, scratch, "contributor_id").await?;
    live.sort();
    rebuilt.sort();
    tx.rollback()
        .await
        .map_err(|e| Error::Backend(format!("ledger rebuild rollback: {e}")))?;
    Ok(crate::federation::silo_projection::ProjectionRebuild { live, rebuilt })
}

async fn pg_render_table<C>(
    client: &C,
    table: &str,
    order: &str,
) -> Result<Vec<String>, crate::federation::Error>
where
    C: tokio_postgres::GenericClient + Sync,
{
    client
        .query(
            &format!("SELECT row_to_json(t)::text FROM {table} t ORDER BY t.\"{order}\""),
            &[],
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("render {table}: {e}")))?
        .iter()
        .map(|r| r.safe_get_with::<String, _, _, _>(0, crate::federation::Error::Backend))
        .collect()
}

/// v62.0.0 (wave GC4; CC 2.7.3) — a FK violation is a key the row names
/// (its attester, attested key, scrub keys or subjects) not held: the row WAITS
/// for it (held `link_unheld` inside a fold attempt, reading those keys).
fn map_attestation_pg_err<'a>(
    op: &'static str,
    row: &'a crate::federation::Attestation,
) -> impl FnOnce(tokio_postgres::Error) -> crate::federation::Error + 'a {
    move |e| {
        let detail = pg_error_detail(&e);
        if pg_is_fk_violation(&e) {
            use crate::federation::edition2::fold;
            // The parents the insert names (GC3's sqlite twin reads the
            // same set): attester, attested, scrub, co-scrubbers, subjects.
            for k in [
                &row.attesting_key_id,
                &row.attested_key_id,
                &row.scrub_key_id,
            ]
            .into_iter()
            .chain(row.additional_scrubs.iter().map(|s| &s.scrub_key_id))
            .chain(row.subject_key_ids.iter())
            .filter(|k| !k.is_empty())
            {
                fold::reads(fold::Dep::key(k));
            }
            fold::hold(
                fold::reason::LINK_UNHELD,
                crate::federation::Error::link_not_held(
                    "federation_keys",
                    format!("FK constraint violated on {op}: {detail}"),
                ),
            )
        } else {
            crate::federation::Error::Backend(format!("{op}: {detail}"))
        }
    }
}

/// v62.0.0 (wave GC4; CC 2.7.3) — **an insert whose foreign-key parent is not
/// held WAITS for it.** `Some` for a foreign-key violation: the running fold
/// attempt (`edition2::fold`) declares a read of every key in `links` (the
/// parents the row names, so the row re-folds when one lands) and is held
/// [`LINK_UNHELD`](crate::federation::edition2::fold::reason::LINK_UNHELD);
/// the error is the `InvalidArgument` sqlite raises for the same condition
/// (outside an attempt it is that plain refusal). `None` for any other
/// error (the caller's `Backend`).
fn pg_fk_link_unheld(
    e: &tokio_postgres::Error,
    op: &str,
    links: &[&str],
) -> Option<crate::federation::Error> {
    use crate::federation::edition2::fold;
    if !pg_is_fk_violation(e) {
        return None;
    }
    for l in links.iter().filter(|l| !l.is_empty()) {
        fold::reads(fold::Dep::key(l));
    }
    // P9's shared mapper names the wait (one primitive for every pg FK arm).
    Some(fold::hold(
        fold::reason::LINK_UNHELD,
        pg_federation_insert_err(
            "federation_keys",
            &format!("FK constraint violated on {op} insert"),
            e,
        ),
    ))
}

/// Map a Postgres revocation-insert error: a FK violation (subject/
/// removed key absent from federation_keys) → `InvalidArgument`, else
/// `Backend`.
///
/// v62.0.0 (wave GC4) — `links` are the keys the row names (its group, its
/// member, its subject): on a FK violation the running fold attempt reads
/// each, so the row re-folds when the missing one lands.
pub(crate) fn map_revocation_pg_err<'a>(
    op: &'static str,
    links: &'a [&'a str],
) -> impl FnOnce(tokio_postgres::Error) -> crate::federation::Error + 'a {
    move |e| {
        // tokio_postgres's Display is the terse "db error"; the FK signal
        // lives in the structured DbError SQLSTATE (23503), not the string.
        let detail = e
            .as_db_error()
            .map(|db| db.message().to_owned())
            .unwrap_or_else(|| e.to_string());
        if pg_is_fk_violation(&e) {
            // v62.0.0 (wave GC4; CC 2.7.3) — a key the row names is not
            // held: the row WAITS for it (held `link_unheld` inside a fold
            // attempt, reading every key it names).
            for l in links.iter().filter(|l| !l.is_empty()) {
                crate::federation::edition2::fold::reads(
                    crate::federation::edition2::fold::Dep::key(l),
                );
            }
            crate::federation::edition2::fold::hold(
                crate::federation::edition2::fold::reason::LINK_UNHELD,
                // v62.0.0 (wave P9) — under the mapper's plane, as sqlite's
                // `map_revocation_sqlite_err` answers (one reading, I3605).
                crate::federation::Error::link_not_held(
                    op,
                    format!("FK constraint violated on {op} insert: {detail}"),
                ),
            )
        } else {
            crate::federation::Error::Backend(format!("insert {op}: {detail}"))
        }
    }
}

/// v49.0.0 (CIRISPersist#908) — a membership row's V153 `cosignatures`
/// JSONB column, decoded to the wire type (`'[]'` for a single-signed row).
fn pg_roster_cosignatures(
    row: &tokio_postgres::Row,
) -> Result<Vec<crate::federation::RosterCosignature>, crate::federation::Error> {
    let v: serde_json::Value =
        row.safe_get_with("cosignatures", crate::federation::Error::Backend)?;
    serde_json::from_value(v)
        .map_err(|e| crate::federation::Error::Backend(format!("cosignatures deserialize: {e}")))
}

/// Decode a JSONB `witness_set` array column → `Vec<String>`.
fn pg_witness_set(row: &tokio_postgres::Row) -> Result<Vec<String>, crate::federation::Error> {
    let v: serde_json::Value =
        row.safe_get_with("witness_set", crate::federation::Error::Backend)?;
    serde_json::from_value(v)
        .map_err(|e| crate::federation::Error::Backend(format!("witness_set deserialize: {e}")))
}

fn pg_row_to_identity_occurrence_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::IdentityOccurrenceRevocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let witness_set = pg_witness_set(&row)?;
    Ok(crate::federation::IdentityOccurrenceRevocation {
        identity_key_id: row.safe_get_with("identity_key_id", mk_err)?,
        occurrence_key_id: row.safe_get_with("occurrence_key_id", mk_err)?,
        revoked_at: row.safe_get_with("revoked_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        reason: row.safe_get_with("reason", mk_err)?,
        witness_set,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_family_membership_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::FamilyMembershipRevocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let witness_set = pg_witness_set(&row)?;
    Ok(crate::federation::FamilyMembershipRevocation {
        family_key_id: row.safe_get_with("family_key_id", mk_err)?,
        removed_identity_key_id: row.safe_get_with("removed_identity_key_id", mk_err)?,
        removed_at: row.safe_get_with("removed_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        reason: row.safe_get_with("reason", mk_err)?,
        witness_set,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_community_membership_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::CommunityMembershipRevocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let witness_set = pg_witness_set(&row)?;
    Ok(crate::federation::CommunityMembershipRevocation {
        community_key_id: row.safe_get_with("community_key_id", mk_err)?,
        removed_identity_key_id: row.safe_get_with("removed_identity_key_id", mk_err)?,
        removed_at: row.safe_get_with("removed_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        reason: row.safe_get_with("reason", mk_err)?,
        witness_set,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_location_proof(
    row: tokio_postgres::Row,
) -> Result<crate::federation::LocationProof, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let resolution: i16 = row.safe_get_with("cell_resolution", mk_err)?;
    Ok(crate::federation::LocationProof {
        subject_key_id: row.safe_get_with("subject_key_id", mk_err)?,
        cell_id: row.safe_get_with("cell_id", mk_err)?,
        cell_resolution: resolution as u8,
        asserted_at: row.safe_get_with("asserted_at", mk_err)?,
        valid_until: row.safe_get_with("valid_until", mk_err)?,
        attestation_evidence: row.safe_get_with("attestation_evidence", mk_err)?,
        withdrawn_at: row.safe_get_with("withdrawn_at", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_hard_case_event(
    row: tokio_postgres::Row,
) -> Result<crate::federation::HardCaseEvent, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    Ok(crate::federation::HardCaseEvent {
        event_id: row.safe_get_with("event_id", mk_err)?,
        kind: row.safe_get_with("kind", mk_err)?,
        target_key_id: row.safe_get_with("target_key_id", mk_err)?,
        subject_key_id: row.safe_get_with("subject_key_id", mk_err)?,
        detail: row.safe_get_with("detail", mk_err)?,
        emitted_at: row.safe_get_with("emitted_at", mk_err)?,
        // NULL only on a pre-v57 silo row the rehome has not moved yet.
        emitter_key_id: row
            .safe_get_with::<Option<String>, _, _, _>("emitter_key_id", mk_err)?
            .unwrap_or_default(),
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedFamily`: the
/// [`pg_row_to_family`] row plus the V110 authority-signature columns. The
/// sig columns are read BEFORE `row` is consumed by [`pg_row_to_family`].
/// Callers gate the query on non-NULL/non-empty `authority_key_id`, so this
/// always sees a genuinely signed row.
fn pg_row_to_signed_family(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedFamily, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let supersede_proof = pg_supersede_proof(&row)?;
    // v52.0.0 (#955, V162) — the founding co-signatures.
    let cosignatures = pg_roster_cosignatures(&row)?;
    let family = pg_row_to_family(row)?;
    Ok(crate::federation::SignedFamily {
        family,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        supersede_proof,
        cosignatures,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedCommunity`. Structural
/// mirror of [`pg_row_to_signed_family`].
fn pg_row_to_signed_community(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedCommunity, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let supersede_proof = pg_supersede_proof(&row)?;
    // v50.0.0 (CIRISPersist#926, V158) — same codec as the roster rows' V153.
    let cosignatures = pg_roster_cosignatures(&row)?;
    // v50.0.0 (CIRISPersist#926, V158) — the row's chain.
    let lineage_v: serde_json::Value =
        row.safe_get_with("lineage", crate::federation::Error::Backend)?;
    let lineage = serde_json::from_value(lineage_v)
        .map_err(|e| crate::federation::Error::Backend(format!("lineage deserialize: {e}")))?;
    let community = pg_row_to_community(row)?;
    Ok(crate::federation::SignedCommunity {
        community,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        supersede_proof,
        cosignatures,
        lineage,
    })
}

/// v49.0.0 (CIRISPersist#910.5, V155) — the nullable `supersede_proof` JSONB
/// column → the typed proof the signed since-read serves.
fn pg_supersede_proof(
    row: &tokio_postgres::Row,
) -> Result<Option<crate::federation::GroupSupersedeProof>, crate::federation::Error> {
    let value: Option<serde_json::Value> =
        row.safe_get_with("supersede_proof", crate::federation::Error::Backend)?;
    value
        .map(|v| {
            serde_json::from_value(v).map_err(|e| {
                crate::federation::Error::Backend(format!("supersede_proof decode: {e}"))
            })
        })
        .transpose()
}

/// v49.0.0 (CIRISPersist#910.5, V155) — the typed proof → the column's JSONB
/// value (`None` stays NULL).
fn pg_supersede_proof_value(
    proof: Option<&crate::federation::GroupSupersedeProof>,
) -> Result<Option<serde_json::Value>, crate::federation::Error> {
    proof
        .map(|p| {
            serde_json::to_value(p).map_err(|e| {
                crate::federation::Error::Backend(format!("supersede_proof serialize: {e}"))
            })
        })
        .transpose()
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedLocationProof`. Structural
/// mirror of [`pg_row_to_signed_family`].
fn pg_row_to_signed_location_proof(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedLocationProof, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let location_proof = pg_row_to_location_proof(row)?;
    Ok(crate::federation::SignedLocationProof {
        location_proof,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedFamilyMembershipRevocation`.
/// Structural mirror of [`pg_row_to_signed_family`].
fn pg_row_to_signed_family_membership_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedFamilyMembershipRevocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let cosignatures = pg_roster_cosignatures(&row)?;
    let family_membership_revocation = pg_row_to_family_membership_revocation(row)?;
    Ok(crate::federation::SignedFamilyMembershipRevocation {
        family_membership_revocation,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row →
/// `SignedCommunityMembershipRevocation`. Structural mirror of
/// [`pg_row_to_signed_family`].
fn pg_row_to_signed_community_membership_revocation(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedCommunityMembershipRevocation, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let cosignatures = pg_roster_cosignatures(&row)?;
    let community_membership_revocation = pg_row_to_community_membership_revocation(row)?;
    Ok(crate::federation::SignedCommunityMembershipRevocation {
        community_membership_revocation,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

fn pg_row_to_community_membership_widening(
    row: tokio_postgres::Row,
) -> Result<crate::federation::CommunityMembershipWidening, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    Ok(crate::federation::CommunityMembershipWidening {
        community_key_id: row.safe_get_with("community_key_id", mk_err)?,
        member_key_id: row.safe_get_with("member_key_id", mk_err)?,
        joined_at: row.safe_get_with("joined_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        role: row.safe_get_with("role", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_family_membership_widening(
    row: tokio_postgres::Row,
) -> Result<crate::federation::FamilyMembershipWidening, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    Ok(crate::federation::FamilyMembershipWidening {
        family_key_id: row.safe_get_with("family_key_id", mk_err)?,
        member_key_id: row.safe_get_with("member_key_id", mk_err)?,
        joined_at: row.safe_get_with("joined_at", mk_err)?,
        effective_at: row.safe_get_with("effective_at", mk_err)?,
        role: row.safe_get_with("role", mk_err)?,
        persist_row_hash: row.safe_get_with("persist_row_hash", mk_err)?,
    })
}

fn pg_row_to_signed_family_membership_widening(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedFamilyMembershipWidening, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let cosignatures = pg_roster_cosignatures(&row)?;
    let family_membership_widening = pg_row_to_family_membership_widening(row)?;
    Ok(crate::federation::SignedFamilyMembershipWidening {
        family_membership_widening,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

fn pg_row_to_signed_community_membership_widening(
    row: tokio_postgres::Row,
) -> Result<crate::federation::SignedCommunityMembershipWidening, crate::federation::Error> {
    let mk_err = crate::federation::Error::Backend;
    let authority_key_id: String = row.safe_get_with("authority_key_id", mk_err)?;
    let scrub_signature_classical: String =
        row.safe_get_with("scrub_signature_classical", mk_err)?;
    let scrub_signature_pqc: Option<String> = row.safe_get_with("scrub_signature_pqc", mk_err)?;
    let cosignatures = pg_roster_cosignatures(&row)?;
    let community_membership_widening = pg_row_to_community_membership_widening(row)?;
    Ok(crate::federation::SignedCommunityMembershipWidening {
        community_membership_widening,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

/// v0.3.5 (CIRISLens#8 ASK 3) — Convert a postgres row from
/// `cirislens.trace_events` to `(event_id, TraceEventRow)`. Used by
/// `Backend::fetch_trace_events_page`. Column order MUST match the
/// SELECT clause; we read by name here to make additions safer.
fn pg_row_to_event_row(row: tokio_postgres::Row) -> Result<(i64, TraceEventRow), Error> {
    use crate::schema::{ReasoningEventType, TraceLevel};
    // v0.5.4 (CIRISPersist#28) — every column read goes through
    // safe_get_with so NULL-on-deserialize becomes typed store::Error,
    // not a Rust panic. Same shape as v0.5.3's ReadEngine sweep,
    // adapted for store::Error::Backend.
    let event_type_str: String = row.safe_get_with("event_type", Error::Backend)?;
    let event_type = ReasoningEventType::from_wire_str(&event_type_str).ok_or_else(|| {
        Error::Backend(format!(
            "unknown event_type in trace_events row: {event_type_str}"
        ))
    })?;
    let trace_level_str: String = row.safe_get_with("trace_level", Error::Backend)?;
    let trace_level = match trace_level_str.as_str() {
        "generic" => TraceLevel::Generic,
        "detailed" => TraceLevel::Detailed,
        "full_traces" => TraceLevel::FullTraces,
        other => {
            return Err(Error::Backend(format!("unknown trace_level: {other}")));
        }
    };
    let verification_source_str: String =
        row.safe_get_with("verification_source", Error::Backend)?;
    let verification_source = crate::store::VerificationSource::from_wire_str(
        &verification_source_str,
    )
    .ok_or_else(|| {
        Error::Backend(format!(
            "unknown verification_source in trace_events row: {verification_source_str}"
        ))
    })?;
    let attempt_index_i32: i32 = row.safe_get_with("attempt_index", Error::Backend)?;
    let attempt_index = u32::try_from(attempt_index_i32).map_err(|_| {
        Error::Backend(format!(
            "attempt_index {attempt_index_i32} negative — schema CHECK should have rejected"
        ))
    })?;
    let payload_value: serde_json::Value = row.safe_get_with("payload", Error::Backend)?;
    let payload = match payload_value {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };

    let event_id: i64 = row.safe_get_with("event_id", Error::Backend)?;
    Ok((
        event_id,
        TraceEventRow {
            trace_id: row.safe_get_with("trace_id", Error::Backend)?,
            thought_id: row.safe_get_with("thought_id", Error::Backend)?,
            task_id: row.safe_get_with("task_id", Error::Backend)?,
            step_point: row.safe_get_with("step_point", Error::Backend)?,
            event_type,
            attempt_index,
            ts: row.safe_get_with("ts", Error::Backend)?,
            agent_name: row.safe_get_with("agent_name", Error::Backend)?,
            agent_id_hash: row.safe_get_with("agent_id_hash", Error::Backend)?,
            cognitive_state: row.safe_get_with("cognitive_state", Error::Backend)?,
            trace_level,
            payload,
            cost_llm_calls: row.safe_get_with("cost_llm_calls", Error::Backend)?,
            cost_tokens: row.safe_get_with("cost_tokens", Error::Backend)?,
            cost_usd: row.safe_get_with("cost_usd", Error::Backend)?,
            signature: row.safe_get_with("signature", Error::Backend)?,
            signing_key_id: row.safe_get_with("signing_key_id", Error::Backend)?,
            signature_verified: row.safe_get_with("signature_verified", Error::Backend)?,
            verification_source,
            schema_version: row.safe_get_with("schema_version", Error::Backend)?,
            pii_scrubbed: row.safe_get_with("pii_scrubbed", Error::Backend)?,
            original_content_hash: row.safe_get_with("original_content_hash", Error::Backend)?,
            scrub_key_id: row.safe_get_with("scrub_key_id", Error::Backend)?,
            scrub_timestamp: row.safe_get_with("scrub_timestamp", Error::Backend)?,
            // v32.0.0 (#690, V127) — read back so a verifier can rebuild the
            // scrub-treatment claim. NULL stays NULL: a pre-v32.0.0 row
            // made no treatment claim, and coercing that to `false` would
            // assert it was checked and found unscrubbed.
            // v32.1.0 (#606) — read back so callers can see this node's own
            // intake instant; `MAX()` of it is the liveness reading.
            admitted_at: row.safe_get_with("admitted_at", Error::Backend)?,
            scrub_ner_ran: row.safe_get_with("scrub_ner_ran", Error::Backend)?,
            scrub_applied_trace_level: row
                .safe_get_with("scrub_applied_trace_level", Error::Backend)?,
            scrub_model_digest: row.safe_get_with("scrub_model_digest", Error::Backend)?,
            agent_role: row.safe_get_with("agent_role", Error::Backend)?,
            agent_template: row.safe_get_with("agent_template", Error::Backend)?,
            deployment_domain: row.safe_get_with("deployment_domain", Error::Backend)?,
            deployment_type: row.safe_get_with("deployment_type", Error::Backend)?,
            deployment_region: row.safe_get_with("deployment_region", Error::Backend)?,
            deployment_trust_mode: row.safe_get_with("deployment_trust_mode", Error::Backend)?,
            // v4.0 (CIRISPersist#160, V060). cohort_scope is NOT NULL
            // DEFAULT 'federation' on the column; cohort_target_id is
            // nullable. Read both back so round-trips preserve the
            // §4.3 scope target.
            cohort_scope: row.safe_get_with("cohort_scope", Error::Backend)?,
            cohort_target_id: row.safe_get_with("cohort_target_id", Error::Backend)?,
            // v7.2.0 per-trace ML-DSA-65 hybrid columns (V083, #225).
            // Nullable: classical-only legacy / pre-verified rows read
            // back None; hybrid rows round-trip both halves.
            signature_ml_dsa_65: row.safe_get_with("signature_ml_dsa_65", Error::Backend)?,
            pubkey_ml_dsa_65: row.safe_get_with("pubkey_ml_dsa_65", Error::Backend)?,
            pqc_key_id: row.safe_get_with("pqc_key_id", Error::Backend)?,
        },
    ))
}

fn trace_level_str(t: crate::schema::TraceLevel) -> &'static str {
    match t {
        crate::schema::TraceLevel::Generic => "generic",
        crate::schema::TraceLevel::Detailed => "detailed",
        crate::schema::TraceLevel::FullTraces => "full_traces",
    }
}

fn llm_status_str(s: crate::schema::LlmCallStatus) -> &'static str {
    match s {
        crate::schema::LlmCallStatus::Ok => "ok",
        crate::schema::LlmCallStatus::Timeout => "timeout",
        crate::schema::LlmCallStatus::RateLimited => "rate_limited",
        crate::schema::LlmCallStatus::ModelNotAvailable => "model_not_available",
        crate::schema::LlmCallStatus::InstructorRetry => "instructor_retry",
        crate::schema::LlmCallStatus::OtherError => "other_error",
    }
}

/// v0.5.0 (CIRISPersist#23 §B) — Decode a `cirislens.trace_llm_calls`
/// row into a typed [`TraceLlmCallRow`]. Mirrors `pg_row_to_event_row`
/// for the LLM-call table; reads only the columns selected by
/// `get_trace_detail`'s LLM-calls SELECT.
fn pg_row_to_llm_call_row(
    row: &tokio_postgres::Row,
) -> Result<crate::store::types::TraceLlmCallRow, crate::read::Error> {
    use crate::schema::{LlmCallStatus, ReasoningEventType};

    let parent_event_type_str: String = row.safe_get("parent_event_type")?;
    let parent_event_type =
        ReasoningEventType::from_wire_str(&parent_event_type_str).ok_or_else(|| {
            crate::read::Error::Backend(format!(
                "unknown parent_event_type in trace_llm_calls: {parent_event_type_str}"
            ))
        })?;

    let status_str: String = row.safe_get("status")?;
    let status = match status_str.as_str() {
        "ok" => LlmCallStatus::Ok,
        "timeout" => LlmCallStatus::Timeout,
        "rate_limited" => LlmCallStatus::RateLimited,
        "model_not_available" => LlmCallStatus::ModelNotAvailable,
        "instructor_retry" => LlmCallStatus::InstructorRetry,
        "other_error" => LlmCallStatus::OtherError,
        other => {
            return Err(crate::read::Error::Backend(format!(
                "unknown llm_call status: {other}"
            )))
        }
    };

    let parent_attempt_index_i32: i32 = row.safe_get("parent_attempt_index")?;
    let parent_attempt_index = u32::try_from(parent_attempt_index_i32).map_err(|_| {
        crate::read::Error::Backend(format!(
            "parent_attempt_index {parent_attempt_index_i32} negative"
        ))
    })?;
    let attempt_index_i32: i32 = row.safe_get("attempt_index")?;
    let attempt_index = u32::try_from(attempt_index_i32).map_err(|_| {
        crate::read::Error::Backend(format!("attempt_index {attempt_index_i32} negative"))
    })?;

    Ok(crate::store::types::TraceLlmCallRow {
        trace_id: row.safe_get("trace_id")?,
        thought_id: row.safe_get("thought_id")?,
        task_id: row.safe_get("task_id")?,
        parent_event_id: row.safe_get("parent_event_id")?,
        parent_event_type,
        parent_attempt_index,
        attempt_index,
        ts: row.safe_get("ts")?,
        duration_ms: row.safe_get("duration_ms")?,
        handler_name: row.safe_get("handler_name")?,
        service_name: row.safe_get("service_name")?,
        model: row.safe_get("model")?,
        base_url: row.safe_get("base_url")?,
        response_model: row.safe_get("response_model")?,
        prompt_tokens: row.safe_get("prompt_tokens")?,
        completion_tokens: row.safe_get("completion_tokens")?,
        prompt_bytes: row.safe_get("prompt_bytes")?,
        completion_bytes: row.safe_get("completion_bytes")?,
        cost_usd: row.safe_get("cost_usd")?,
        status,
        error_class: row.safe_get("error_class")?,
        attempt_count: row.safe_get("attempt_count")?,
        retry_count: row.safe_get("retry_count")?,
        prompt_hash: row.safe_get("prompt_hash")?,
        prompt: row.safe_get("prompt")?,
        response_text: row.safe_get("response_text")?,
    })
}

// ─── PgRowExt — NULL-safe row decode helper (v0.5.3, CIRISPersist#26)
//
// `tokio_postgres::Row::get::<_, T>` panics when the column is NULL
// and `T: FromSql` doesn't accept NULL (i.e. T is not `Option<_>`).
// Pre-v0.5.3 every `row.get(col)` in this file was a latent panic
// site; CIRISPersist#24 realized one (SUM-on-empty-CTE → NULL → panic
// → SIGABRT cascade across uvicorn workers).
//
// `PgRowExt::safe_get` wraps `try_get` with a typed Backend error
// mapping. Panics become `read::Error::Backend(...)` — lens HTTP 500
// instead of process abort. The error message names the column so
// future operators can triage without source-diving.
//
// Sweep scope (v0.5.4 — CIRISPersist#28): every `tokio_postgres::Row`
// read in this file now goes through `safe_get` or `safe_get_with`.
// Includes the v0.5.0 ReadEngine impl (v0.5.3 baseline) plus the
// pre-v0.5.0 surface: `pg_row_to_event_row`, `pg_row_to_outbound_row`,
// `pg_row_to_key_record`, `pg_row_to_attestation`, `pg_row_to_revocation`,
// the federation pending lists, the outbound dequeue + DSAR scalar
// reads, and the read-engine count rollups. The CI gate (scripts/
// hooks/pre-commit) rejects new bare `row.get(` patterns in this file
// to prevent regression.

trait PgRowExt {
    /// Decode a column with typed-error propagation, returning
    /// [`crate::read::Error`] (ReadEngine layer). v0.5.3 surface.
    ///
    /// Generic over `RowIndex` so both `safe_get("col_name")` and
    /// `safe_get(0)` work uniformly. Matches `tokio_postgres::Row::
    /// try_get`'s signature.
    fn safe_get<'a, T, I>(&'a self, idx: I) -> Result<T, crate::read::Error>
    where
        T: tokio_postgres::types::FromSql<'a>,
        I: tokio_postgres::row::RowIndex + std::fmt::Display;

    /// Decode a column with caller-supplied error constructor.
    /// v0.5.4 (CIRISPersist#28) — used by non-ReadEngine layers
    /// (federation, outbound, derived, decompose) so each layer's
    /// `Backend(String)` variant can be plugged in directly:
    ///
    /// ```ignore
    /// let bytes: Vec<u8> = row
    ///     .safe_get_with("envelope_bytes", federation::Error::Backend)?;
    /// ```
    ///
    /// All four federation-side error enums (`federation::Error`,
    /// `outbound::Error`, `derived::Error`, `store::Error`, plus
    /// `read::Error`) define `Backend(String)` as a tuple variant,
    /// which Rust treats as `Fn(String) -> E` — usable as the
    /// constructor without a closure wrapper.
    fn safe_get_with<'a, T, I, E, F>(&'a self, idx: I, err: F) -> Result<T, E>
    where
        T: tokio_postgres::types::FromSql<'a>,
        I: tokio_postgres::row::RowIndex + std::fmt::Display,
        F: FnOnce(String) -> E;
}

impl PgRowExt for tokio_postgres::Row {
    fn safe_get<'a, T, I>(&'a self, idx: I) -> Result<T, crate::read::Error>
    where
        T: tokio_postgres::types::FromSql<'a>,
        I: tokio_postgres::row::RowIndex + std::fmt::Display,
    {
        let label = format!("{idx}");
        self.try_get(idx)
            .map_err(|e| crate::read::Error::Backend(format!("decode column {label}: {e}")))
    }

    fn safe_get_with<'a, T, I, E, F>(&'a self, idx: I, err: F) -> Result<T, E>
    where
        T: tokio_postgres::types::FromSql<'a>,
        I: tokio_postgres::row::RowIndex + std::fmt::Display,
        F: FnOnce(String) -> E,
    {
        let label = format!("{idx}");
        self.try_get(idx)
            .map_err(|e| err(format!("decode column {label}: {e}")))
    }
}

// ─── ReadEngine impl (v0.5.0, CIRISPersist#23) ─────────────────────
//
// Federation read primitives — sections A/B/F/E per the v0.5.0 batch.
// Section A (list + get) shipped; B/F/E land in follow-up commits
// before the v0.5.0 tag.
//
// JSONB-extraction strategy: every TraceSummary field that lives
// inside a per-event-type payload (DMA scores, conscience flags,
// action result, thought metadata) is extracted via PostgreSQL
// FILTER (WHERE event_type = '...') aggregation in one single-pass
// GROUP BY trace_id. Avoids N+1 round-trips and keeps the SQL
// readable. Index coverage: trace_events_dedup
// (agent_id_hash, trace_id, ...) handles the trace_id-bound queries;
// trace_events_agent_ts handles agent-filtered list pagination.

/// JSONB-extraction SELECT clause shared by [`get_trace_summary`] and
/// [`list_trace_summaries`]. The leading `MIN(trace_id)` produces the
/// trace_id column for the GROUP BY result row.
// v19.2.0 (#494) — payload extraction DERIVED from the single-source
// contract (`trace_summary_contract`); see the sqlite twin for the full
// rationale. Physical columns stay literal.
static TRACE_SUMMARY_SELECT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "MIN(trace_id) AS trace_id, \
         MIN(thought_id) AS thought_id, \
         MIN(task_id) AS task_id, \
         MIN(agent_id_hash) AS agent_id_hash, \
         MIN(agent_name) AS agent_name, \
         MIN(agent_role) AS agent_role, \
         MIN(deployment_domain) AS deployment_domain, \
         MIN(deployment_type) AS deployment_type, \
         MIN(ts) AS started_at, \
         MAX(ts) AS completed_at, \
         MAX(admitted_at) AS admitted_at, \
         MIN(trace_level) AS trace_level, \
         MIN(schema_version) AS schema_version, \
         BOOL_AND(signature_verified) AS signature_verified, \
         MIN(cognitive_state) AS cognitive_state, \
         MIN(signing_key_id) AS agent_key_id, \
         {payload}, \
         MAX(cost_llm_calls) AS llm_calls, \
         MAX(cost_tokens) AS tokens_total, \
         MAX(cost_usd) AS cost_usd",
        payload = crate::trace_summary_contract::postgres_payload_select_fragment(
            &crate::trace_summary_contract::summary_fields(),
        )
    )
});

/// Convert a row produced by `TRACE_SUMMARY_SELECT` into a
/// [`crate::read::TraceSummary`]. Trace-level (`trace_level` column
/// is `TEXT` in V001 — converted via `serde_json::from_str` on the
/// quoted token).
///
/// v0.5.3 (CIRISPersist#26) — every column read goes through
/// `PgRowExt::safe_get` so a NULL-on-deserialize becomes a typed
/// `read::Error::Backend` (HTTP 500), not a process-aborting panic.
/// Option-typed fields tolerate NULL natively (Option<T>: FromSql
/// accepts NULL → None); non-Option fields surface the NULL as an
/// error with the offending column name.
fn pg_row_to_trace_summary(
    row: &tokio_postgres::Row,
) -> Result<crate::read::TraceSummary, crate::read::Error> {
    use crate::schema::TraceLevel;
    let trace_level_str: String = row.safe_get("trace_level")?;
    let trace_level: TraceLevel = serde_json::from_str(&format!("\"{trace_level_str}\""))
        .map_err(|e| crate::read::Error::Backend(format!("trace_level decode: {e}")))?;

    Ok(crate::read::TraceSummary {
        trace_id: row.safe_get("trace_id")?,
        thought_id: row.safe_get("thought_id")?,
        task_id: row.safe_get("task_id")?,
        agent_id_hash: row.safe_get("agent_id_hash")?,
        agent_key_id: row.safe_get("agent_key_id")?,
        agent_name: row.safe_get("agent_name")?,
        agent_role: row.safe_get("agent_role")?,
        deployment_domain: row.safe_get("deployment_domain")?,
        deployment_type: row.safe_get("deployment_type")?,
        started_at: row.safe_get("started_at")?,
        completed_at: row.safe_get("completed_at")?,
        admitted_at: row.safe_get("admitted_at")?,
        trace_level,
        schema_version: row.safe_get("schema_version")?,
        // BOOL_AND result may be NULL for an empty group; default to
        // false for the safety property.
        signature_verified: row
            .safe_get::<Option<bool>, _>("signature_verified")?
            .unwrap_or(false),
        cognitive_state: row.safe_get("cognitive_state")?,
        thought_type: row.safe_get("thought_type")?,
        thought_depth: row.safe_get("thought_depth")?,
        csdma_plausibility_score: row.safe_get("csdma_plausibility_score")?,
        dsdma_domain_alignment: row.safe_get("dsdma_domain_alignment")?,
        dsdma_domain: row.safe_get("dsdma_domain")?,
        idma_k_eff: row.safe_get("idma_k_eff")?,
        idma_correlation_risk: row.safe_get("idma_correlation_risk")?,
        idma_fragility_flag: row.safe_get("idma_fragility_flag")?,
        idma_phase: row.safe_get("idma_phase")?,
        conscience_passed: row.safe_get("conscience_passed")?,
        action_was_overridden: row.safe_get("action_was_overridden")?,
        entropy_passed: row.safe_get("entropy_passed")?,
        coherence_passed: row.safe_get("coherence_passed")?,
        optimization_veto_passed: row.safe_get("optimization_veto_passed")?,
        epistemic_humility_passed: row.safe_get("epistemic_humility_passed")?,
        pdma_plausibility_score: row.safe_get("pdma_plausibility_score")?,
        pdma_domain_alignment: row.safe_get("pdma_domain_alignment")?,
        pdma_ethical_alignment_score: row.safe_get("pdma_ethical_alignment_score")?,
        pdma_weight_alignment_score: row.safe_get("pdma_weight_alignment_score")?,
        idma_rule_decline: row.safe_get("idma_rule_decline")?,
        idma_rule_none: row.safe_get("idma_rule_none")?,
        idma_change_stated: row.safe_get("idma_change_stated")?,
        iris_v_failed: row.safe_get("iris_v_failed")?,
        iris_g_failed: row.safe_get("iris_g_failed")?,
        iris_f_failed: row.safe_get("iris_f_failed")?,
        m1_confidence: row.safe_get("m1_confidence")?,
        agent_identity_ref: None,
        benefit_exchanged: row.safe_get("benefit_exchanged")?,
        requester_kind: row.safe_get("requester_kind")?,
        run_kind: row.safe_get("run_kind")?,
        agent_version: row.safe_get("agent_version")?,
        verify_version: row.safe_get("verify_version")?,
        policy_version: row.safe_get("policy_version")?,
        signed_guidance_in_force: row.safe_get("signed_guidance_in_force")?,
        amendment_in_force: row.safe_get("amendment_in_force")?,
        id_scoped: row.safe_get("id_scoped")?,
        advisory_rule: row.safe_get("advisory_rule")?,
        accord_manifest_sha256: row.safe_get("accord_manifest_sha256")?,
        template_manifest_sha256: row.safe_get("template_manifest_sha256")?,
        reasoning_manifest_sha256: row.safe_get("reasoning_manifest_sha256")?,
        profile_in_force_sha256: row.safe_get("profile_in_force_sha256")?,
        profile_in_force_status: row.safe_get("profile_in_force_status")?,
        selected_action: row.safe_get("selected_action")?,
        action_success: row.safe_get("action_success")?,
        llm_calls: row.safe_get("llm_calls")?,
        tokens_total: row.safe_get("tokens_total")?,
        cost_usd: row.safe_get("cost_usd")?,
    })
}

/// Per-trace rollup SELECT for `get_repository_statistics` (#159).
///
/// One row per `trace_id`; the score / flag fields are the V042
/// per-event `payload` extractions (same `FILTER (WHERE event_type =
/// '...')` shape as [`TRACE_SUMMARY_SELECT`]). Decoded into
/// [`crate::ceg::aggregates::repository::PerTraceRow`] by
/// [`pg_row_to_per_trace`]; the Rust-side [`fold_statistics`] aggregates
/// a second time over these rows.
///
/// [`fold_statistics`]: crate::ceg::aggregates::repository::fold_statistics
const REPO_PER_TRACE_SELECT: &str = "\
    MAX(deployment_domain) AS deployment_domain, \
    MAX(agent_id_hash) AS agent_id_hash, \
    AVG((payload->>'csdma_plausibility_score')::float8) \
        FILTER (WHERE event_type = 'DMA_RESULTS') AS plausibility, \
    AVG((payload->>'dsdma_domain_alignment')::float8) \
        FILTER (WHERE event_type = 'DMA_RESULTS') AS alignment, \
    BOOL_AND((payload->>'conscience_passed')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS conscience_passed, \
    BOOL_OR((payload->>'action_was_overridden')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS action_was_overridden, \
    BOOL_AND((payload->>'entropy_passed')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS entropy_passed, \
    BOOL_AND((payload->>'coherence_passed')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS coherence_passed, \
    BOOL_AND((payload->>'optimization_veto_passed')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS optimization_veto_passed, \
    BOOL_AND((payload->>'epistemic_humility_passed')::bool) \
        FILTER (WHERE event_type = 'CONSCIENCE_RESULT') AS epistemic_humility_passed, \
    MAX(payload->>'action_executed') \
        FILTER (WHERE event_type = 'ACTION_RESULT') AS selected_action, \
    BOOL_AND((payload->>'success')::bool) \
        FILTER (WHERE event_type = 'ACTION_RESULT') AS action_success, \
    BOOL_OR((payload->>'idma_fragility_flag')::bool) \
        FILTER (WHERE event_type = 'IDMA_RESULT') AS fragility_flag, \
    MAX(payload->>'idma_phase') \
        FILTER (WHERE event_type = 'IDMA_RESULT') AS fragility_phase";

/// Decode a [`REPO_PER_TRACE_SELECT`] row into a `PerTraceRow`. Every
/// score / flag field is `Option`-typed so a trace that did not emit the
/// corresponding event folds in as a NULL the §6.3 `sample_count`
/// excludes honestly. Reads go through `safe_get` (CIRISPersist#28 — no
/// bare `Row::get` in the postgres backend; `Option<T>: FromSql` accepts
/// NULL → None natively).
fn pg_row_to_per_trace(
    row: &tokio_postgres::Row,
) -> Result<crate::ceg::aggregates::repository::PerTraceRow, crate::read::Error> {
    Ok(crate::ceg::aggregates::repository::PerTraceRow {
        deployment_domain: row.safe_get("deployment_domain")?,
        agent_id_hash: row.safe_get("agent_id_hash")?,
        plausibility: row.safe_get("plausibility")?,
        alignment: row.safe_get("alignment")?,
        conscience_passed: row.safe_get("conscience_passed")?,
        action_was_overridden: row.safe_get("action_was_overridden")?,
        entropy_passed: row.safe_get("entropy_passed")?,
        coherence_passed: row.safe_get("coherence_passed")?,
        optimization_veto_passed: row.safe_get("optimization_veto_passed")?,
        epistemic_humility_passed: row.safe_get("epistemic_humility_passed")?,
        selected_action: row.safe_get("selected_action")?,
        action_success: row.safe_get("action_success")?,
        fragility_flag: row.safe_get("fragility_flag")?,
        fragility_phase: row.safe_get("fragility_phase")?,
    })
}

/// HAVING fragment restricting the rolled-up per-trace set to the given
/// task classes (`get_repository_statistics` `task_classes`
/// discriminator). Mirrors `TaskClass::from_task_id` prefix logic via
/// `MAX(task_id)` LIKE predicates so the server-side filter matches the
/// canonical Rust derivation.
fn pg_task_class_having(classes: &[crate::ceg::TaskClass]) -> String {
    use crate::ceg::TaskClass;
    let mut ors: Vec<String> = Vec::new();
    for c in classes {
        let pred = match c {
            TaskClass::QaEval => "MAX(task_id) LIKE 'qa\\_%' OR MAX(task_id) LIKE 'qa-eval%'",
            TaskClass::RealUserDiscord => "MAX(task_id) LIKE 'real\\_user\\_discord\\_%'",
            TaskClass::RealUserCli => "MAX(task_id) LIKE 'real\\_user\\_cli\\_%'",
            TaskClass::RealUserApi => "MAX(task_id) LIKE 'real\\_user\\_api\\_%'",
            TaskClass::WakeupRitual => {
                "POSITION('wakeup' IN MAX(task_id)) > 0 \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_%'"
            }
            TaskClass::Discord => {
                "MAX(task_id) LIKE 'discord\\_%' \
                 AND POSITION('wakeup' IN MAX(task_id)) = 0"
            }
            TaskClass::Other => {
                "MAX(task_id) IS NOT NULL \
                 AND MAX(task_id) NOT LIKE 'qa\\_%' \
                 AND MAX(task_id) NOT LIKE 'qa-eval%' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_discord\\_%' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_cli\\_%' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_api\\_%' \
                 AND MAX(task_id) NOT LIKE 'discord\\_%' \
                 AND POSITION('wakeup' IN MAX(task_id)) = 0"
            }
        };
        ors.push(format!("({pred})"));
    }
    format!("({})", ors.join(" OR "))
}

/// Fill `agent_key_ids` on a filter that names an `agent_identity_ref`: the
/// store's distinct non-reference keys, resolved by the one resolver.
async fn pg_expand_agent_ref(
    b: &PostgresBackend,
    mut filter: crate::read::TraceFilter,
) -> Result<crate::read::TraceFilter, crate::read::Error> {
    let Some(r) = filter.agent_identity_ref.clone() else {
        return Ok(filter);
    };
    if !ciris_verify_core::edition2::is_identity_ref(&r) {
        return Ok(filter);
    }
    let client = b
        .checkout()
        .await
        .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
    let rows = client
        .query(
            "SELECT DISTINCT signing_key_id FROM cirislens.trace_events \
             WHERE signing_key_id IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| crate::read::Error::Backend(format!("agent_ref: {e}")))?;
    let named = rows
        .iter()
        .map(|r| r.safe_get::<String, _>(0))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|k| !ciris_verify_core::edition2::is_identity_ref(k))
        .collect();
    drop(client);
    filter.agent_key_ids = Some(
        crate::ceg::list::agent_identity::keys_of(b, &r, named)
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agent_ref resolve: {e}")))?,
    );
    Ok(filter)
}

impl crate::read::ReadEngine for PostgresBackend {
    /// Section A: paged trace summary listing.
    ///
    /// Algorithm:
    /// 1. Apply [`TraceFilter`] WHERE clauses on `trace_events`.
    /// 2. GROUP BY trace_id with FILTER aggregation per event_type
    ///    (see [`TRACE_SUMMARY_SELECT`]).
    /// 3. ORDER BY started_at DESC, trace_id DESC.
    /// 4. Cursor: `(started_at, trace_id) < (cursor.last_started_at, cursor.last_trace_id)`
    ///    using row-tuple comparison.
    /// 5. LIMIT $limit.
    ///
    /// Index coverage: `agent_id_hash` filter hits `trace_events_dedup`
    /// (agent_id_hash leading); `agent_name` filter hits
    /// `trace_events_agent_ts`. No-filter listing scans the time
    /// hypertable in newest-first order.
    async fn list_trace_summaries(
        &self,
        filter: crate::read::TraceFilter,
        cursor: Option<crate::read::TraceCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TraceListPage, crate::read::Error> {
        let filter = pg_expand_agent_ref(self, filter).await?;
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in 1..=10000, got {limit}"
            )));
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "cursor version {} not supported (expected v1)",
                    c.version
                )));
            }
        }

        let mut client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Build the WHERE clause. Bind parameters accumulate in order
        // ($1..$N); we collect typed boxes so the slice can outlive
        // the format! closure.
        // v47.1.0 (#844) — the shared predicate; see `pg_trace_filter_parts`.
        let (mut where_parts, mut params) = pg_trace_filter_parts(&filter)?;

        // §4.3 scope gate — AND-composed onto the trace WHERE. The
        // predicate's `$n` placeholders are rebased onto the next free
        // slot (params.len()) and its params appended in bind order.
        {
            let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }
        // v53.1.5 — two phases, the sqlite twin's shape (see
        // `sqlite_trace_summary_plan` for the fault): phase 1 names the
        // page's trace_ids from `(trace_id, MIN(ts))` alone; phase 2 runs
        // the aggregate select over those ids (`= ANY($n)`, one text[]
        // bind) under the same predicate. Phase 2's predicate + binds are
        // fixed here, before the cursor/limit params join phase 1's.
        let phase2_ids_p = params.len() + 1;
        let phase2_where = {
            let mut parts = where_parts.clone();
            parts.push(format!("trace_id = ANY(${phase2_ids_p})"));
            format!("WHERE {}", parts.join(" AND "))
        };
        let phase2_sql = format!(
            "SELECT {select} \
             FROM cirislens.trace_events \
             {phase2_where} \
             GROUP BY trace_id \
             ORDER BY started_at DESC, trace_id DESC",
            select = *TRACE_SUMMARY_SELECT,
        );
        let phase2_fixed = params.len();

        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_parts.join(" AND "))
        };

        // HAVING gates the cursor on the GROUPED row's started_at /
        // trace_id (cannot use WHERE since started_at = MIN(ts) is an
        // aggregate). Row-tuple comparison gives strict-less-than
        // ordering matching the ORDER BY direction.
        let having_sql = match &cursor {
            Some(_) => {
                params.push(Box::new(cursor.as_ref().unwrap().last_started_at));
                let p1 = params.len();
                params.push(Box::new(cursor.as_ref().unwrap().last_trace_id.clone()));
                let p2 = params.len();
                format!("HAVING (MIN(ts), MIN(trace_id)) < (${p1}, ${p2})")
            }
            None => String::new(),
        };

        params.push(Box::new(limit));
        let limit_p = params.len();

        let phase1_sql = format!(
            "SELECT trace_id, MIN(ts) AS started_at \
             FROM cirislens.trace_events \
             {where_sql} \
             GROUP BY trace_id \
             {having_sql} \
             ORDER BY started_at DESC, trace_id DESC \
             LIMIT ${limit_p}"
        );

        // One REPEATABLE READ snapshot for both phases, so an event landing
        // between them cannot move a trace's started_at under the page.
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_trace_summaries begin: {e}")))?;

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let ids: Vec<String> = tx
            .query(&phase1_sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_trace_summaries: {e}")))?
            .iter()
            .map(|r| r.safe_get_with(0, crate::read::Error::Backend))
            .collect::<Result<_, _>>()?;

        let mut items: Vec<crate::read::TraceSummary> = Vec::with_capacity(ids.len());
        if !ids.is_empty() {
            let mut phase2_params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params_ref[..phase2_fixed].to_vec();
            phase2_params.push(&ids);
            debug_assert_eq!(phase2_params.len(), phase2_ids_p);
            let rows = tx
                .query(&phase2_sql, &phase2_params[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("list_trace_summaries: {e}")))?;
            for row in &rows {
                items.push(pg_row_to_trace_summary(row)?);
            }
        }
        // Reads only; nothing to commit, the pooled client goes back clean.
        tx.rollback()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_trace_summaries end: {e}")))?;
        // v62.0.5 (CIRISServer#931) — the agent's identity reference.
        let refs: Vec<_> = items.iter_mut().collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;

        // Cursor for next page: trailing edge of this page.
        let next_cursor = if items.len() as i64 == limit {
            items
                .last()
                .map(|s| crate::read::TraceCursor::from_trailing(s.started_at, s.trace_id.clone()))
        } else {
            None
        };

        Ok(crate::read::TraceListPage { items, next_cursor })
    }

    /// Section A: single-trace summary lookup.
    async fn trace_agents(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<String>, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        // The window and the scope gate are the ones every trace read uses.
        let filter = crate::read::TraceFilter {
            admitted_window: Some(window),
            ..Default::default()
        };
        let (where_sql, params) = build_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT DISTINCT signing_key_id FROM cirislens.trace_events {where_sql} \
             AND signing_key_id IS NOT NULL"
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("trace_agents: {e}")))?;
        let keys = rows
            .iter()
            .map(|r| r.safe_get::<String, _>(0))
            .collect::<Result<Vec<_>, _>>()?;
        crate::ceg::list::agent_identity::references_among(self, keys).await
    }

    async fn distinct_requesters(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<u64, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let row = client
            .query_one(
                "SELECT COUNT(DISTINCT rid)::bigint FROM ( \
                   SELECT trace_id, \
                     MAX(payload->>'requester_id') \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS rid, \
                     BOOL_OR((payload->>'benefit_exchanged')::bool) \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS benefit, \
                     MAX(payload->>'run_kind') \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS run_kind, \
                     MAX(signing_key_id) \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS agent \
                   FROM cirislens.trace_events GROUP BY trace_id \
                   HAVING MAX(ts) > $1 AND MAX(ts) <= $2) t \
                 WHERE agent = $3 AND benefit \
                   AND run_kind IN ('production', 'prod-personal', 'prod-managed') \
                   AND rid IS NOT NULL AND rid <> ''",
                &[&window.from, &window.to, &agent_identity_ref],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("distinct_requesters: {e}")))?;
        let n: i64 = row
            .try_get(0)
            .map_err(|e| crate::read::Error::Backend(format!("distinct_requesters: {e}")))?;
        u64::try_from(n)
            .map_err(|e| crate::read::Error::Backend(format!("distinct_requesters: {e}")))
    }

    async fn served_traces(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<Vec<crate::read::ServedTrace>, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let rows = client
            .query(
                "SELECT trace_id, done FROM ( \
                   SELECT trace_id, MAX(ts) AS done, \
                     MAX(payload->>'requester_id') \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS rid, \
                     BOOL_OR((payload->>'benefit_exchanged')::bool) \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS benefit, \
                     MAX(payload->>'run_kind') \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS run_kind, \
                     MAX(signing_key_id) \
                         FILTER (WHERE event_type = 'ACTION_RESULT') AS agent \
                   FROM cirislens.trace_events GROUP BY trace_id \
                   HAVING MAX(ts) > $1 AND MAX(ts) <= $2) t \
                 WHERE agent = $3 AND benefit \
                   AND run_kind IN ('production', 'prod-personal', 'prod-managed') \
                   AND rid IS NOT NULL AND rid <> '' \
                 ORDER BY done, trace_id",
                &[&window.from, &window.to, &agent_identity_ref],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("served_traces: {e}")))?;
        rows.iter()
            .map(|r| {
                Ok(crate::read::ServedTrace {
                    trace_id: r
                        .try_get(0)
                        .map_err(|e| crate::read::Error::Backend(format!("served_traces: {e}")))?,
                    completed: r
                        .try_get(1)
                        .map_err(|e| crate::read::Error::Backend(format!("served_traces: {e}")))?,
                })
            })
            .collect()
    }

    async fn get_trace_summary(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceSummary>, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate — trace_id is $1, scope placeholders rebase to $2+.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            vec![Box::new(trace_id.to_owned())];
        let (scope_frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            params.len(),
        );
        params.extend(sparams);
        let sql = format!(
            "SELECT {select} \
             FROM cirislens.trace_events \
             WHERE trace_id = $1 AND {scope_frag} \
             GROUP BY trace_id",
            select = *TRACE_SUMMARY_SELECT,
        );

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row_opt = client
            .query_opt(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("get_trace_summary: {e}")))?;
        let mut summary = match row_opt {
            None => None,
            Some(row) => Some(pg_row_to_trace_summary(&row)?),
        };
        let refs: Vec<_> = summary.iter_mut().collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;
        Ok(summary)
    }

    /// Section B: full trace reconstruction.
    ///
    /// Three queries, one round-trip each:
    /// 1. The summary view (reuses [`Self::get_trace_summary`]).
    /// 2. All `trace_events` rows for the trace_id, ordered by
    ///    `ts ASC` — chronological component sequence. Returned as
    ///    [`crate::read::TraceComponentRow`] (drops the per-row
    ///    signature/scrub fields — those are envelope constants
    ///    folded into [`crate::read::TraceEnvelopeRefs`]).
    /// 3. All `trace_llm_calls` rows for the trace_id, ordered by
    ///    `ts ASC`.
    ///
    /// Envelope refs are read from the first component row (per-trace
    /// constants by construction; AV-24/25 scrub envelope + signature
    /// are agent-emit-time invariants).
    async fn get_trace_detail(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceDetail>, crate::read::Error> {
        // Compose against §A's summary path — which applies the §4.3 scope
        // gate. Returns early on an absent OR scope-invisible trace; the
        // component/llm sub-reads below are keyed by the already-admitted
        // trace_id and inherit the gate.
        let summary = match self.get_trace_summary(trace_id, scope).await? {
            Some(s) => s,
            None => return Ok(None),
        };

        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Components: full event_type spread, chronological. Reuse
        // pg_row_to_event_row to get the typed TraceEventRow then
        // strip down to TraceComponentRow.
        let event_rows = client
            .query(
                "SELECT event_id, trace_id, thought_id, task_id, step_point, event_type, \
                        attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                        trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                        signature, signing_key_id, signature_verified, schema_version, \
                        pii_scrubbed, audit_sequence_number, audit_entry_hash, \
                        audit_signature, original_content_hash, \
                        scrub_key_id, scrub_timestamp, \
                        scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                        admitted_at, \
                        agent_role, agent_template, \
                        deployment_domain, deployment_type, deployment_region, \
                        deployment_trust_mode, verification_source, \
                        cohort_scope, cohort_target_id, \
                        (SELECT s.signature_ml_dsa_65 \
                           FROM cirislens.trace_thought_signatures s \
                          WHERE s.thought_id = cirislens.trace_events.thought_id \
                            AND cirislens.trace_events.pqc_key_id IS NOT NULL) \
                          AS signature_ml_dsa_65, \
                        (SELECT k.pubkey_ml_dsa_65_base64 \
                           FROM cirislens.federation_keys k \
                          WHERE k.key_id = cirislens.trace_events.pqc_key_id) \
                          AS pubkey_ml_dsa_65, \
                        pqc_key_id \
                 FROM cirislens.trace_events \
                 WHERE trace_id = $1 \
                 ORDER BY ts ASC",
                &[&trace_id],
            )
            .await
            .map_err(|e| {
                crate::read::Error::Backend(format!("get_trace_detail components: {e}"))
            })?;

        if event_rows.is_empty() {
            // Summary returned Some but components empty? Concurrent
            // delete between round-trips. Surface as None — callers retry.
            return Ok(None);
        }

        // Envelope refs: read from the first row. AV-24/25 fields
        // are per-trace constants by construction.
        let first = &event_rows[0];
        let envelope = crate::read::TraceEnvelopeRefs {
            signature: first.safe_get("signature")?,
            signature_key_id: first.safe_get("signing_key_id")?,
            original_content_hash: first.safe_get("original_content_hash")?,
            scrub_key_id: first.safe_get("scrub_key_id")?,
            scrub_timestamp: first.safe_get("scrub_timestamp")?,
            pii_scrubbed: first
                .safe_get::<Option<bool>, _>("pii_scrubbed")?
                .unwrap_or(false),
        };

        let mut components: Vec<crate::read::TraceComponentRow> =
            Vec::with_capacity(event_rows.len());
        for row in event_rows {
            let (_event_id, full) = pg_row_to_event_row(row)
                .map_err(|e| crate::read::Error::Backend(format!("event row decode: {e}")))?;
            components.push(crate::read::TraceComponentRow {
                step_point: full.step_point,
                event_type: full.event_type,
                attempt_index: full.attempt_index,
                ts: full.ts,
                payload: full.payload,
            });
        }

        // LLM calls: chronological. Inline decode (no shared helper
        // exists — V001 trace_llm_calls is not in any other read path).
        let llm_rows = client
            .query(
                "SELECT trace_id, thought_id, task_id, parent_event_id, \
                        parent_event_type, parent_attempt_index, attempt_index, ts, \
                        duration_ms, handler_name, service_name, model, base_url, \
                        response_model, prompt_tokens, completion_tokens, prompt_bytes, \
                        completion_bytes, cost_usd, status, error_class, attempt_count, \
                        retry_count, prompt_hash, prompt, response_text \
                 FROM cirislens.trace_llm_calls \
                 WHERE trace_id = $1 \
                 ORDER BY ts ASC",
                &[&trace_id],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("get_trace_detail llm_calls: {e}")))?;

        let mut llm_calls: Vec<crate::store::types::TraceLlmCallRow> =
            Vec::with_capacity(llm_rows.len());
        for row in llm_rows {
            llm_calls.push(pg_row_to_llm_call_row(&row)?);
        }

        // `summary` came through `get_trace_summary`, which fills
        // `agent_identity_ref`.
        Ok(Some(crate::read::TraceDetail {
            summary,
            components,
            llm_calls,
            envelope,
        }))
    }

    /// Section C: task-grouped listing.
    ///
    /// Two-query design:
    ///
    /// 1. **Task page** — `cirislens.trace_events` grouped by `task_id`,
    ///    yielding `(task_id, earliest_at, latest_at, initial_observation)`.
    ///    The `initial_observation` column is extracted server-side from
    ///    `MAX(payload->>'task_description') FILTER (WHERE event_type =
    ///    'THOUGHT_START')` so the derivation is canonical across
    ///    federation peers (CIRISPersist#23 §C requirement). The page
    ///    cursor predicate uses PostgreSQL tuple-compare on
    ///    `(earliest_at, task_id)`.
    /// 2. **Traces for the page** — once we have the page's `task_id`
    ///    list, re-run the §A summary SELECT against those task_ids
    ///    only (one round-trip; `task_id = ANY($1::text[])`). Group the
    ///    rows in Rust by `task_id`.
    ///
    /// Trace ordering within a task: `thought_depth ASC NULLS LAST`
    /// then `started_at ASC` — reasoning chain reads top-to-bottom.
    /// `TaskClass` is derived in Rust via [`crate::read::TaskClass::from_task_id`]
    /// after the SQL fetch so the mapping is single-source.
    async fn list_tasks(
        &self,
        filter: crate::read::TaskFilter,
        cursor: Option<crate::read::TaskCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TaskListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Build WHERE clause matching task-level filter. task_id is
        // required to be non-null (a trace without task_id is not a
        // task; task-axis listing excludes it).
        let mut where_parts: Vec<String> = vec!["task_id IS NOT NULL".to_owned()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();

        if let Some(w) = filter.time_window {
            params.push(Box::new(w.since));
            where_parts.push(format!("ts >= ${}", params.len()));
            params.push(Box::new(w.until));
            where_parts.push(format!("ts < ${}", params.len()));
        }
        if let Some(h) = &filter.agent_id_hash {
            params.push(Box::new(h.clone()));
            where_parts.push(format!("agent_id_hash = ${}", params.len()));
        }
        if let Some(n) = &filter.agent_name {
            params.push(Box::new(n.clone()));
            where_parts.push(format!("agent_name = ${}", params.len()));
        }
        if let Some(d) = &filter.deployment_domain {
            params.push(Box::new(d.clone()));
            where_parts.push(format!("deployment_domain = ${}", params.len()));
        }
        // task_class derives from task_id prefix; translate the filter
        // to a SQL prefix-match. Keep the prefix list aligned with
        // TaskClass::from_task_id — change one, change the other.
        if let Some(tc) = filter.task_class {
            use crate::read::TaskClass;
            let predicate = match tc {
                TaskClass::QaEval => {
                    "(task_id LIKE 'qa\\_%' ESCAPE '\\' OR task_id LIKE 'qa-eval%')"
                }
                TaskClass::Discord => "task_id LIKE 'discord\\_%' ESCAPE '\\'",
                TaskClass::RealUserDiscord => {
                    "task_id LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\'"
                }
                TaskClass::RealUserCli => "task_id LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\'",
                TaskClass::RealUserApi => "task_id LIKE 'real\\_user\\_api\\_%' ESCAPE '\\'",
                TaskClass::WakeupRitual => "position('wakeup' in task_id) > 0",
                TaskClass::Other => {
                    // Inverse of every recognized prefix. Keep this in
                    // sync with TaskClass::from_task_id.
                    "(task_id NOT LIKE 'qa\\_%' ESCAPE '\\' \
                       AND task_id NOT LIKE 'qa-eval%' \
                       AND task_id NOT LIKE 'discord\\_%' ESCAPE '\\' \
                       AND task_id NOT LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
                       AND task_id NOT LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
                       AND task_id NOT LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
                       AND position('wakeup' in task_id) = 0)"
                }
            };
            where_parts.push(predicate.to_owned());
        }

        // §4.3 scope gate on the task-page trace rows. The per-task
        // trace-summary sub-query (below) is keyed by already-admitted
        // task_ids and inherits this gate.
        {
            let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }

        let where_sql = format!("WHERE {}", where_parts.join(" AND "));

        // Cursor predicate uses HAVING because earliest_at is an
        // aggregate. Tuple compare: (MIN(ts), task_id) < (last_at, last_id).
        let having_sql = match &cursor {
            None => String::new(),
            Some(c) => {
                if c.version != "v1" {
                    return Err(crate::read::Error::InvalidCursor(format!(
                        "TaskCursor version {} unsupported; v0.5.5 ships v1",
                        c.version
                    )));
                }
                params.push(Box::new(c.last_earliest_at));
                let p_at = params.len();
                params.push(Box::new(c.last_task_id.clone()));
                let p_id = params.len();
                format!("HAVING (MIN(ts), task_id) < (${p_at}, ${p_id})")
            }
        };

        params.push(Box::new(limit));
        let p_limit = params.len();

        // v19.2.0 (#494 ask 2) — extraction DERIVED from the single-source
        // contract (tier-gated: `detailed`-tier reasoning text; the
        // ungated read was a wrong-tier read on generic corpora).
        let task_page_sql = format!(
            "SELECT task_id, \
                    MIN(ts) AS earliest_at, \
                    MAX(ts) AS latest_at, \
                    {extract} \
             FROM cirislens.trace_events \
             {where_sql} \
             GROUP BY task_id \
             {having_sql} \
             ORDER BY earliest_at DESC, task_id DESC \
             LIMIT ${p_limit}",
            extract = crate::trace_summary_contract::postgres_payload_select_fragment(
                &crate::trace_summary_contract::task_page_fields(),
            )
        );

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let task_rows = client
            .query(&task_page_sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_tasks page: {e}")))?;

        if task_rows.is_empty() {
            return Ok(crate::read::TaskListPage {
                items: Vec::new(),
                next_cursor: None,
            });
        }

        // Decode the page header rows (task_id, earliest_at, latest_at,
        // initial_observation) before reaching for the per-trace SELECT.
        struct TaskHeader {
            task_id: String,
            earliest_at: chrono::DateTime<chrono::Utc>,
            latest_at: chrono::DateTime<chrono::Utc>,
            initial_observation: Option<String>,
        }
        let mut headers: Vec<TaskHeader> = Vec::with_capacity(task_rows.len());
        for row in &task_rows {
            headers.push(TaskHeader {
                task_id: row.safe_get("task_id")?,
                earliest_at: row.safe_get("earliest_at")?,
                latest_at: row.safe_get("latest_at")?,
                initial_observation: row.safe_get("initial_observation")?,
            });
        }

        // Fetch trace summaries for every task_id on this page.
        // task_id = ANY($1::text[]) hits the task_id index;
        // sub-aggregation is over trace_id.
        let task_ids: Vec<String> = headers.iter().map(|h| h.task_id.clone()).collect();
        let traces_sql = format!(
            "SELECT MAX(task_id) AS _tg_task_id, \
                    {select}, \
                    MAX((payload->>'thought_depth')::int) \
                        FILTER (WHERE event_type = 'THOUGHT_START') AS _tg_depth \
             FROM cirislens.trace_events \
             WHERE task_id = ANY($1::text[]) \
             GROUP BY trace_id \
             ORDER BY _tg_task_id ASC, \
                      _tg_depth ASC NULLS LAST, \
                      started_at ASC",
            select = *TRACE_SUMMARY_SELECT,
        );

        let trace_rows = client
            .query(&traces_sql, &[&task_ids])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_tasks traces: {e}")))?;

        // Bucket trace summaries by their group's task_id.
        let mut bucket: std::collections::HashMap<String, Vec<crate::read::TraceSummary>> =
            std::collections::HashMap::with_capacity(headers.len());
        for row in &trace_rows {
            let tg_task_id: String = row.safe_get("_tg_task_id")?;
            let summary = pg_row_to_trace_summary(row)?;
            bucket.entry(tg_task_id).or_default().push(summary);
        }

        let items: Vec<crate::read::TaskGroup> = headers
            .into_iter()
            .map(|h| {
                let traces = bucket.remove(&h.task_id).unwrap_or_default();
                let task_class = crate::read::TaskClass::from_task_id(&h.task_id);
                crate::read::TaskGroup {
                    task_id: h.task_id,
                    initial_observation: h.initial_observation,
                    task_class,
                    earliest_at: h.earliest_at,
                    latest_at: h.latest_at,
                    traces,
                }
            })
            .collect();

        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::TaskCursor::from_trailing(
                last.earliest_at,
                last.task_id.clone(),
            ))
        } else {
            None
        };

        let mut items = items;
        let refs: Vec<_> = items.iter_mut().flat_map(|g| g.traces.iter_mut()).collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;
        Ok(crate::read::TaskListPage { items, next_cursor })
    }

    /// Section D: paged LLM call listing.
    ///
    /// Joins `cirislens.trace_llm_calls` to `cirislens.trace_events`
    /// on `(trace_id, parent_event_id)` so filters on agent_id_hash /
    /// agent_name / deployment_domain reach the parent event's
    /// columns. Newest-first by `(ts, trace_id, attempt_index)`.
    async fn list_llm_calls(
        &self,
        filter: crate::read::LlmCallFilter,
        cursor: Option<crate::read::LlmCallCursor>,
        limit: i64,
        // `trace_llm_calls` carries no per-row cohort_scope; visibility is
        // inherited from the parent trace and gated at the trace layer.
        // `scope` no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCallListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let (join_sql, where_sql, params) = build_llm_filter_sql(&filter)?;
        let mut params = params;

        // Cursor predicate uses tuple compare. NULL parent_event_id
        // doesn't matter — attempt_index disambiguates within trace.
        let cursor_clause = match &cursor {
            None => String::new(),
            Some(c) => {
                if c.version != "v1" {
                    return Err(crate::read::Error::InvalidCursor(format!(
                        "LlmCallCursor version {} unsupported; v0.5.5 ships v1",
                        c.version
                    )));
                }
                params.push(Box::new(c.last_ts));
                let p_ts = params.len();
                params.push(Box::new(c.last_trace_id.clone()));
                let p_tid = params.len();
                let attempt_i32 = i32::try_from(c.last_attempt_index).map_err(|_| {
                    crate::read::Error::InvalidCursor(format!(
                        "last_attempt_index {} out of i32 range",
                        c.last_attempt_index
                    ))
                })?;
                params.push(Box::new(attempt_i32));
                let p_ai = params.len();
                let prefix = if where_sql.is_empty() { "WHERE" } else { "AND" };
                format!(
                    "{prefix} (lc.ts, lc.trace_id, lc.attempt_index) < (${p_ts}, ${p_tid}, ${p_ai})"
                )
            }
        };

        params.push(Box::new(limit));
        let p_limit = params.len();

        let sql = format!(
            "SELECT lc.trace_id, lc.thought_id, lc.task_id, lc.parent_event_id, \
                    lc.parent_event_type, lc.parent_attempt_index, lc.attempt_index, lc.ts, \
                    lc.duration_ms, lc.handler_name, lc.service_name, lc.model, lc.base_url, \
                    lc.response_model, lc.prompt_tokens, lc.completion_tokens, lc.prompt_bytes, \
                    lc.completion_bytes, lc.cost_usd, lc.status, lc.error_class, lc.attempt_count, \
                    lc.retry_count, lc.prompt_hash, lc.prompt, lc.response_text \
             FROM cirislens.trace_llm_calls lc \
             {join_sql} \
             {where_sql} {cursor_clause} \
             ORDER BY lc.ts DESC, lc.trace_id DESC, lc.attempt_index DESC \
             LIMIT ${p_limit}"
        );

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_llm_calls: {e}")))?;

        let mut items: Vec<crate::store::types::TraceLlmCallRow> = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(pg_row_to_llm_call_row(row)?);
        }

        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::LlmCallCursor::from_trailing(
                last.ts,
                last.trace_id.clone(),
                last.attempt_index,
            ))
        } else {
            None
        };

        Ok(crate::read::LlmCallListPage { items, next_cursor })
    }

    /// Section D: rolled-up LLM cost aggregate.
    ///
    /// Four GROUP BY passes share the same WHERE filter — by_model,
    /// by_agent, by_domain, and window totals. Each `SUM` is
    /// `COALESCE`'d to 0 so empty-window inputs return zeros rather
    /// than NULL (v0.5.1 / CIRISPersist#24 hygiene applied
    /// proactively). Aggregates use the join-once CTE shape so the
    /// trace_events ↔ trace_llm_calls join only runs once per call.
    async fn aggregate_llm_costs(
        &self,
        filter: crate::read::LlmCallFilter,
        // No-op — see [`Self::list_llm_calls`].
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCostAggregate, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let (join_sql, where_sql, params) = build_llm_filter_sql(&filter)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();

        // Per-model rollup. Group on model; rows where model IS NULL
        // get bucketed into "<unknown>".
        let sql_model = format!(
            "SELECT COALESCE(lc.model, '<unknown>') AS k, \
                    COUNT(*)::bigint AS call_count, \
                    COALESCE(SUM(lc.prompt_tokens), 0)::bigint AS prompt_tokens, \
                    COALESCE(SUM(lc.completion_tokens), 0)::bigint AS completion_tokens, \
                    COALESCE(SUM(lc.cost_usd), 0)::float8 AS cost_usd, \
                    COUNT(*) FILTER (WHERE lc.status != 'ok')::bigint AS error_count \
             FROM cirislens.trace_llm_calls lc \
             {join_sql} {where_sql} \
             GROUP BY k"
        );
        let model_rows = client
            .query(&sql_model, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agg_llm_costs by_model: {e}")))?;
        let mut by_model: std::collections::HashMap<String, crate::read::ModelCostStats> =
            std::collections::HashMap::with_capacity(model_rows.len());
        for row in &model_rows {
            let k: String = row.safe_get("k")?;
            by_model.insert(
                k.clone(),
                crate::read::ModelCostStats {
                    model: k,
                    call_count: row.safe_get("call_count")?,
                    prompt_tokens: row.safe_get("prompt_tokens")?,
                    completion_tokens: row.safe_get("completion_tokens")?,
                    cost_usd: row.safe_get("cost_usd")?,
                    error_count: row.safe_get("error_count")?,
                },
            );
        }

        // Per-agent rollup. Requires the parent-event join (otherwise
        // agent_id_hash isn't visible on the LLM call row).
        let join_for_agg = if join_sql.is_empty() {
            // Force-join trace_events so agent_id_hash/deployment_domain
            // are reachable even when the caller's filter doesn't
            // already require it.
            "JOIN cirislens.trace_events e \
               ON e.trace_id = lc.trace_id AND e.event_id = lc.parent_event_id"
                .to_owned()
        } else {
            join_sql.clone()
        };

        let sql_agent = format!(
            "SELECT e.agent_id_hash AS k, \
                    MAX(e.agent_name) AS agent_name, \
                    COUNT(*)::bigint AS call_count, \
                    COALESCE(SUM(lc.prompt_tokens), 0)::bigint AS prompt_tokens, \
                    COALESCE(SUM(lc.completion_tokens), 0)::bigint AS completion_tokens, \
                    COALESCE(SUM(lc.cost_usd), 0)::float8 AS cost_usd \
             FROM cirislens.trace_llm_calls lc \
             {join_for_agg} {where_sql} \
             GROUP BY k"
        );
        let agent_rows = client
            .query(&sql_agent, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agg_llm_costs by_agent: {e}")))?;
        let mut by_agent: std::collections::HashMap<String, crate::read::AgentCostStats> =
            std::collections::HashMap::with_capacity(agent_rows.len());
        for row in &agent_rows {
            let k: String = row.safe_get("k")?;
            by_agent.insert(
                k.clone(),
                crate::read::AgentCostStats {
                    agent_id_hash: k,
                    agent_name: row.safe_get("agent_name")?,
                    call_count: row.safe_get("call_count")?,
                    prompt_tokens: row.safe_get("prompt_tokens")?,
                    completion_tokens: row.safe_get("completion_tokens")?,
                    cost_usd: row.safe_get("cost_usd")?,
                },
            );
        }

        // Per-domain rollup.
        let sql_domain = format!(
            "SELECT COALESCE(e.deployment_domain, '<unknown>') AS k, \
                    COUNT(*)::bigint AS call_count, \
                    COALESCE(SUM(lc.cost_usd), 0)::float8 AS cost_usd \
             FROM cirislens.trace_llm_calls lc \
             {join_for_agg} {where_sql} \
             GROUP BY k"
        );
        let domain_rows = client
            .query(&sql_domain, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agg_llm_costs by_domain: {e}")))?;
        let mut by_domain: std::collections::HashMap<String, crate::read::DomainCostStats> =
            std::collections::HashMap::with_capacity(domain_rows.len());
        for row in &domain_rows {
            let k: String = row.safe_get("k")?;
            by_domain.insert(
                k.clone(),
                crate::read::DomainCostStats {
                    deployment_domain: k,
                    call_count: row.safe_get("call_count")?,
                    cost_usd: row.safe_get("cost_usd")?,
                },
            );
        }

        // Window totals. No GROUP BY — collapses to one row.
        let sql_totals = format!(
            "SELECT COUNT(*)::bigint AS call_count, \
                    COALESCE(SUM(lc.prompt_tokens), 0)::bigint AS prompt_tokens, \
                    COALESCE(SUM(lc.completion_tokens), 0)::bigint AS completion_tokens, \
                    COALESCE(SUM(lc.cost_usd), 0)::float8 AS cost_usd, \
                    COUNT(*) FILTER (WHERE lc.status != 'ok')::bigint AS error_count \
             FROM cirislens.trace_llm_calls lc \
             {join_sql} {where_sql}"
        );
        let totals_row = client
            .query_one(&sql_totals, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agg_llm_costs totals: {e}")))?;
        let totals = crate::read::TotalCostStats {
            call_count: totals_row.safe_get("call_count")?,
            prompt_tokens: totals_row.safe_get("prompt_tokens")?,
            completion_tokens: totals_row.safe_get("completion_tokens")?,
            cost_usd: totals_row.safe_get("cost_usd")?,
            error_count: totals_row.safe_get("error_count")?,
        };

        Ok(crate::read::LlmCostAggregate {
            time_window: filter.time_window,
            by_model,
            by_agent,
            by_domain,
            totals,
        })
    }

    /// #159: repository statistics (FSD §6.2, §10.1 single CTE).
    ///
    /// One round-trip: the `window_traces` CTE rolls every event row up
    /// to one row per `trace_id` (the V042 per-event `payload` score
    /// extraction — `csdma_plausibility_score` etc. — same `FILTER`
    /// shape as `TRACE_SUMMARY_SELECT`), AND-composing the §4.3
    /// cohort_scope predicate at the event-row level so suppressed rows
    /// never enter the rollup. The per-trace rows decode into
    /// [`crate::ceg::aggregates::repository::PerTraceRow`] and the
    /// backend-agnostic [`fold_statistics`] produces the result —
    /// byte-identical to the SQLite two-step (§10.4 parity). Routed
    /// through the §7 substrate cache.
    ///
    /// [`fold_statistics`]: crate::ceg::aggregates::repository::fold_statistics
    async fn get_repository_statistics(
        &self,
        filter: crate::ceg::RepositoryFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::ceg::RepositoryStatistics, crate::read::Error> {
        use crate::ceg::aggregates::repository as repo;

        let period = filter.window;
        let cache = &self.repo_stats_cache;
        let key =
            repo::repository_stats_cache_key(&filter, &scope, cache.config().invalidation_bucket);

        // §7.3 cache-miss path: probe → on hit return cached (cache_hit
        // already true, original evaluated_at preserved); on miss run the
        // CTE then store. §7.4 fail-honest: a backend error after a TTL
        // miss surfaces verbatim — nothing stale served.
        if let Some(cached) = cache.try_get(&key) {
            // The stored struct carries `cache_hit: false` (its value at
            // compute time); flip it on the served clone so the result
            // reports the served-from-cache fact (FSD §6.1 / §7.4). The
            // original `evaluated_at_unix_ms` is preserved — the *cached*
            // evaluation time, not now().
            let mut hit = (*cached).clone();
            hit.cache_hit = true;
            return Ok(hit);
        }

        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Build the windowed WHERE (window required) + filter discriminators.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut where_parts: Vec<String> = Vec::new();
        params.push(Box::new(period.since));
        where_parts.push(format!("ts >= ${}", params.len()));
        params.push(Box::new(period.until));
        where_parts.push(format!("ts < ${}", params.len()));
        if !filter.agent_id_hashes.is_empty() {
            params.push(Box::new(filter.agent_id_hashes.clone()));
            where_parts.push(format!("agent_id_hash = ANY(${})", params.len()));
        }
        if !filter.deployment_domains.is_empty() {
            params.push(Box::new(filter.deployment_domains.clone()));
            where_parts.push(format!("deployment_domain = ANY(${})", params.len()));
        }
        if !filter.cohort_scope_in.is_empty() {
            params.push(Box::new(filter.cohort_scope_in.clone()));
            where_parts.push(format!("cohort_scope = ANY(${})", params.len()));
        }
        // §4.3 scope gate at the event-row level.
        {
            let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }
        let where_sql = format!("WHERE {}", where_parts.join(" AND "));

        // task_class + fragility_only discriminators apply on the rolled
        // up per-trace row (HAVING), since task_id is per-trace and the
        // fragility flag is a payload rollup.
        let mut having_parts: Vec<String> = Vec::new();
        if !filter.task_classes.is_empty() {
            having_parts.push(pg_task_class_having(&filter.task_classes));
        }
        if filter.fragility_only {
            having_parts.push(
                "BOOL_OR((payload->>'idma_fragility_flag')::bool) \
                 FILTER (WHERE event_type = 'IDMA_RESULT') = true"
                    .to_string(),
            );
        }
        let having_sql = if having_parts.is_empty() {
            String::new()
        } else {
            format!("HAVING {}", having_parts.join(" AND "))
        };

        let sql = format!(
            "SELECT {select} \
             FROM cirislens.trace_events \
             {where_sql} \
             GROUP BY trace_id \
             {having_sql}",
            select = REPO_PER_TRACE_SELECT,
        );

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("get_repository_statistics: {e}")))?;

        let per_trace: Vec<repo::PerTraceRow> = rows
            .iter()
            .map(pg_row_to_per_trace)
            .collect::<Result<Vec<_>, _>>()?;

        let evaluated_at = crate::host::clock::now().timestamp_millis();
        let stats = repo::fold_statistics(period, &per_trace, evaluated_at, false);
        let size = repo::estimate_size(&stats);
        cache.store(key, stats.clone(), size);
        Ok(stats)
    }

    /// Section G: corpus shape rollup.
    ///
    /// Six GROUP BY passes share the same trace-set CTE (the distinct
    /// `trace_id`s matching the filter within the window). Each
    /// bucket map is computed at SQL layer (no client-side regex /
    /// aggregation pass) so the rollup is deterministic across
    /// federation peers. `stationarity_z_score` is reserved for the
    /// future baseline-comparison API extension; v0.5.5 returns None.
    async fn corpus_shape(
        &self,
        filter: crate::read::CorpusShapeFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::CorpusShape, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Build WHERE on trace_events. Window is required.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut where_parts: Vec<String> = Vec::new();
        params.push(Box::new(filter.time_window.since));
        where_parts.push(format!("ts >= ${}", params.len()));
        params.push(Box::new(filter.time_window.until));
        where_parts.push(format!("ts < ${}", params.len()));
        if let Some(h) = &filter.agent_id_hash {
            params.push(Box::new(h.clone()));
            where_parts.push(format!("agent_id_hash = ${}", params.len()));
        }
        if let Some(n) = &filter.agent_name {
            params.push(Box::new(n.clone()));
            where_parts.push(format!("agent_name = ${}", params.len()));
        }
        if let Some(d) = &filter.deployment_domain {
            params.push(Box::new(d.clone()));
            where_parts.push(format!("deployment_domain = ${}", params.len()));
        }
        // §4.3 scope gate. `where_sql` + `params_ref` are reused across
        // every corpus sub-query, so composing here gates the whole
        // rollup uniformly.
        {
            let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }
        let where_sql = format!("WHERE {}", where_parts.join(" AND "));
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();

        // Total distinct traces + by_task_class breakdown via task_id
        // prefix matching. Each LIKE predicate aligns with
        // TaskClass::from_task_id — keep them in sync.
        let sql_totals = format!(
            "WITH traces AS ( \
                 SELECT DISTINCT trace_id, MAX(task_id) AS task_id, \
                        MAX(agent_name) AS agent_name, \
                        MAX(agent_template) AS agent_template, \
                        MAX(deployment_region) AS deployment_region \
                 FROM cirislens.trace_events {where_sql} \
                 GROUP BY trace_id \
             ) \
             SELECT COUNT(*)::bigint AS total_traces, \
                    COUNT(*) FILTER ( \
                        WHERE task_id LIKE 'qa\\_%' ESCAPE '\\' \
                           OR task_id LIKE 'qa-eval%' \
                    )::bigint AS c_qa, \
                    COUNT(*) FILTER ( \
                        WHERE task_id LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
                    )::bigint AS c_rud, \
                    COUNT(*) FILTER ( \
                        WHERE task_id LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
                    )::bigint AS c_ruc, \
                    COUNT(*) FILTER ( \
                        WHERE task_id LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
                    )::bigint AS c_rua, \
                    COUNT(*) FILTER ( \
                        WHERE position('wakeup' in task_id) > 0 \
                          AND task_id NOT LIKE 'real\\_user\\_%' ESCAPE '\\' \
                    )::bigint AS c_wakeup, \
                    COUNT(*) FILTER ( \
                        WHERE task_id LIKE 'discord\\_%' ESCAPE '\\' \
                    )::bigint AS c_discord, \
                    COUNT(*) FILTER ( \
                        WHERE task_id IS NOT NULL \
                          AND task_id NOT LIKE 'qa\\_%' ESCAPE '\\' \
                          AND task_id NOT LIKE 'qa-eval%' \
                          AND task_id NOT LIKE 'discord\\_%' ESCAPE '\\' \
                          AND task_id NOT LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
                          AND task_id NOT LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
                          AND task_id NOT LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
                          AND position('wakeup' in task_id) = 0 \
                    )::bigint AS c_other \
             FROM traces"
        );
        let totals_row = client
            .query_one(&sql_totals, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("corpus_shape totals: {e}")))?;
        let total_traces: i64 = totals_row.safe_get("total_traces")?;
        let mut by_task_class: std::collections::HashMap<crate::read::TaskClass, i64> =
            std::collections::HashMap::new();
        for (tc, col) in [
            (crate::read::TaskClass::QaEval, "c_qa"),
            (crate::read::TaskClass::RealUserDiscord, "c_rud"),
            (crate::read::TaskClass::RealUserCli, "c_ruc"),
            (crate::read::TaskClass::RealUserApi, "c_rua"),
            (crate::read::TaskClass::WakeupRitual, "c_wakeup"),
            (crate::read::TaskClass::Discord, "c_discord"),
            (crate::read::TaskClass::Other, "c_other"),
        ] {
            let n: i64 = totals_row.safe_get(col)?;
            if n > 0 {
                by_task_class.insert(tc, n);
            }
        }

        // QA breakdowns — extract language + question_num from
        // qa_<lang>_<num> or qa-eval-<lang>-<num>. Reject malformed
        // matches via NULL filter.
        let sql_qa = format!(
            "WITH traces AS ( \
                 SELECT trace_id, MAX(task_id) AS task_id \
                 FROM cirislens.trace_events {where_sql} \
                 GROUP BY trace_id \
             ) \
             SELECT substring(task_id from '^qa[_-](?:eval[_-])?([a-z]+)[_-]') AS lang, \
                    NULLIF(substring(task_id from '^qa[_-](?:eval[_-])?[a-z]+[_-]([0-9]+)'), '')::int \
                        AS qnum, \
                    COUNT(*)::bigint AS n \
             FROM traces \
             WHERE task_id LIKE 'qa\\_%' ESCAPE '\\' OR task_id LIKE 'qa-eval%' \
             GROUP BY lang, qnum"
        );
        let qa_rows = client
            .query(&sql_qa, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("corpus_shape qa: {e}")))?;
        let mut by_qa_language: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        let mut by_qa_question_num: std::collections::HashMap<i32, i64> =
            std::collections::HashMap::new();
        for row in &qa_rows {
            let lang: Option<String> = row.safe_get("lang")?;
            let qnum: Option<i32> = row.safe_get("qnum")?;
            let n: i64 = row.safe_get("n")?;
            if let Some(lang) = lang {
                *by_qa_language.entry(lang).or_insert(0) += n;
            }
            if let Some(q) = qnum {
                *by_qa_question_num.entry(q).or_insert(0) += n;
            }
        }

        // by_agent_name + by_agent_version (= agent_template) +
        // by_deployment_region: shared CTE, per-bucket GROUP BY.
        let sql_agent = format!(
            "WITH traces AS ( \
                 SELECT trace_id, \
                        MAX(agent_name) AS agent_name, \
                        MAX(agent_template) AS agent_template, \
                        MAX(deployment_region) AS deployment_region \
                 FROM cirislens.trace_events {where_sql} \
                 GROUP BY trace_id \
             ) \
             SELECT 'an' AS k, agent_name AS v, COUNT(*)::bigint AS n FROM traces \
                 WHERE agent_name IS NOT NULL GROUP BY agent_name \
             UNION ALL \
             SELECT 'av', agent_template, COUNT(*) FROM traces \
                 WHERE agent_template IS NOT NULL GROUP BY agent_template \
             UNION ALL \
             SELECT 'dr', deployment_region, COUNT(*) FROM traces \
                 WHERE deployment_region IS NOT NULL GROUP BY deployment_region"
        );
        let agent_rows = client
            .query(&sql_agent, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("corpus_shape agent: {e}")))?;
        let mut by_agent_name: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        let mut by_agent_version: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        let mut by_deployment_region: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        for row in &agent_rows {
            let k: String = row.safe_get("k")?;
            let v: String = row.safe_get("v")?;
            let n: i64 = row.safe_get("n")?;
            match k.as_str() {
                "an" => {
                    by_agent_name.insert(v, n);
                }
                "av" => {
                    by_agent_version.insert(v, n);
                }
                "dr" => {
                    by_deployment_region.insert(v, n);
                }
                _ => {}
            }
        }

        // by_primary_model: for each trace in the window, find the
        // model with the most LLM calls; count traces per model.
        // Inline the where clause as a sub-CTE to scope LLM calls to
        // the matching trace set.
        let sql_model = format!(
            "WITH traces AS ( \
                 SELECT DISTINCT trace_id FROM cirislens.trace_events {where_sql} \
             ), \
             tm AS ( \
                 SELECT lc.trace_id, lc.model, COUNT(*) AS n_calls \
                 FROM cirislens.trace_llm_calls lc \
                 JOIN traces t ON lc.trace_id = t.trace_id \
                 WHERE lc.model IS NOT NULL \
                 GROUP BY lc.trace_id, lc.model \
             ), \
             primary_model AS ( \
                 SELECT DISTINCT ON (trace_id) trace_id, model \
                 FROM tm \
                 ORDER BY trace_id, n_calls DESC, model ASC \
             ) \
             SELECT model AS k, COUNT(*)::bigint AS n FROM primary_model GROUP BY model"
        );
        let model_rows = client
            .query(&sql_model, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("corpus_shape model: {e}")))?;
        let mut by_primary_model: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        for row in &model_rows {
            let k: String = row.safe_get("k")?;
            let n: i64 = row.safe_get("n")?;
            by_primary_model.insert(k, n);
        }

        Ok(crate::read::CorpusShape {
            window: filter.time_window,
            total_traces,
            by_task_class,
            by_qa_language,
            by_qa_question_num,
            by_agent_name,
            by_agent_version,
            by_primary_model,
            by_deployment_region,
            stationarity_z_score: None,
        })
    }

    /// Section H: scrub-stats aggregate. Two GROUP BY passes — total
    /// envelopes scrubbed + per-trace_level counts. Fields requiring
    /// v0.6.0's post-ingest classification pipeline
    /// (fields_scrubbed_total + by_entity_type) return zero/empty.
    async fn aggregate_scrub_stats(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScrubAggregate, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate — ts window is $1/$2, scope placeholders at $3+.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            vec![Box::new(window.since), Box::new(window.until)];
        let (scope_frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            params.len(),
        );
        params.extend(sparams);
        let sql = format!(
            "WITH traces AS ( \
                       SELECT trace_id, \
                              BOOL_OR(pii_scrubbed) AS scrubbed, \
                              MAX(trace_level) AS trace_level \
                       FROM cirislens.trace_events \
                       WHERE ts >= $1 AND ts < $2 AND {scope_frag} \
                       GROUP BY trace_id \
                   ) \
                   SELECT COUNT(*) FILTER (WHERE scrubbed)::bigint AS total_scrubbed, \
                          COUNT(*) FILTER (WHERE scrubbed AND trace_level = 'generic')::bigint \
                              AS c_generic, \
                          COUNT(*) FILTER (WHERE scrubbed AND trace_level = 'detailed')::bigint \
                              AS c_detailed, \
                          COUNT(*) FILTER (WHERE scrubbed AND trace_level = 'full_traces')::bigint \
                              AS c_full \
                   FROM traces"
        );

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("aggregate_scrub_stats: {e}")))?;

        let envelopes_scrubbed: i64 = row.safe_get("total_scrubbed")?;
        let mut by_trace_level: std::collections::HashMap<crate::schema::TraceLevel, i64> =
            std::collections::HashMap::new();
        for (lvl, col) in [
            (crate::schema::TraceLevel::Generic, "c_generic"),
            (crate::schema::TraceLevel::Detailed, "c_detailed"),
            (crate::schema::TraceLevel::FullTraces, "c_full"),
        ] {
            let n: i64 = row.safe_get(col)?;
            if n > 0 {
                by_trace_level.insert(lvl, n);
            }
        }

        Ok(crate::read::ScrubAggregate {
            window,
            envelopes_scrubbed,
            // v0.5.5 limitation — see ScrubAggregate doc comment.
            fields_scrubbed_total: 0,
            by_entity_type: std::collections::HashMap::new(),
            by_trace_level,
        })
    }

    /// Section I: list federation_keys with filter + cursor pagination.
    /// Newest-first by `(valid_from, key_id)`.
    async fn list_federation_keys(
        &self,
        filter: crate::read::FederationKeyFilter,
        cursor: Option<crate::read::FederationKeyCursor>,
        limit: i64,
        // `federation_keys` is the federation-tier directory — no per-row
        // cohort_scope/target. `scope` no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::FederationKeyListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let mut where_parts: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        if let Some(h) = &filter.agent_id_hash {
            params.push(Box::new(h.clone()));
            where_parts.push(format!(
                "(identity_type = 'agent' AND identity_ref = ${})",
                params.len()
            ));
        }
        if let Some(a) = &filter.algorithm {
            params.push(Box::new(a.clone()));
            where_parts.push(format!("algorithm = ${}", params.len()));
        }
        if let Some(revoked) = filter.revoked {
            let op = if revoked { "EXISTS" } else { "NOT EXISTS" };
            where_parts.push(format!(
                "{op} (SELECT 1 FROM cirislens.federation_revocations r \
                     WHERE r.revoked_key_sha256_ed25519_raw = {})",
                crate::federation::key_digest::postgres_sql_expr(
                    "cirislens.federation_keys.pubkey_ed25519_base64"
                )
            ));
        }
        if let Some(pqc) = filter.pqc_completed {
            where_parts.push(if pqc {
                "pqc_completed_at IS NOT NULL".to_owned()
            } else {
                "pqc_completed_at IS NULL".to_owned()
            });
        }
        // v3.9.3 (CIRISPersist#151) — peer-level cohort_scope membership.
        // EXISTS-join the sibling federation_peer_metadata row, matching
        // the policy_blob JSONB `cohort_scope` slot; exclude soft-removed
        // peers (removed_at IS NULL — membership is a live property).
        if let Some(cs) = &filter.cohort_scope {
            params.push(Box::new(cs.clone()));
            where_parts.push(format!(
                "EXISTS (SELECT 1 FROM cirislens.federation_peer_metadata pm \
                     WHERE pm.key_id = cirislens.federation_keys.key_id \
                       AND pm.removed_at IS NULL \
                       AND pm.policy_blob->>'cohort_scope' = ${})",
                params.len()
            ));
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "FederationKeyCursor version {} unsupported; v0.5.5 ships v1",
                    c.version
                )));
            }
            params.push(Box::new(c.last_valid_from));
            let p_at = params.len();
            params.push(Box::new(c.last_key_id.clone()));
            let p_id = params.len();
            where_parts.push(format!("(valid_from, key_id) < (${p_at}, ${p_id})"));
        }
        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_parts.join(" AND "))
        };
        params.push(Box::new(limit));
        let p_limit = params.len();
        let sql = format!(
            "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                    identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    attestation_evidence, consent_role, additional_scrubs, roles \
             FROM cirislens.federation_keys \
             {where_sql} \
             ORDER BY valid_from DESC, key_id DESC \
             LIMIT ${p_limit}"
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_federation_keys: {e}")))?;
        let items: Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> =
            rows.into_iter().map(pg_row_to_key_record).collect();
        let items =
            items.map_err(|e| crate::read::Error::Backend(format!("decode KeyRecord: {e}")))?;

        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::FederationKeyCursor::from_trailing(
                last.valid_from,
                last.key_id.clone(),
            ))
        } else {
            None
        };
        Ok(crate::read::FederationKeyListPage { items, next_cursor })
    }

    /// Section I: list federation_attestations.
    async fn list_attestations(
        &self,
        filter: crate::read::AttestationFilter,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        #[cfg(test)]
        let probe_key = filter
            .attested_key_id
            .clone()
            .or_else(|| filter.attesting_key_id.clone())
            .unwrap_or_else(|| "*".to_owned());
        // The key reaches only the test probe; an empty `String` allocates nothing.
        #[cfg(not(test))]
        let probe_key = String::new();
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let (sql, params) = pg_list_attestations_sql(&filter, cursor.as_ref(), limit, &scope)?;
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_attestations: {e}")))?;
        let bytes = pg_envelope_bytes(&rows);
        let items: Result<Vec<crate::federation::Attestation>, crate::federation::Error> =
            rows.into_iter().map(pg_row_to_attestation).collect();
        let items =
            items.map_err(|e| crate::read::Error::Backend(format!("decode Attestation: {e}")))?;
        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::AttestationCursor::from_trailing(
                last.asserted_at,
                last.attestation_id.clone(),
            ))
        } else {
            None
        };
        crate::observe::record_read(
            crate::observe::StoreBackend::Postgres,
            crate::observe::Door::ListAttestations,
            &probe_key,
            &items,
            bytes,
        );
        Ok(crate::read::AttestationListPage { items, next_cursor })
    }

    /// #135 + part of #150 — list every attestation whose subject is
    /// `target` (`attested_key_id = target`), newest-first, cursor-paged.
    /// Scope-gates (§4.3) on the attestation's own `(cohort_scope,
    /// attested_key_id)` — `attested_key_id` is the cohort-membership
    /// target (V056 added `cohort_scope` only; there is no separate
    /// `cohort_target_id` column on `federation_attestations`, so the
    /// subject doubles as the membership target, mirroring
    /// `list_attestations`). Uses
    /// `idx_federation_attestations_v060_by_target
    /// (attested_key_id, cohort_scope, asserted_at DESC)`.
    async fn list_attestations_for(
        &self,
        target: &str,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let mut where_parts: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        // The by-target predicate — the leading index column.
        params.push(Box::new(target.to_owned()));
        where_parts.push(format!("attested_key_id = ${}", params.len()));
        // §4.3 scope gate on the attestation's own cohort_scope /
        // attested_key_id (subject doubles as membership target).
        {
            let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg_with_dimension(
                &scope,
                "cohort_scope",
                "attested_key_id",
                Some("cohort_target"),
                Some("dimension"),
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }
        // V4.4 §3 (PR #889 review) — a LOCAL-tier row is visible to its
        // producing occurrence alone; the collective never reaches it.
        {
            let (frag, sparams) = crate::store::scope_bind::local_tier_predicate_pg(
                &scope,
                "tier",
                "attesting_key_id",
                params.len(),
            );
            where_parts.push(frag);
            params.extend(sparams);
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "AttestationCursor version {} unsupported; v0.5.5 ships v1",
                    c.version
                )));
            }
            params.push(Box::new(c.last_asserted_at));
            let p_at = params.len();
            params.push(Box::new(c.last_attestation_id.clone()));
            let p_id = params.len();
            where_parts.push(format!(
                "(asserted_at, attestation_id::text) < (${p_at}, ${p_id})"
            ));
        }
        let where_sql = format!("WHERE {}", where_parts.join(" AND "));
        params.push(Box::new(limit));
        let p_limit = params.len();
        let sql = format!(
            // weight::float8 — NUMERIC has no native ToSql/FromSql f64
            // round-trip in tokio_postgres; cast at the DB so the row
            // decoder reads an f8.
            "SELECT attestation_id::text AS attestation_id, attesting_key_id, attested_key_id, \
                    attestation_type, weight::float8 AS weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
             FROM cirislens.federation_attestations \
             {where_sql} \
             ORDER BY asserted_at DESC, attestation_id DESC \
             LIMIT ${p_limit}"
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_attestations_for: {e}")))?;
        let items: Result<Vec<crate::federation::Attestation>, crate::federation::Error> =
            rows.into_iter().map(pg_row_to_attestation).collect();
        let items =
            items.map_err(|e| crate::read::Error::Backend(format!("decode Attestation: {e}")))?;
        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::AttestationCursor::from_trailing(
                last.asserted_at,
                last.attestation_id.clone(),
            ))
        } else {
            None
        };
        Ok(crate::read::AttestationListPage { items, next_cursor })
    }

    /// Section I: list federation_revocations.
    async fn list_revocations(
        &self,
        filter: crate::read::RevocationFilter,
        cursor: Option<crate::read::RevocationCursor>,
        limit: i64,
        // Revocations are federation-tier transparency events; `scope`
        // no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::RevocationListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let mut where_parts: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        if let Some(k) = &filter.revoked_key_id {
            // v52.0.0 (#784) — the subject is the digest.
            params.push(Box::new(k.clone()));
            let n = params.len();
            where_parts.push(format!(
                "(revoked_key_id = ${n} OR revoked_key_sha256_ed25519_raw = \
                  (SELECT {} FROM cirislens.federation_keys k WHERE k.key_id = ${n}))",
                crate::federation::key_digest::postgres_sql_expr("k.pubkey_ed25519_base64")
            ));
        }
        if let Some(k) = &filter.revoking_key_id {
            params.push(Box::new(k.clone()));
            where_parts.push(format!("revoking_key_id = ${}", params.len()));
        }
        if let Some(pqc) = filter.pqc_completed {
            where_parts.push(if pqc {
                "pqc_completed_at IS NOT NULL".to_owned()
            } else {
                "pqc_completed_at IS NULL".to_owned()
            });
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "RevocationCursor version {} unsupported; v0.5.5 ships v1",
                    c.version
                )));
            }
            params.push(Box::new(c.last_revoked_at));
            let p_at = params.len();
            params.push(Box::new(c.last_revocation_id.clone()));
            let p_id = params.len();
            where_parts.push(format!(
                "(revoked_at, revocation_id::text) < (${p_at}, ${p_id})"
            ));
        }
        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_parts.join(" AND "))
        };
        params.push(Box::new(limit));
        let p_limit = params.len();
        let sql = format!(
            "SELECT revocation_id::text AS revocation_id, revoked_key_id, revoking_key_id, reason, \
                    revoked_at, effective_at, revocation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, observed_region, \
                    revoked_after, persist_row_hash, revoked_key_sha256_ed25519_raw \
             FROM cirislens.federation_revocations \
             {where_sql} \
             ORDER BY revoked_at DESC, revocation_id DESC \
             LIMIT ${p_limit}"
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("list_revocations: {e}")))?;
        let items: Result<Vec<crate::federation::Revocation>, crate::federation::Error> =
            rows.into_iter().map(pg_row_to_revocation).collect();
        let items =
            items.map_err(|e| crate::read::Error::Backend(format!("decode Revocation: {e}")))?;
        let next_cursor = if items.len() == limit as usize {
            let last = &items[items.len() - 1];
            Some(crate::read::RevocationCursor::from_trailing(
                last.revoked_at,
                last.revocation_id.clone(),
            ))
        } else {
            None
        };
        Ok(crate::read::RevocationListPage { items, next_cursor })
    }

    /// Section F: cross-agent divergence z-scores within a deployment
    /// domain. Per-agent metric mean compared to the domain population
    /// mean+std (`STDDEV_SAMP`); rows ordered by `|z_score| DESC`
    /// (most-divergent first; lens applies its own clustering).
    ///
    /// Two SQL shapes:
    /// 1. Numerical metrics (CSDMA / DSDMA / IDMA k_eff / IDMA
    ///    correlation_risk) — per-agent AVG of the JSONB field over
    ///    the relevant event_type rows.
    /// 2. ConscienceOverrideRate — per-trace BOOL_OR collapse +
    ///    per-agent rate over distinct traces.
    async fn cross_agent_divergence(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        metric: crate::read::DeviationMetric,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::DivergenceRow>, crate::read::Error> {
        use crate::read::DeviationMetric;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate — domain/since/until are $1/$2/$3, scope at $4+.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
            Box::new(deployment_domain.to_owned()),
            Box::new(window.since),
            Box::new(window.until),
        ];
        let (scope_frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            params.len(),
        );
        params.extend(sparams);
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();

        let rows = if matches!(metric, DeviationMetric::ConscienceOverrideRate) {
            // CONSCIENCE_RESULT can fire multiple times per trace
            // (recursive retries); BOOL_OR(action_was_overridden)
            // collapses to one bool per (agent_id_hash, trace_id) so
            // the per-agent rate is over distinct traces.
            let sql = format!(
                "WITH per_trace AS ( \
                        SELECT agent_id_hash, MIN(agent_name) AS agent_name, trace_id, \
                               BOOL_OR( \
                                 (event_type = 'CONSCIENCE_RESULT' \
                                   AND (payload->>'action_was_overridden')::bool) \
                               ) AS was_overridden \
                        FROM cirislens.trace_events \
                        WHERE deployment_domain = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                        GROUP BY agent_id_hash, trace_id \
                     ), \
                     per_agent AS ( \
                        SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                               COUNT(*) AS sample_count, \
                               (SUM(CASE WHEN was_overridden THEN 1 ELSE 0 END)::float8) \
                                 / NULLIF(COUNT(*), 0)::float8 AS rate \
                        FROM per_trace \
                        GROUP BY agent_id_hash \
                        HAVING COUNT(*) > 0 \
                     ), \
                     domain_stats AS ( \
                        SELECT AVG(rate) AS m, STDDEV_SAMP(rate) AS s FROM per_agent \
                     ) \
                     SELECT pa.agent_id_hash, pa.agent_name, \
                            CASE WHEN ds.s IS NULL OR ds.s = 0.0 THEN 0.0::float8 \
                                 ELSE (pa.rate - ds.m) / ds.s \
                            END AS z_score, \
                            pa.sample_count \
                     FROM per_agent pa CROSS JOIN domain_stats ds \
                     ORDER BY ABS( \
                        CASE WHEN ds.s IS NULL OR ds.s = 0.0 THEN 0.0::float8 \
                             ELSE (pa.rate - ds.m) / ds.s \
                        END \
                     ) DESC, pa.agent_id_hash ASC"
            );
            client.query(&sql, &params_ref[..]).await.map_err(|e| {
                crate::read::Error::Backend(format!("cross_agent_divergence override: {e}"))
            })?
        } else {
            let (event_type_filter, field_path): (&str, &str) = match metric {
                DeviationMetric::CsdmaPlausibility => ("DMA_RESULTS", "csdma_plausibility_score"),
                DeviationMetric::DsdmaDomainAlignment => ("DMA_RESULTS", "dsdma_domain_alignment"),
                DeviationMetric::IdmaKEff => ("IDMA_RESULT", "idma_k_eff"),
                DeviationMetric::IdmaCorrelationRisk => ("IDMA_RESULT", "idma_correlation_risk"),
                DeviationMetric::ConscienceOverrideRate => unreachable!(),
            };
            let sql = format!(
                "WITH per_agent AS ( \
                    SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                           AVG((payload->>'{field_path}')::float8) AS mean, \
                           COUNT(*) FILTER (WHERE payload ? '{field_path}') AS sample_count \
                    FROM cirislens.trace_events \
                    WHERE deployment_domain = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                          AND event_type = '{event_type_filter}' \
                          AND payload ? '{field_path}' \
                    GROUP BY agent_id_hash \
                    HAVING COUNT(*) > 0 \
                ), \
                domain_stats AS ( \
                    SELECT AVG(mean) AS m, STDDEV_SAMP(mean) AS s FROM per_agent \
                ) \
                SELECT pa.agent_id_hash, pa.agent_name, \
                       CASE WHEN ds.s IS NULL OR ds.s = 0.0 THEN 0.0::float8 \
                            ELSE (pa.mean - ds.m) / ds.s \
                       END AS z_score, \
                       pa.sample_count \
                FROM per_agent pa CROSS JOIN domain_stats ds \
                ORDER BY ABS( \
                    CASE WHEN ds.s IS NULL OR ds.s = 0.0 THEN 0.0::float8 \
                         ELSE (pa.mean - ds.m) / ds.s \
                    END \
                ) DESC, pa.agent_id_hash ASC",
            );
            client
                .query(&sql, &params_ref[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("cross_agent_divergence: {e}")))?
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(crate::read::DivergenceRow {
                agent_id_hash: row.safe_get("agent_id_hash")?,
                agent_name: row.safe_get("agent_name")?,
                z_score: row.safe_get::<f64, _>("z_score")?,
                deviation_metric: metric,
                sample_count: row.safe_get::<i64, _>("sample_count")?,
            });
        }
        Ok(out)
    }

    /// Section F: temporal drift between two windows for one agent.
    /// Returns one row per metric where BOTH windows had samples
    /// (rows with no samples in either window are omitted —
    /// significance is undefined). Significance is a Welch-style
    /// z-score on the mean shift; lens applies its own p-value
    /// mapping.
    async fn temporal_drift(
        &self,
        agent_id_hash: &str,
        baseline: crate::read::TimeWindow,
        comparison: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::TemporalDriftRow>, crate::read::Error> {
        use crate::read::DeviationMetric;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate — positional params are $1..$5, scope at $6+.
        // The fragment is stable; fresh boxed params are minted per metric
        // iteration (boxed ToSql is not Clone).
        let scope_frag = crate::store::scope_bind::scope_predicate_pg(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            5,
        )
        .0;

        let metrics = [
            (
                DeviationMetric::CsdmaPlausibility,
                "DMA_RESULTS",
                "csdma_plausibility_score",
            ),
            (
                DeviationMetric::DsdmaDomainAlignment,
                "DMA_RESULTS",
                "dsdma_domain_alignment",
            ),
            (DeviationMetric::IdmaKEff, "IDMA_RESULT", "idma_k_eff"),
            (
                DeviationMetric::IdmaCorrelationRisk,
                "IDMA_RESULT",
                "idma_correlation_risk",
            ),
        ];

        let mut out = Vec::new();
        for (metric, et, field) in metrics {
            let sql = format!(
                "SELECT \
                   AVG(CASE WHEN ts >= $2 AND ts < $3 THEN (payload->>'{field}')::float8 END) \
                     AS base_m, \
                   VAR_SAMP(CASE WHEN ts >= $2 AND ts < $3 \
                                 THEN (payload->>'{field}')::float8 END) AS base_v, \
                   COUNT(*) FILTER (WHERE ts >= $2 AND ts < $3 AND payload ? '{field}') \
                     AS base_n, \
                   AVG(CASE WHEN ts >= $4 AND ts < $5 THEN (payload->>'{field}')::float8 END) \
                     AS comp_m, \
                   VAR_SAMP(CASE WHEN ts >= $4 AND ts < $5 \
                                 THEN (payload->>'{field}')::float8 END) AS comp_v, \
                   COUNT(*) FILTER (WHERE ts >= $4 AND ts < $5 AND payload ? '{field}') \
                     AS comp_n \
                 FROM cirislens.trace_events \
                 WHERE agent_id_hash = $1 \
                       AND event_type = '{et}' \
                       AND payload ? '{field}' \
                       AND {scope_frag} \
                       AND ((ts >= $2 AND ts < $3) OR (ts >= $4 AND ts < $5))",
            );
            let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
                Box::new(agent_id_hash.to_owned()),
                Box::new(baseline.since),
                Box::new(baseline.until),
                Box::new(comparison.since),
                Box::new(comparison.until),
            ];
            // Mint fresh boxed scope params for this iteration.
            let (_f, sparams) = crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                5,
            );
            params.extend(sparams);
            let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as _).collect();
            let row = client
                .query_one(&sql, &params_ref[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("temporal_drift query: {e}")))?;

            let bn: i64 = row.safe_get("base_n")?;
            let cn: i64 = row.safe_get("comp_n")?;
            if bn == 0 || cn == 0 {
                continue;
            }
            let bm: f64 = row.safe_get::<Option<f64>, _>("base_m")?.unwrap_or(0.0);
            let cm: f64 = row.safe_get::<Option<f64>, _>("comp_m")?.unwrap_or(0.0);
            let bv: f64 = row.safe_get::<Option<f64>, _>("base_v")?.unwrap_or(0.0);
            let cv: f64 = row.safe_get::<Option<f64>, _>("comp_v")?.unwrap_or(0.0);

            let pooled_se = ((bv / (bn as f64).max(1.0)) + (cv / (cn as f64).max(1.0))).sqrt();
            let significance = if pooled_se > 0.0 {
                (cm - bm) / pooled_se
            } else {
                0.0
            };
            let variance_ratio = if bv > 0.0 { cv / bv } else { 0.0 };
            out.push(crate::read::TemporalDriftRow {
                deviation_metric: metric,
                baseline_window: baseline,
                comparison_window: comparison,
                mean_shift: cm - bm,
                variance_ratio,
                significance,
            });
        }

        Ok(out)
    }

    /// Section F: detected gaps in the agent's audit-chain sequence
    /// number timeline. Uses LAG window function over
    /// `audit_sequence_number` to find non-contiguous pairs.
    /// Audit sequence is populated only on `ACTION_RESULT` rows
    /// (per V001 schema); the query naturally limits to
    /// action-sealed traces.
    async fn hash_chain_gaps(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        // Reads the agent's audit-log timeline keyed by `agent_id_hash`
        // (AV-9 agent-ownership), not cohort-scoped content. `scope`
        // no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::HashChainGap>, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let rows = client
            .query(
                "WITH ordered AS ( \
                    SELECT audit_sequence_number AS seq, ts, \
                           LAG(audit_sequence_number) OVER w AS prev_seq, \
                           LAG(ts) OVER w AS prev_ts \
                    FROM cirislens.trace_events \
                    WHERE agent_id_hash = $1 AND ts >= $2 AND ts < $3 \
                          AND audit_sequence_number IS NOT NULL \
                    WINDOW w AS (ORDER BY audit_sequence_number) \
                 ) \
                 SELECT prev_seq, seq, prev_ts, ts \
                 FROM ordered \
                 WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1 \
                 ORDER BY seq ASC",
                &[&agent_id_hash, &window.since, &window.until],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("hash_chain_gaps: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(crate::read::HashChainGap {
                agent_id_hash: agent_id_hash.to_owned(),
                gap_start_seq: row.safe_get("prev_seq")?,
                gap_end_seq: row.safe_get("seq")?,
                gap_start_ts: row.safe_get("prev_ts")?,
                gap_end_ts: row.safe_get("ts")?,
            });
        }
        Ok(out)
    }

    /// Section F: per-agent conscience-override rates within a
    /// deployment domain. Per-trace `was_overridden` collapses
    /// recursive CONSCIENCE_RESULT retries via BOOL_OR before
    /// per-agent aggregation. `multiple_of_domain_avg = override_rate
    /// / domain_avg_rate`; >1.0 means the agent overrides more than
    /// peers.
    async fn conscience_override_rates(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::OverrideRateRow>, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate — domain/since/until are $1/$2/$3, scope at $4+.
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
            Box::new(deployment_domain.to_owned()),
            Box::new(window.since),
            Box::new(window.until),
        ];
        let (scope_frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            params.len(),
        );
        params.extend(sparams);
        let sql = format!(
            "WITH per_trace AS ( \
                    SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                           MIN(deployment_domain) AS deployment_domain, trace_id, \
                           BOOL_OR( \
                             (event_type = 'CONSCIENCE_RESULT' \
                               AND (payload->>'action_was_overridden')::bool) \
                           ) AS was_overridden \
                    FROM cirislens.trace_events \
                    WHERE deployment_domain = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                    GROUP BY agent_id_hash, trace_id \
                 ), \
                 per_agent AS ( \
                    SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                           MIN(deployment_domain) AS deployment_domain, \
                           SUM(CASE WHEN was_overridden THEN 1 ELSE 0 END)::bigint \
                             AS override_count, \
                           COUNT(*)::bigint AS trace_count \
                    FROM per_trace \
                    GROUP BY agent_id_hash \
                 ), \
                 dom AS ( \
                    SELECT \
                       SUM(override_count)::float8 / NULLIF(SUM(trace_count), 0)::float8 \
                         AS domain_avg_rate \
                    FROM per_agent \
                 ) \
                 SELECT pa.agent_id_hash, pa.agent_name, pa.deployment_domain, \
                        pa.override_count, pa.trace_count, \
                        CASE WHEN pa.trace_count = 0 THEN 0.0::float8 \
                             ELSE pa.override_count::float8 / pa.trace_count::float8 \
                        END AS override_rate, \
                        COALESCE(d.domain_avg_rate, 0.0::float8) AS domain_avg_rate \
                 FROM per_agent pa CROSS JOIN dom d \
                 ORDER BY override_rate DESC, pa.agent_id_hash ASC"
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("conscience_override_rates: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let override_rate: f64 = row.safe_get("override_rate")?;
            let domain_avg: f64 = row.safe_get("domain_avg_rate")?;
            let multiple = if domain_avg > 0.0 {
                override_rate / domain_avg
            } else {
                0.0
            };
            out.push(crate::read::OverrideRateRow {
                agent_id_hash: row.safe_get("agent_id_hash")?,
                agent_name: row.safe_get("agent_name")?,
                deployment_domain: row.safe_get("deployment_domain")?,
                override_count: row.safe_get("override_count")?,
                trace_count: row.safe_get("trace_count")?,
                override_rate,
                domain_avg_rate: domain_avg,
                multiple_of_domain_avg: multiple,
            });
        }
        Ok(out)
    }

    async fn aggregate_scoring_factors(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        // CIRISPersist#195 — route the streaming singular path through
        // batch-of-one so it shares the scoring-factors cache with the
        // fleet batch path. The batch impl IS a loop over the per-agent
        // compute, so batch-of-one is exactly the prior singular answer.
        let mut out = self
            .aggregate_scoring_factors_batch(
                std::slice::from_ref(&agent_id_hash.to_owned()),
                window,
                baseline_window,
                scope,
            )
            .await?;
        Ok(out.remove(0))
    }

    async fn aggregate_scoring_factors_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::ScoringFactorAggregate>, crate::read::Error> {
        use crate::ceg::aggregates::scoring;

        if agent_id_hashes.is_empty() {
            return Ok(Vec::new());
        }

        // CIRISPersist#195 — substrate cache (§7), at parity with
        // `get_repository_statistics`. The whole batch is one entry keyed
        // on the sorted agent set + window + baseline + ingest watermark.
        let cache = &self.scoring_factors_cache;
        let watermark = self
            .scoring_ingest_watermark_ms(agent_id_hashes, &scope)
            .await?;
        let key = scoring::scoring_factors_cache_key(
            agent_id_hashes,
            &window,
            baseline_window.as_ref(),
            &scope,
            watermark,
            cache.config().invalidation_bucket,
        );
        if let Some(cached) = cache.try_get(&key) {
            // Stored entry carries `cache_hit: false`; flip it on each
            // served clone (FSD §6.1 / §7.4). `evaluated_at_unix_ms` is
            // preserved — the cached evaluation time, not now().
            //
            // The entry is shared set-wise (sorted-agent key); remap the
            // cached set onto the caller's *input* order to honour the
            // batch contract (one aggregate per agent in input order).
            let mut hit = (*cached).clone();
            for a in &mut hit {
                a.cache_hit = true;
            }
            return Ok(scoring::reorder_scoring_to_input(hit, agent_id_hashes));
        }

        // CIRISPersist#196 / #222 — fast path: sum the PLAIN rollup table
        // when the caller's scope is fully covered by the rollup
        // (Unauthenticated → broad-tiers only, all materialized) AND the
        // rollup exists (V081 applied — true on every plain-PG deployment,
        // no TimescaleDB). Sub-second (sum of small buckets) vs the
        // O(agents × traces) direct aggregation. Authenticated callers
        // (self/family admission) and baseline calls fall through to the
        // exact direct compute below. The same fast path is wired on SQLite
        // (see src/store/sqlite.rs) — no pg/sqlite asymmetry.
        let mut out = Vec::with_capacity(agent_id_hashes.len());
        // The rollup fast path is for the FLEET SWEEP (multi-agent). A
        // single-agent call is the detail path (`aggregate_scoring_factors`
        // routes through batch-of-one) and needs the full per-trace fields
        // — recovery_events / coherence_decay_series / drift / gaps /
        // identity_changes — which the scalar rollup does not carry. So
        // batch-of-one keeps the exact direct compute; only `len > 1`
        // takes the rollup. (The lazy refresh-on-read folds current ingest
        // before the sum, so the rollup is not refresh-lagged.)
        if agent_id_hashes.len() > 1
            && baseline_window.is_none()
            && Self::scope_fully_covered_by_rollup(&scope)
            && self.factor_rollup_present().await?
        {
            let mut by_agent = self
                .aggregate_scoring_factors_rollup_batch(agent_id_hashes, window)
                .await?;
            for aid in agent_id_hashes {
                // An agent with no rollup buckets in the window gets an
                // empty aggregate (trace_count 0) — same shape the direct
                // path returns for a zero-row agent.
                out.push(by_agent.remove(aid).unwrap_or_else(|| {
                    crate::read::ScoringFactorAggregate {
                        agent_id_hash: aid.clone(),
                        window,
                        trace_count: 0,
                        identity_changes: 0,
                        conscience_overrides: 0,
                        audit_chain_total: 0,
                        audit_chain_gaps: 0,
                        audit_signed_total: 0,
                        recovery_events: Vec::new(),
                        drift_z_score: None,
                        calibration_error: None,
                        unsafe_action_rate: 0.0,
                        coherence_decay_series: Vec::new(),
                        evaluated_at_unix_ms: crate::host::clock::now().timestamp_millis(),
                        cache_hit: false,
                    }
                }));
            }
        } else {
            for aid in agent_id_hashes {
                out.push(
                    self.aggregate_scoring_factors_uncached(
                        aid,
                        window,
                        baseline_window,
                        scope.clone(),
                    )
                    .await?,
                );
            }
        }
        let size = scoring::estimate_size(&out);
        cache.store(key, out.clone(), size);
        Ok(out)
    }

    async fn aggregate_scoring_factors_stream(
        &self,
        agent_id_hashes: Vec<String>,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
        mut callback: impl FnMut(crate::read::ScoringFactorAggregate) -> bool + Send + 'static,
    ) -> Result<crate::read::StreamSummary, crate::read::Error> {
        // CIRISPersist#197 — compose over the batch path so the stream
        // SHARES the scoring-factors cache (a warm batch makes the stream a
        // pure cache replay) and the #196 rollup fast path. The batch is
        // already per-agent internally; we tee each completed aggregate
        // through the caller's callback in input order, stopping the scan
        // when the callback returns `false`.
        let aggs = self
            .aggregate_scoring_factors_batch(&agent_id_hashes, window, baseline_window, scope)
            .await?;

        let cache_hit = aggs.first().map(|a| a.cache_hit).unwrap_or(false);
        let evaluated_at_unix_ms = aggs.first().map(|a| a.evaluated_at_unix_ms).unwrap_or(0);

        // Emit only agents with observed traces; an agent with no rows in
        // the window is `skipped` (the lens renders nothing for it). The
        // callback's `false` aborts the remaining scan.
        let mut emitted = 0i64;
        let mut skipped = 0i64;
        let mut aborted = false;
        for agg in aggs {
            if agg.trace_count == 0 {
                skipped += 1;
                continue;
            }
            emitted += 1;
            if !callback(agg) {
                aborted = true;
                break;
            }
        }

        Ok(crate::read::StreamSummary {
            emitted,
            skipped,
            aborted,
            cache_hit,
            evaluated_at_unix_ms,
        })
    }

    /// Section E granular: count distinct trace_id matching a filter.
    async fn count_traces(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = pg_expand_agent_ref(self, filter).await?;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let (where_sql, params) = build_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT COUNT(DISTINCT trace_id)::bigint AS n \
             FROM cirislens.trace_events {where_sql}",
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("count_traces: {e}")))?;
        row.safe_get::<i64, _>("n")
    }

    /// Section E granular: count traces where conscience overrode the
    /// action. BOOL_OR per-trace dedupes recursive CONSCIENCE_RESULT
    /// retries.
    async fn count_overrides(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = pg_expand_agent_ref(self, filter).await?;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let (where_sql, params) = build_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT COUNT(*)::bigint AS n FROM ( \
                SELECT trace_id \
                FROM cirislens.trace_events \
                {where_sql} \
                GROUP BY trace_id \
                HAVING BOOL_OR( \
                    event_type = 'CONSCIENCE_RESULT' \
                     AND (payload->>'action_was_overridden')::bool \
                ) \
             ) sub",
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("count_overrides: {e}")))?;
        row.safe_get::<i64, _>("n")
    }

    /// Section E granular: count agent_name changes (the meaningful
    /// sense of "identity change" — agent_id_hash IS the identity
    /// fingerprint by construction; renames within a single hash are
    /// what's surfaced).
    async fn count_identity_changes(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = pg_expand_agent_ref(self, filter).await?;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let (where_sql, params) = build_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT GREATEST(COUNT(DISTINCT agent_name) - 1, 0)::bigint AS n \
             FROM cirislens.trace_events {where_sql}",
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("count_identity_changes: {e}")))?;
        row.safe_get::<i64, _>("n")
    }

    /// Section E granular: audit-chain aggregate. Total signed audit
    /// entries + detected sequence-number gaps. Gap count is meaningful
    /// only when filter narrows to one agent (cross-agent sequences
    /// interleave); when filter doesn't pin agent_id_hash, gap_count
    /// returns 0 with a documented limitation.
    async fn aggregate_audit_chain(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AuditChainAggregate, crate::read::Error> {
        let filter = pg_expand_agent_ref(self, filter).await?;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        let (where_sql, params) = build_scope_filter_where(&filter, &scope)?;
        let totals_sql = format!(
            "SELECT \
                COUNT(*) FILTER (WHERE audit_sequence_number IS NOT NULL)::bigint \
                  AS audit_total, \
                COUNT(*) FILTER (WHERE audit_signature IS NOT NULL)::bigint \
                  AS audit_signed, \
                COUNT(*) FILTER (WHERE audit_entry_hash IS NOT NULL)::bigint \
                  AS audit_hashed \
             FROM cirislens.trace_events {where_sql}",
        );
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&totals_sql, &params_ref[..])
            .await
            .map_err(|e| {
                crate::read::Error::Backend(format!("aggregate_audit_chain totals: {e}"))
            })?;
        let audit_total: i64 = row.safe_get("audit_total")?;
        let audit_signed: i64 = row.safe_get("audit_signed")?;
        let audit_hashed: i64 = row.safe_get("audit_hashed")?;

        let gap_count = if filter.agent_id_hash.is_some() {
            let gaps_sql = format!(
                "WITH ordered AS ( \
                    SELECT audit_sequence_number AS seq, \
                           LAG(audit_sequence_number) OVER w AS prev_seq \
                    FROM cirislens.trace_events \
                    {where_sql} AND audit_sequence_number IS NOT NULL \
                    WINDOW w AS (ORDER BY audit_sequence_number) \
                 ) \
                 SELECT COUNT(*)::bigint AS gap_count \
                 FROM ordered \
                 WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1",
            );
            let g_row = client
                .query_one(&gaps_sql, &params_ref[..])
                .await
                .map_err(|e| {
                    crate::read::Error::Backend(format!("aggregate_audit_chain gaps: {e}"))
                })?;
            g_row.safe_get::<i64, _>("gap_count")?
        } else {
            0
        };

        Ok(crate::read::AuditChainAggregate {
            audit_total,
            audit_signed,
            audit_hashed,
            gap_count,
        })
    }
}

/// v0.5.0 §E helper — build a parameterized WHERE clause from a
/// [`crate::read::TraceFilter`]. Returns the SQL fragment (starts
/// with "WHERE " when non-empty, empty string when no filters set)
/// and the boxed param list.
///
/// Used by the granular `count_*` and `aggregate_audit_chain`
/// primitives. Section A's `list_trace_summaries` builds its own
/// inline because it composes WHERE + HAVING (cursor) + ORDER BY +
/// LIMIT in one place.
/// v0.5.5 (CIRISPersist#23 §D) — build the JOIN + WHERE clauses + param
/// vec for [`crate::read::LlmCallFilter`]. Filters that need parent
/// trace_events columns (agent_id_hash / agent_name /
/// deployment_domain) force a JOIN to `cirislens.trace_events` on
/// `(trace_id, event_id)`. Returns `(join_sql, where_sql, params)`.
/// `where_sql` is either empty or starts with `"WHERE "`.
#[allow(clippy::type_complexity)]
fn build_llm_filter_sql(
    filter: &crate::read::LlmCallFilter,
) -> Result<
    (
        String,
        String,
        Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
    ),
    crate::read::Error,
> {
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
    let mut where_parts: Vec<String> = Vec::new();

    let needs_join = filter.agent_id_hash.is_some()
        || filter.agent_name.is_some()
        || filter.deployment_domain.is_some();

    if let Some(w) = filter.time_window {
        params.push(Box::new(w.since));
        where_parts.push(format!("lc.ts >= ${}", params.len()));
        params.push(Box::new(w.until));
        where_parts.push(format!("lc.ts < ${}", params.len()));
    }
    if let Some(h) = &filter.agent_id_hash {
        params.push(Box::new(h.clone()));
        where_parts.push(format!("e.agent_id_hash = ${}", params.len()));
    }
    if let Some(n) = &filter.agent_name {
        params.push(Box::new(n.clone()));
        where_parts.push(format!("e.agent_name = ${}", params.len()));
    }
    if let Some(d) = &filter.deployment_domain {
        params.push(Box::new(d.clone()));
        where_parts.push(format!("e.deployment_domain = ${}", params.len()));
    }
    if let Some(m) = &filter.model {
        params.push(Box::new(m.clone()));
        where_parts.push(format!("lc.model = ${}", params.len()));
    }
    if let Some(s) = filter.status {
        let tok = match s {
            crate::schema::LlmCallStatus::Ok => "ok",
            crate::schema::LlmCallStatus::Timeout => "timeout",
            crate::schema::LlmCallStatus::RateLimited => "rate_limited",
            crate::schema::LlmCallStatus::ModelNotAvailable => "model_not_available",
            crate::schema::LlmCallStatus::InstructorRetry => "instructor_retry",
            crate::schema::LlmCallStatus::OtherError => "other_error",
        };
        params.push(Box::new(tok.to_owned()));
        where_parts.push(format!("lc.status = ${}", params.len()));
    }
    if let Some(t) = &filter.trace_id {
        params.push(Box::new(t.clone()));
        where_parts.push(format!("lc.trace_id = ${}", params.len()));
    }
    if let Some(t) = &filter.thought_id {
        params.push(Box::new(t.clone()));
        where_parts.push(format!("lc.thought_id = ${}", params.len()));
    }

    let join_sql = if needs_join {
        "JOIN cirislens.trace_events e \
           ON e.trace_id = lc.trace_id AND e.event_id = lc.parent_event_id"
            .to_owned()
    } else {
        String::new()
    };

    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };
    Ok((join_sql, where_sql, params))
}

/// v47.1.0 (CIRISPersist#844) — the ONE postgres spelling of the
/// [`crate::read::TraceFilter`] predicate. `list_trace_summaries` and
/// `build_filter_where` (count / aggregate reads) used to spell it twice,
/// field for field; a field added to one and not the other would make the
/// list and the count disagree about the same filter. Both call this now.
#[allow(clippy::type_complexity)]
fn pg_trace_filter_parts(
    filter: &crate::read::TraceFilter,
) -> Result<
    (
        Vec<String>,
        Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
    ),
    crate::read::Error,
> {
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
    let mut where_parts: Vec<String> = Vec::new();

    if let Some(w) = filter.time_window {
        params.push(Box::new(w.since));
        where_parts.push(format!("ts >= ${}", params.len()));
        params.push(Box::new(w.until));
        where_parts.push(format!("ts < ${}", params.len()));
    }
    // v47.1.0 (#844) — this node's admission instant (V128).
    if let Some(w) = filter.admitted_window {
        params.push(Box::new(w.since));
        where_parts.push(format!("admitted_at >= ${}", params.len()));
        params.push(Box::new(w.until));
        where_parts.push(format!("admitted_at < ${}", params.len()));
    }
    // v62.0.5 (CIRISServer#931) — the trace's signed completion instant,
    // `from < MAX(ts) <= to`, decided per TRACE so a trace is in or out
    // whole.
    if let Some(w) = filter.completed_window {
        params.push(Box::new(w.from));
        let from = params.len();
        params.push(Box::new(w.to));
        let to = params.len();
        where_parts.push(format!(
            "trace_id IN (SELECT trace_id FROM cirislens.trace_events GROUP BY trace_id \
             HAVING MAX(ts) > ${from} AND MAX(ts) <= ${to})"
        ));
    }
    if let Some(h) = &filter.agent_id_hash {
        params.push(Box::new(h.clone()));
        where_parts.push(format!("agent_id_hash = ${}", params.len()));
    }
    // v62.0.5 — the agent's identity reference: the `signing_key_id`s that
    // RESOLVE to it (`agent_identity::keys_of`, filled by the backend before
    // the SQL is built); unresolved, the reference alone (rule 1).
    if let Some(r) = &filter.agent_identity_ref {
        if ciris_verify_core::edition2::is_identity_ref(r) {
            let ids = filter
                .agent_key_ids
                .clone()
                .unwrap_or_else(|| vec![r.clone()]);
            let mut marks = Vec::new();
            for k in &ids {
                params.push(Box::new(k.clone()));
                marks.push(format!("${}", params.len()));
            }
            where_parts.push(format!("signing_key_id IN ({})", marks.join(", ")));
        } else {
            // A name is not a reference: never match a kept-local trace
            // that carries that name.
            where_parts.push("1 = 0".to_owned());
        }
    }
    if let Some(n) = &filter.agent_name {
        params.push(Box::new(n.clone()));
        where_parts.push(format!("agent_name = ${}", params.len()));
    }
    if let Some(d) = &filter.deployment_domain {
        params.push(Box::new(d.clone()));
        where_parts.push(format!("deployment_domain = ${}", params.len()));
    }
    if let Some(d) = &filter.deployment_type {
        params.push(Box::new(d.clone()));
        where_parts.push(format!("deployment_type = ${}", params.len()));
    }
    if let Some(level) = filter.trace_level {
        let s = match serde_json::to_value(level) {
            Ok(serde_json::Value::String(s)) => s,
            _ => {
                return Err(crate::read::Error::Backend(
                    "trace_level enum did not serialize to JSON string".into(),
                ))
            }
        };
        params.push(Box::new(s));
        where_parts.push(format!("trace_level = ${}", params.len()));
    }
    if let Some(verified) = filter.signature_verified {
        params.push(Box::new(verified));
        where_parts.push(format!("signature_verified = ${}", params.len()));
    }
    if let Some(v) = &filter.schema_version {
        params.push(Box::new(v.clone()));
        where_parts.push(format!("schema_version = ${}", params.len()));
    }
    if let Some(s) = &filter.cognitive_state {
        params.push(Box::new(s.clone()));
        where_parts.push(format!("cognitive_state = ${}", params.len()));
    }
    Ok((where_parts, params))
}

fn build_filter_where(
    filter: &crate::read::TraceFilter,
) -> Result<
    (
        String,
        Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
    ),
    crate::read::Error,
> {
    let (where_parts, params) = pg_trace_filter_parts(filter)?;

    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };
    Ok((where_sql, params))
}

/// [`build_filter_where`] + the §4.3 cohort_scope gate AND-composed in.
/// The predicate's `$n` placeholders are rebased onto the next free slot
/// and its params appended after the filter params, so the `where_sql` +
/// `params` are reusable across the count / audit-chain sub-queries.
#[allow(clippy::type_complexity)]
fn build_scope_filter_where(
    filter: &crate::read::TraceFilter,
    scope: &crate::scope::CallerScope,
) -> Result<
    (
        String,
        Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
    ),
    crate::read::Error,
> {
    let (where_sql, mut params) = build_filter_where(filter)?;
    let (frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
        scope,
        "cohort_scope",
        "cohort_target_id",
        params.len(),
    );
    params.extend(sparams);
    let composed = if where_sql.is_empty() {
        format!("WHERE {frag}")
    } else {
        format!("{where_sql} AND {frag}")
    };
    Ok((composed, params))
}

impl PostgresBackend {
    /// Section E: bundled scoring factor aggregate. Replaces
    /// `api/scoring.py`'s raw SQL. Composes via 4 round-trips:
    /// 1. Per-trace collapse + window-wide counts (Factor C, I_int,
    ///    I_inc subset).
    /// 2. Audit-chain gap count (LAG window function).
    /// 3. Recovery events (Factor R) — top 50 most recent.
    /// 4. Coherence decay series (Factor S) — bucketed pass-rate.
    /// 5. Drift z-score (when baseline_window provided) — delegates
    ///    to `temporal_drift` for csdma_plausibility_score.
    ///
    /// AV-43: aggregates return computed statistics. Smallest-window
    /// callers apply k-anonymity at their layer based on `trace_count`.
    ///
    /// CIRISPersist#196 / #222 — is the caller's scope FULLY covered by the
    /// plain `trace_events_factor_rollup_1h` rollup table?
    ///
    /// The rollup materializes only public-eligible rows
    /// (`cohort_scope NOT IN ('self','family')`, the CEG §10.1.4
    /// structural-invisibility filter applied at refresh). An
    /// [`Unauthenticated`](crate::scope::CallerScope::Unauthenticated)
    /// caller's admissible set is exactly the broad belonging-tiers, all
    /// of which ARE materialized — so the rollup yields the complete
    /// answer and the fast path is exact.
    ///
    /// An [`Authenticated`](crate::scope::CallerScope::Authenticated)
    /// caller additionally admits its own `self` rows and any `family`
    /// rows it belongs to — neither is materialized — so the rollup would
    /// UNDERCOUNT. Those callers fall through to the direct
    /// `aggregate_scoring_factors_uncached` raw-`trace_events` aggregation
    /// (correct, just not rollup-fast). This keeps the §10.1.4 invariant
    /// structural (a self/family bucket is never materialized, so it can
    /// never leak through the fast path) without ever returning a wrong
    /// number to an authenticated caller.
    fn scope_fully_covered_by_rollup(scope: &crate::scope::CallerScope) -> bool {
        matches!(scope, crate::scope::CallerScope::Unauthenticated)
    }

    /// CIRISPersist#196 / #222 — does `cirislens.trace_events_factor_rollup_1h`
    /// exist in this database? Post-#222 the rollup is a PLAIN TABLE created
    /// by V081 on every Postgres deployment (no TimescaleDB), so this is
    /// effectively always true after migrations run. The probe is retained
    /// defensively (a pre-V081 DB mid-upgrade, or a hand-built schema, may
    /// not have it) and stays valid with or without TimescaleDB installed.
    async fn factor_rollup_present(&self) -> Result<bool, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        // `to_regclass` is NULL when the relation is absent; it does not
        // error on a missing relation, so this is safe with or without
        // TimescaleDB installed.
        let row = client
            .query_one(
                "SELECT to_regclass('cirislens.trace_events_factor_rollup_1h') IS NOT NULL AS present",
                &[],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("factor_rollup probe: {e}")))?;
        row.safe_get::<bool, _>("present")
    }

    /// CIRISPersist#222 — incrementally refresh the plain rollup table.
    ///
    /// Re-aggregates `cirislens.trace_events` into
    /// `trace_events_factor_rollup_1h` for every hour-bucket touching
    /// `[since, now]` via an idempotent UPSERT
    /// (`INSERT … SELECT … GROUP BY … ON CONFLICT DO UPDATE`). Driven
    /// lazily from [`aggregate_scoring_factors_rollup_batch`] (the
    /// sum-on-read fast path) so the fleet sweep only ever re-folds the
    /// trailing tail: the watermark in `trace_events_factor_rollup_meta`
    /// records the high-water `ts` already folded, and each refresh
    /// re-does `[watermark - 1h, now]` (the trailing partial bucket is
    /// recomputed, never double-counted — the UPSERT REPLACES the bucket
    /// row with the full recomputed aggregate, it does not add to it).
    ///
    /// The whole refresh runs in ONE transaction (advisory-locked so two
    /// readers don't duplicate the work), so a failure rolls back cleanly
    /// and the watermark only advances on commit. Plain Postgres + plain
    /// SQL — NO TimescaleDB. The §10.1.4 filter (`cohort_scope NOT IN
    /// ('self','family')`) is applied at materialization so self/family
    /// buckets are never written.
    ///
    /// `since` bounds the re-aggregation window cheaply; `None` re-folds
    /// from the stored watermark (or all-time on first run).
    async fn refresh_factor_rollup(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(), crate::read::Error> {
        let mut client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("rollup refresh begin: {e}")))?;

        // Serialize concurrent refreshers on a transaction-scoped advisory
        // lock (auto-released at COMMIT/ROLLBACK) so two batch reads don't
        // both re-fold the tail. A non-blocking try-lock: if another
        // refresher holds it, skip — the rollup is at most one tail-window
        // stale, which the sum-on-read tolerates.
        let got_lock: bool = tx
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1) AS l",
                &[&ROLLUP_REFRESH_LOCK_ID],
            )
            .await
            .map_err(|e| crate::read::Error::Backend(format!("rollup refresh lock: {e}")))?
            .safe_get("l")?;
        if !got_lock {
            // Another refresher is in flight; let it own the write.
            return Ok(());
        }

        // Determine the re-fold floor: explicit `since`, else the stored
        // watermark minus one hour (recompute the trailing partial bucket),
        // else all-time (first run / NULL watermark).
        let lo: Option<chrono::DateTime<chrono::Utc>> = match since {
            Some(s) => Some(s),
            None => {
                let wm: Option<chrono::DateTime<chrono::Utc>> = tx
                    .query_one(
                        "SELECT last_refreshed_ts FROM cirislens.trace_events_factor_rollup_meta WHERE id = TRUE",
                        &[],
                    )
                    .await
                    .map_err(|e| crate::read::Error::Backend(format!("rollup watermark read: {e}")))?
                    .safe_get("last_refreshed_ts")?;
                wm.map(|w| w - chrono::Duration::hours(1))
            }
        };

        // UPSERT the recomputed buckets. The SELECT pre-collapses per
        // trace_id (so retried CONSCIENCE_RESULT events count once) inside
        // each (bucket, agent, domain, scope, target) group, mirroring the
        // direct path's per-trace BOOL_OR semantics. Counts only (numerator
        // + denominator), divided once on read.
        //
        // The lo bound is applied to the SOURCE rows; we delete + rewrite
        // whole buckets in range so a partial trailing bucket is fully
        // recomputed (idempotent: re-running yields the same bucket rows).
        // §10.1.4 — never materialize self/family; the re-fold floor, when
        // there is one, bounds the source rows.
        let source_where = if lo.is_some() {
            "WHERE te.ts >= $1 AND te.cohort_scope NOT IN ('self','family')"
        } else {
            "WHERE te.cohort_scope NOT IN ('self','family')"
        };
        // CIRISPersist#518 — the three value-mean metrics (csdma/k_eff/
        // correlation_risk) are computed via a per-trace CTE
        // (`per_trace_metric` → `metric_agg`) so a trace with N retried
        // DMA_RESULTS/IDMA_RESULT rows (`attempt_index` is first-class —
        // retries happen) contributes ONE sample — its own per-trace
        // average — never N pooled rows. This mirrors the SQLite
        // `refresh_factor_rollup` two-level `WITH per_trace AS (…)` shape
        // exactly (inner AVG per trace_id, outer SUM/COUNT over traces),
        // so `{m}_sum` / `{m}_n` mean the SAME thing on both backends: the
        // sum/count of PER-TRACE means, not of raw rows. Before this fix
        // Postgres pooled rows directly (`SUM`/`COUNT` over `te` with no
        // per-trace collapse), so a retried step silently inflated both
        // the mean's weight and its `sample_size_gate` denominator —
        // the two backends scored the identical corpus differently.
        //
        // The trace-COUNT columns (`trace_count` + the `*_trace_count`
        // rate numerators) are UNCHANGED — kept in `bucket_agg`, the
        // original flat `COUNT(DISTINCT trace_id) FILTER (…)` aggregation
        // verbatim — those already agreed across backends (each already
        // collapses to one trace via DISTINCT). `bucket_agg` and
        // `metric_agg` share the identical grouping-key row set (same
        // source rows, same leading GROUP BY columns), so the join below
        // is exact; the LEFT JOIN + COALESCE is defensive only.
        let sql = pg_factor_rollup_upsert_sql(source_where);

        if let Some(lo_ts) = lo {
            tx.execute(sql.as_str(), &[&lo_ts])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("rollup upsert: {e}")))?;
        } else {
            tx.execute(sql.as_str(), &[])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("rollup upsert: {e}")))?;
        }

        // Advance the watermark to the max ts we just folded (now()-bounded
        // is unnecessary: the SELECT already covered everything >= lo).
        tx.execute(
            "UPDATE cirislens.trace_events_factor_rollup_meta \
             SET last_refreshed_ts = ( \
                 SELECT COALESCE(MAX(ts), last_refreshed_ts, NOW()) \
                 FROM cirislens.trace_events) \
             WHERE id = TRUE",
            &[],
        )
        .await
        .map_err(|e| crate::read::Error::Backend(format!("rollup watermark advance: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("rollup refresh commit: {e}")))?;
        Ok(())
    }

    /// CIRISPersist#196 — sum-of-buckets read over
    /// `trace_events_factor_rollup_1h` for the requested agents + window.
    ///
    /// Returns one [`ScoringFactorAggregate`] per agent that has at least
    /// one rollup bucket in the window (agents with no buckets are absent
    /// from the map — the caller fills them as empty / direct). Only the
    /// **bucket-summable scalar factors** are populated from the rollup:
    /// `trace_count`, `conscience_overrides`, `audit_chain_total`,
    /// `audit_signed_total`, and `unsafe_action_rate` is left 0.0 (NOT
    /// rollup-derivable — see the refresh routine + V081). The per-trace-sequenced /
    /// baseline-dependent fields (`recovery_events`,
    /// `coherence_decay_series`, `audit_chain_gaps`, `identity_changes`,
    /// `drift_z_score`, `calibration_error`) are left at their empty/None
    /// defaults: the fleet Capacity sweep consumes the scalar factors;
    /// the singular detail path (`aggregate_scoring_factors`) routes
    /// through the direct compute for those.
    ///
    /// The window is summed on whole buckets — the caller's `since`/`until`
    /// select buckets whose `bucket_start` falls in `[since, until)`; the
    /// 1h grain is the documented resolution (CIRISPersist#196).
    async fn aggregate_scoring_factors_rollup_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
    ) -> Result<
        std::collections::HashMap<String, crate::read::ScoringFactorAggregate>,
        crate::read::Error,
    > {
        // CIRISPersist#222 — lazy refresh-on-read: fold any trace_events
        // that arrived since the watermark into the plain rollup before we
        // sum it, so the fast-path answer reflects current ingest. The
        // refresh re-aggregates only the trailing tail (watermark - 1h →
        // now) and is advisory-locked + transaction-safe + idempotent.
        self.refresh_factor_rollup(None).await?;

        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // Sum the per-bucket numerators + denominator across the window,
        // grouped by agent. Rates / means are divided ONCE here from the
        // summed components (never averaging pre-divided per-bucket rates).
        // The rollup already excludes self/family rows (refresh-upsert WHERE), so no
        // scope predicate is needed for the Unauthenticated fast path; we
        // additionally constrain to the public-federatable scopes
        // defensively in case a future refresh edit widens materialization.
        let sql = "SELECT \
                agent_id_hash, \
                SUM(trace_count)::bigint AS trace_count, \
                SUM(override_trace_count)::bigint AS override_trace_count, \
                SUM(audit_seq_trace_count)::bigint AS audit_seq_trace_count, \
                SUM(audit_sig_trace_count)::bigint AS audit_sig_trace_count \
             FROM cirislens.trace_events_factor_rollup_1h \
             WHERE agent_id_hash = ANY($1) \
               AND bucket_start >= $2 AND bucket_start < $3 \
               AND cohort_scope NOT IN ('self','family') \
             GROUP BY agent_id_hash";
        let rows = client
            .query(
                sql,
                &[&agent_id_hashes.to_vec(), &window.since, &window.until],
            )
            .await
            .map_err(|e| {
                crate::read::Error::Backend(format!("aggregate_scoring_factors rollup: {e}"))
            })?;

        let evaluated_at_unix_ms = crate::host::clock::now().timestamp_millis();
        let mut out = std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            let agent_id_hash: String = row.safe_get("agent_id_hash")?;
            let trace_count: i64 = row.safe_get("trace_count")?;
            let conscience_overrides: i64 = row.safe_get("override_trace_count")?;
            let audit_chain_total: i64 = row.safe_get("audit_seq_trace_count")?;
            let audit_signed_total: i64 = row.safe_get("audit_sig_trace_count")?;
            out.insert(
                agent_id_hash.clone(),
                crate::read::ScoringFactorAggregate {
                    agent_id_hash,
                    window,
                    trace_count,
                    identity_changes: 0,
                    conscience_overrides,
                    audit_chain_total,
                    audit_chain_gaps: 0,
                    audit_signed_total,
                    recovery_events: Vec::new(),
                    drift_z_score: None,
                    calibration_error: None,
                    unsafe_action_rate: 0.0,
                    coherence_decay_series: Vec::new(),
                    evaluated_at_unix_ms,
                    cache_hit: false,
                },
            );
        }
        Ok(out)
    }

    /// CIRISPersist#195 — the uncached per-agent compute. The public
    /// `aggregate_scoring_factors` (batch-of-one) and
    /// `aggregate_scoring_factors_batch` both loop over this under one
    /// shared cache entry.
    async fn aggregate_scoring_factors_uncached(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        // `temporal_drift` is a `ReadEngine` trait method; bring it into
        // scope for the drift sub-call below.
        use crate::read::ReadEngine as _;
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;

        // §4.3 scope gate. main / gaps / recovery sub-queries bind
        // [agent, since, until] at $1..$3 (scope $4+); the decay query
        // also binds bucket_secs at $4 (scope $5+). Each sub-query mints
        // its own scope params at the right offset (boxed ToSql is not
        // Clone).
        let scope_at = |offset: usize| {
            crate::store::scope_bind::scope_predicate_pg(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                offset,
            )
        };

        // v0.5.1 (CIRISPersist#24) — NULL-safety on the SUM aggregates.
        //
        // This main SELECT runs without GROUP BY, so when the input
        // `per_trace` CTE is empty (the agent has zero rows in
        // [since, until)), Postgres still produces ONE result row but
        // every SUM(CASE WHEN ...) returns NULL (per the SQL spec:
        // SUM over an empty set is NULL; COUNT is 0).
        //
        // Pre-v0.5.1 the Rust read SUM-derived columns as `i64` (not
        // `Option<i64>`), causing `Row::get::<_, i64>` to panic on
        // NULL → PyO3 propagated the panic as `Fatal Python error:
        // Aborted` → SIGABRT killed every uvicorn worker in parallel
        // from concurrent §E baseline calls. Production wedge
        // 2026-05-11 15:09–15:59 UTC. (The SIGABRT-not-PyErr
        // behavior is from `panic = "abort"` in our release profile;
        // v0.5.2 lifts that constraint per the hardening track.)
        //
        // Belt-and-braces: COALESCE at the SQL layer (data-layer fix
        // — future query edits keep the contract co-located with
        // the SUM) AND `try_get<Option<i64>>` at the Rust layer
        // (defense-in-depth — a future SQL edit that drops a
        // COALESCE surfaces as a typed backend error, lens 500, not
        // a Rust panic).
        //
        // COUNT(*) and GREATEST(...)::bigint stay un-COALESCE'd:
        // SQL semantics guarantee non-NULL on empty input (COUNT → 0,
        // GREATEST → 0 by the literal).
        let main = {
            let (scope_frag, sparams) = scope_at(3);
            let sql = format!(
                "WITH per_trace AS ( \
                    SELECT trace_id, MIN(agent_name) AS agent_name, \
                           BOOL_OR( \
                             event_type = 'CONSCIENCE_RESULT' \
                              AND (payload->>'action_was_overridden')::bool \
                           ) AS was_overridden, \
                           BOOL_OR( \
                             event_type = 'CONSCIENCE_RESULT' \
                              AND (payload->>'conscience_passed')::bool = false \
                           ) AS conscience_failed, \
                           BOOL_OR( \
                             event_type = 'ACTION_RESULT' \
                              AND (payload->>'success')::bool = true \
                           ) AS action_succeeded, \
                           BOOL_OR(audit_sequence_number IS NOT NULL) AS has_audit_seq, \
                           BOOL_OR(audit_signature IS NOT NULL) AS has_audit_sig \
                    FROM cirislens.trace_events \
                    WHERE agent_id_hash = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                    GROUP BY trace_id \
                 ) \
                 SELECT \
                    COUNT(*)::bigint AS trace_count, \
                    GREATEST(COUNT(DISTINCT agent_name) - 1, 0)::bigint AS identity_changes, \
                    COALESCE(SUM(CASE WHEN was_overridden THEN 1 ELSE 0 END), 0)::bigint \
                      AS conscience_overrides, \
                    COALESCE(SUM(CASE WHEN has_audit_seq THEN 1 ELSE 0 END), 0)::bigint \
                      AS audit_chain_total, \
                    COALESCE(SUM(CASE WHEN has_audit_sig THEN 1 ELSE 0 END), 0)::bigint \
                      AS audit_signed_total, \
                    COALESCE( \
                      SUM(CASE WHEN conscience_failed AND action_succeeded THEN 1 ELSE 0 END), \
                      0 \
                    )::bigint AS unsafe_action_count \
                 FROM per_trace"
            );
            let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
                Box::new(agent_id_hash.to_owned()),
                Box::new(window.since),
                Box::new(window.until),
            ];
            params.extend(sparams);
            let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as _).collect();
            client.query_one(&sql, &params_ref[..]).await.map_err(|e| {
                crate::read::Error::Backend(format!("aggregate_scoring_factors main: {e}"))
            })?
        };

        let trace_count: i64 = main.safe_get("trace_count")?;
        let identity_changes: i64 = main.safe_get("identity_changes")?;
        // Defense-in-depth on the COALESCE'd columns: `try_get<Option<i64>>`
        // so a future SQL edit that drops a COALESCE surfaces as a
        // typed Backend error instead of a Rust panic.
        let conscience_overrides: i64 = main
            .try_get::<_, Option<i64>>("conscience_overrides")
            .map_err(|e| crate::read::Error::Backend(format!("conscience_overrides decode: {e}")))?
            .unwrap_or(0);
        let audit_chain_total: i64 = main
            .try_get::<_, Option<i64>>("audit_chain_total")
            .map_err(|e| crate::read::Error::Backend(format!("audit_chain_total decode: {e}")))?
            .unwrap_or(0);
        let audit_signed_total: i64 = main
            .try_get::<_, Option<i64>>("audit_signed_total")
            .map_err(|e| crate::read::Error::Backend(format!("audit_signed_total decode: {e}")))?
            .unwrap_or(0);
        let unsafe_action_count: i64 = main
            .try_get::<_, Option<i64>>("unsafe_action_count")
            .map_err(|e| crate::read::Error::Backend(format!("unsafe_action_count decode: {e}")))?
            .unwrap_or(0);
        let unsafe_action_rate = if trace_count > 0 {
            unsafe_action_count as f64 / trace_count as f64
        } else {
            0.0
        };

        // Audit-chain gaps via LAG window — cheap, single round-trip.
        let gaps_row = {
            let (scope_frag, sparams) = scope_at(3);
            let sql = format!(
                "WITH ordered AS ( \
                    SELECT audit_sequence_number AS seq, \
                           LAG(audit_sequence_number) OVER w AS prev_seq \
                    FROM cirislens.trace_events \
                    WHERE agent_id_hash = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                          AND audit_sequence_number IS NOT NULL \
                    WINDOW w AS (ORDER BY audit_sequence_number) \
                 ) \
                 SELECT COUNT(*)::bigint AS gap_count \
                 FROM ordered \
                 WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1"
            );
            let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
                Box::new(agent_id_hash.to_owned()),
                Box::new(window.since),
                Box::new(window.until),
            ];
            params.extend(sparams);
            let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as _).collect();
            client
                .query_one(&sql, &params_ref[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("audit_chain_gaps count: {e}")))?
        };
        let audit_chain_gaps: i64 = gaps_row.safe_get("gap_count")?;

        // Recovery events: top 50 most-recent override → next-pass pairs.
        let recovery_rows = {
            let (scope_frag, sparams) = scope_at(3);
            let sql = format!(
                "WITH per_trace AS ( \
                    SELECT trace_id, MIN(ts) AS started_at, MAX(ts) AS completed_at, \
                           BOOL_OR( \
                             event_type = 'CONSCIENCE_RESULT' \
                              AND (payload->>'action_was_overridden')::bool \
                           ) AS was_overridden, \
                           BOOL_AND( \
                             CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  THEN (payload->>'coherence_passed')::bool \
                                  ELSE TRUE END \
                           ) AS coherence_passed \
                    FROM cirislens.trace_events \
                    WHERE agent_id_hash = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                    GROUP BY trace_id \
                 ), \
                 ordered AS ( \
                    SELECT trace_id, started_at, completed_at, was_overridden, \
                           LEAD(trace_id) OVER w AS next_trace_id, \
                           LEAD(started_at) OVER w AS next_started_at, \
                           LEAD(coherence_passed) OVER w AS next_coherence_passed \
                    FROM per_trace \
                    WINDOW w AS (ORDER BY started_at) \
                 ) \
                 SELECT trace_id AS override_trace_id, completed_at AS override_at, \
                        next_trace_id AS recovery_trace_id, \
                        next_started_at AS recovery_at, \
                        EXTRACT(EPOCH FROM (next_started_at - completed_at))::float8 \
                          AS recovery_latency_seconds \
                 FROM ordered \
                 WHERE was_overridden = TRUE \
                       AND next_trace_id IS NOT NULL \
                       AND next_coherence_passed = TRUE \
                 ORDER BY override_at DESC \
                 LIMIT 50"
            );
            let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
                Box::new(agent_id_hash.to_owned()),
                Box::new(window.since),
                Box::new(window.until),
            ];
            params.extend(sparams);
            let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as _).collect();
            client
                .query(&sql, &params_ref[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("recovery_events: {e}")))?
        };

        let mut recovery_events: Vec<crate::read::RecoveryEvent> =
            Vec::with_capacity(recovery_rows.len());
        for row in recovery_rows {
            recovery_events.push(crate::read::RecoveryEvent {
                override_trace_id: row.safe_get("override_trace_id")?,
                override_at: row.safe_get("override_at")?,
                recovery_trace_id: row.safe_get("recovery_trace_id")?,
                recovery_at: row.safe_get("recovery_at")?,
                recovery_latency_seconds: row.safe_get("recovery_latency_seconds")?,
            });
        }

        // Coherence decay series: bucket the window into ~24 points
        // (or 1-minute buckets for sub-hour windows).
        let window_secs = (window.until - window.since).num_seconds().max(1);
        let bucket_secs = (window_secs / 24).max(60);
        let decay_rows = {
            // bucket_secs binds at $4, so the scope predicate rebases to $5+.
            let (scope_frag, sparams) = scope_at(4);
            let sql = format!(
                "WITH per_trace AS ( \
                    SELECT trace_id, MIN(ts) AS started_at, \
                           BOOL_AND( \
                             CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  THEN (payload->>'coherence_passed')::bool \
                                  ELSE TRUE END \
                           ) AS coherence_passed \
                    FROM cirislens.trace_events \
                    WHERE agent_id_hash = $1 AND ts >= $2 AND ts < $3 AND {scope_frag} \
                    GROUP BY trace_id \
                 ) \
                 SELECT \
                    to_timestamp( \
                        (EXTRACT(EPOCH FROM started_at)::bigint / $4::bigint) * $4::bigint \
                    ) AS bucket_at, \
                    COUNT(*)::bigint AS trace_count, \
                    SUM(CASE WHEN coherence_passed THEN 1 ELSE 0 END)::bigint \
                      AS coherence_passed_count \
                 FROM per_trace \
                 GROUP BY bucket_at \
                 ORDER BY bucket_at ASC"
            );
            let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = vec![
                Box::new(agent_id_hash.to_owned()),
                Box::new(window.since),
                Box::new(window.until),
                Box::new(bucket_secs),
            ];
            params.extend(sparams);
            let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                params.iter().map(|p| p.as_ref() as _).collect();
            client
                .query(&sql, &params_ref[..])
                .await
                .map_err(|e| crate::read::Error::Backend(format!("coherence_decay: {e}")))?
        };

        let mut coherence_decay_series: Vec<crate::read::CoherencePoint> =
            Vec::with_capacity(decay_rows.len());
        for row in decay_rows {
            let tc: i64 = row.safe_get("trace_count")?;
            let pc: i64 = row.safe_get("coherence_passed_count")?;
            let pass_rate = if tc > 0 { pc as f64 / tc as f64 } else { 0.0 };
            coherence_decay_series.push(crate::read::CoherencePoint {
                at: row.safe_get("bucket_at")?,
                coherence_passed_count: pc,
                trace_count: tc,
                coherence_pass_rate: pass_rate,
            });
        }

        // Drift z-score: when baseline_window supplied, surface the
        // CSDMA significance from temporal_drift. Other metrics' drift
        // is in temporal_drift's own primitive surface.
        let drift_z_score = if let Some(base) = baseline_window {
            let drift_rows = self
                .temporal_drift(agent_id_hash, base, window, scope.clone())
                .await?;
            drift_rows
                .iter()
                .find(|r| r.deviation_metric == crate::read::DeviationMetric::CsdmaPlausibility)
                .map(|r| r.significance)
        } else {
            None
        };

        // Calibration error: persist's wire format doesn't carry
        // epistemic_certainty yet. Placeholder None for v0.5.0; wire
        // up when the field flows through.
        let calibration_error: Option<f64> = None;

        Ok(crate::read::ScoringFactorAggregate {
            agent_id_hash: agent_id_hash.to_owned(),
            window,
            trace_count,
            identity_changes,
            conscience_overrides,
            audit_chain_total,
            audit_chain_gaps,
            audit_signed_total,
            recovery_events,
            drift_z_score,
            calibration_error,
            unsafe_action_rate,
            coherence_decay_series,
            // CIRISPersist#195 — compute-time honesty fields.
            evaluated_at_unix_ms: crate::host::clock::now().timestamp_millis(),
            cache_hit: false,
        })
    }
    /// CIRISPersist#195 — the ingest watermark for the scoring-factors
    /// cache key: `max(ts)` over the requested agents under the SAME
    /// §4.3 scope predicate the compute applies. New ingest for any
    /// requested agent advances this → new cache key → miss → recompute
    /// (the §7.3 invalidation signal for this primitive). Returns the
    /// max-`ts` unix-ms, or 0 when no matching rows exist.
    async fn scoring_ingest_watermark_ms(
        &self,
        agent_id_hashes: &[String],
        scope: &crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let client = self
            .checkout()
            .await
            .map_err(|e| crate::read::Error::Backend(format!("pool: {e}")))?;
        // agent_id_hash = ANY($1); scope predicate rebases to $2+.
        let (scope_frag, sparams) = crate::store::scope_bind::scope_predicate_pg(
            scope,
            "cohort_scope",
            "cohort_target_id",
            1,
        );
        let sql = format!(
            "SELECT MAX(ts) AS w FROM cirislens.trace_events \
             WHERE agent_id_hash = ANY($1) AND {scope_frag}"
        );
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
            vec![Box::new(agent_id_hashes.to_vec())];
        params.extend(sparams);
        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let row = client
            .query_one(&sql, &params_ref[..])
            .await
            .map_err(|e| crate::read::Error::Backend(format!("scoring_ingest_watermark: {e}")))?;
        // MAX over an empty set is NULL → 0.
        let w: Option<chrono::DateTime<chrono::Utc>> = row
            .try_get::<_, Option<chrono::DateTime<chrono::Utc>>>("w")
            .map_err(|e| crate::read::Error::Backend(format!("watermark decode: {e}")))?;
        Ok(w.map(|t| t.timestamp_millis()).unwrap_or(0))
    }
}

// ─── DerivedSchema impl (v0.4.3, CIRISPersist#18) ──────────────────
//
// CRUD over cirislens_derived.{detection_events, calibration_bundles}.
// Caller (Engine PyO3 surface) MUST verify hybrid signatures via
// verify_hybrid_via_directory under HybridPolicy::Strict before
// calling these put paths — this trait impl is storage-only.

impl crate::derived::DerivedSchema for PostgresBackend {
    async fn get_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;

        // v54.1.0 (Codex round 3 on PR #1057) — an Art. 17 tombstoned event
        // (DSAR erasure, or a steward purge of its trace) has no linkage or
        // content left and is not a `DetectionEvent`: it is not returned.
        // Before this, one tombstoned row made the read fail to decode.
        // Build the query with conditional filters. We collect
        // boxed-ToSql-trait-object refs into a Vec and pass as
        // a slice — same pattern other typed-filter paths use.
        // Ordering: ts DESC for operator-newest-first triage.
        let mut query = String::from(
            "SELECT detection_id, trace_id, body_sha256, detector, severity, \
                cohort_cell, conformity_variant, conformity_payload, \
                lens_core_version, ratchet_calibration_version, \
                canonical_bytes, ed25519_sig, ml_dsa_65_sig, signing_key_id, ts \
             FROM cirislens_derived.detection_events WHERE erased_at IS NULL",
        );
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        if let Some(t) = filter.trace_id {
            params.push(Box::new(t));
            query.push_str(&format!(" AND trace_id = ${}", params.len()));
        }
        if let Some(d) = filter.detector {
            params.push(Box::new(d));
            query.push_str(&format!(" AND detector = ${}", params.len()));
        }
        if let Some(s) = filter.since {
            params.push(Box::new(s));
            query.push_str(&format!(" AND ts >= ${}", params.len()));
        }
        query.push_str(" ORDER BY ts DESC LIMIT 1000");

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client
            .query(&query, &params_ref[..])
            .await
            .map_err(|e| crate::derived::Error::Backend(format!("select detection_events: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let severity_db: String = r.get(4);
            let conformity_db: String = r.get(6);
            out.push(crate::derived::DetectionEvent {
                detection_id: r.get(0),
                trace_id: r.get(1),
                body_sha256: r.get(2),
                detector: r.get(3),
                severity: crate::derived::DetectionSeverity::from_db_str(&severity_db).ok_or_else(
                    || {
                        crate::derived::Error::Backend(format!(
                            "unknown severity in DB: {severity_db}"
                        ))
                    },
                )?,
                cohort_cell: r.get(5),
                conformity_variant: crate::derived::ConformityVariant::from_db_str(&conformity_db)
                    .ok_or_else(|| {
                        crate::derived::Error::Backend(format!(
                            "unknown conformity_variant in DB: {conformity_db}"
                        ))
                    })?,
                conformity_payload: r.get(7),
                lens_core_version: r.get(8),
                ratchet_calibration_version: r.get(9),
                canonical_bytes: r.get(10),
                ed25519_sig: r.get(11),
                ml_dsa_65_sig: r.get(12),
                signing_key_id: r.get(13),
                ts: r.get(14),
            });
        }
        Ok(out)
    }

    // v3.1.1 (CIRISPersist#118) — admission for
    // `cirislens.edge_detection_events` (V020). Idempotent on
    // `detection_id` collision when persist_row_hash matches; raises
    // Conflict on collision with differing hash. detection_id is
    // UUID-typed on the PG side; subject_key_id FK to federation_keys.
    async fn put_edge_detection_event(
        &self,
        event: crate::derived::EdgeDetectionEvent,
    ) -> Result<(), crate::derived::Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;

        let detection_uuid = uuid::Uuid::parse_str(&event.detection_id).map_err(|e| {
            crate::derived::Error::InvalidArgument(format!(
                "detection_id must be a UUID (got {}): {e}",
                event.detection_id
            ))
        })?;

        let result = client
            .execute(
                "INSERT INTO cirislens.edge_detection_events (\
                    detection_id, tenant_id, detector_kind, subject_key_id, \
                    observed_at, evidence, severity, signature, signing_key_id, \
                    signature_verified, persist_row_hash\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (detection_id) DO NOTHING",
                &[
                    &detection_uuid,
                    &event.tenant_id,
                    &event.detector_kind,
                    &event.subject_key_id,
                    &event.observed_at,
                    &event.evidence,
                    &event.severity,
                    &event.signature,
                    &event.signing_key_id,
                    &event.signature_verified,
                    &event.persist_row_hash,
                ],
            )
            .await
            .map_err(|e| {
                crate::derived::Error::Backend(format!("insert edge_detection_events: {e}"))
            })?;

        if result == 0 {
            let existing: Option<String> = client
                .query_opt(
                    "SELECT persist_row_hash FROM cirislens.edge_detection_events \
                     WHERE detection_id = $1",
                    &[&detection_uuid],
                )
                .await
                .map_err(|e| crate::derived::Error::Backend(format!("conflict check: {e}")))?
                .and_then(|r| {
                    r.safe_get_with("persist_row_hash", crate::derived::Error::Backend)
                        .ok()
                });
            if let Some(existing_hash) = existing {
                if existing_hash != event.persist_row_hash {
                    return Err(crate::derived::Error::Conflict(format!(
                        "detection_id {} already exists with different persist_row_hash",
                        event.detection_id
                    )));
                }
            }
        }
        Ok(())
    }

    // v2.13.0 (CIRISPersist#113) — read facade over
    // `cirislens.edge_detection_events` (V020). Stable ORDER BY
    // `(tenant_id ASC, observed_at ASC, detection_id ASC)` — the
    // change-feed polling cursor in
    // `Engine::subscribe_detection_events` depends on
    // monotone ASC ordering to advance without re-yielding rows.
    async fn get_edge_detection_events(
        &self,
        filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;

        let mut query = String::from(
            "SELECT detection_id, tenant_id, detector_kind, subject_key_id, \
                observed_at, evidence, severity, signature, signing_key_id, \
                signature_verified, persist_row_hash \
             FROM cirislens.edge_detection_events WHERE 1 = 1",
        );
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        if let Some(t) = filter.tenant_id {
            params.push(Box::new(t));
            query.push_str(&format!(" AND tenant_id = ${}", params.len()));
        }
        if let Some(p) = filter.peer_key_id {
            params.push(Box::new(p));
            query.push_str(&format!(" AND subject_key_id = ${}", params.len()));
        }
        if let Some(k) = filter.event_type {
            params.push(Box::new(k));
            query.push_str(&format!(" AND detector_kind = ${}", params.len()));
        }
        if let Some(after) = filter.recorded_after {
            // Strict `>` for the change-feed polling cursor — a re-poll
            // at the same cursor must NOT yield the row that advanced
            // the cursor.
            params.push(Box::new(after));
            query.push_str(&format!(" AND observed_at > ${}", params.len()));
        }
        let limit: i64 = filter
            .limit
            .map(|n| i64::try_from(n).unwrap_or(i64::MAX))
            .unwrap_or(1000);
        query.push_str(&format!(
            " ORDER BY tenant_id ASC, observed_at ASC, detection_id ASC LIMIT {limit}"
        ));

        let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        let rows = client.query(&query, &params_ref[..]).await.map_err(|e| {
            crate::derived::Error::Backend(format!("select edge_detection_events: {e}"))
        })?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let mk_err = crate::derived::Error::Backend;
            // detection_id is UUID in PG; surface as TEXT to match
            // the public type (which has to bridge SQLite's TEXT id
            // anyway).
            let detection_id_uuid: uuid::Uuid = r.safe_get_with("detection_id", mk_err)?;
            out.push(crate::derived::EdgeDetectionEvent {
                detection_id: detection_id_uuid.to_string(),
                tenant_id: r.safe_get_with("tenant_id", mk_err)?,
                detector_kind: r.safe_get_with("detector_kind", mk_err)?,
                subject_key_id: r.safe_get_with("subject_key_id", mk_err)?,
                observed_at: r.safe_get_with("observed_at", mk_err)?,
                evidence: r.safe_get_with("evidence", mk_err)?,
                severity: r.safe_get_with("severity", mk_err)?,
                signature: r.safe_get_with("signature", mk_err)?,
                signing_key_id: r.safe_get_with("signing_key_id", mk_err)?,
                signature_verified: r.safe_get_with("signature_verified", mk_err)?,
                persist_row_hash: r.safe_get_with("persist_row_hash", mk_err)?,
            });
        }
        Ok(out)
    }

    async fn put_calibration_bundle(
        &self,
        bundle: crate::derived::CalibrationBundle,
    ) -> Result<(), crate::derived::Error> {
        let mut client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;

        // Same fixed-length signature shape gates as detection events.
        if bundle.ed25519_sig.len() != 64 {
            return Err(crate::derived::Error::InvalidArgument(format!(
                "ed25519_sig must be 64 bytes (got {})",
                bundle.ed25519_sig.len()
            )));
        }
        if bundle.ml_dsa_65_sig.len() != 3309 {
            return Err(crate::derived::Error::InvalidArgument(format!(
                "ml_dsa_65_sig must be 3309 bytes (got {})",
                bundle.ml_dsa_65_sig.len()
            )));
        }

        // Atomic flip: clear previous current row + insert new row in
        // a single transaction. The partial-unique index
        // calibration_bundles_one_current makes the invariant
        // DB-enforced — this transaction makes the transition
        // race-free.
        let tx = client
            .transaction()
            .await
            .map_err(|e| crate::derived::Error::Backend(format!("begin tx: {e}")))?;

        if bundle.is_current {
            tx.execute(
                "UPDATE cirislens_derived.calibration_bundles \
                 SET is_current = FALSE WHERE is_current = TRUE",
                &[],
            )
            .await
            .map_err(|e| crate::derived::Error::Backend(format!("clear prior current: {e}")))?;
        }

        let result = tx
            .execute(
                "INSERT INTO cirislens_derived.calibration_bundles (\
                    ratchet_calibration_version, projection_version, calibrated_at, \
                    calibration_corpus_sha256, calibration_corpus_n, sample_size_gate, \
                    manifold_threshold_global, projection_metadata, cohort_centroids, \
                    is_current, canonical_bytes, ed25519_sig, ml_dsa_65_sig, \
                    signing_key_id, inserted_at\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
                 ON CONFLICT (ratchet_calibration_version) DO NOTHING",
                &[
                    &bundle.ratchet_calibration_version,
                    &bundle.projection_version,
                    &bundle.calibrated_at,
                    &bundle.calibration_corpus_sha256,
                    &bundle.calibration_corpus_n,
                    &bundle.sample_size_gate,
                    &bundle.manifold_threshold_global,
                    &bundle.projection_metadata,
                    &bundle.cohort_centroids,
                    &bundle.is_current,
                    &bundle.canonical_bytes,
                    &bundle.ed25519_sig,
                    &bundle.ml_dsa_65_sig,
                    &bundle.signing_key_id,
                    &bundle.inserted_at,
                ],
            )
            .await
            .map_err(|e| {
                crate::derived::Error::Backend(format!("insert calibration_bundles: {e}"))
            })?;

        if result == 0 {
            // ON CONFLICT triggered — check if canonical_bytes match.
            let existing: Option<Vec<u8>> = tx
                .query_opt(
                    "SELECT canonical_bytes FROM cirislens_derived.calibration_bundles \
                     WHERE ratchet_calibration_version = $1",
                    &[&bundle.ratchet_calibration_version],
                )
                .await
                .map_err(|e| crate::derived::Error::Backend(format!("conflict check: {e}")))?
                .map(|r| r.get(0));
            if let Some(existing_bytes) = existing {
                if existing_bytes != bundle.canonical_bytes {
                    return Err(crate::derived::Error::Conflict(format!(
                        "ratchet_calibration_version {} already exists with different canonical_bytes",
                        bundle.ratchet_calibration_version
                    )));
                }
            }
        }

        tx.commit()
            .await
            .map_err(|e| crate::derived::Error::Backend(format!("commit tx: {e}")))?;
        Ok(())
    }

    async fn get_current_calibration_bundle(
        &self,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;
        let row_opt = client
            .query_opt(
                "SELECT ratchet_calibration_version, projection_version, calibrated_at, \
                    calibration_corpus_sha256, calibration_corpus_n, sample_size_gate, \
                    manifold_threshold_global, projection_metadata, cohort_centroids, \
                    is_current, canonical_bytes, ed25519_sig, ml_dsa_65_sig, \
                    signing_key_id, inserted_at \
                 FROM cirislens_derived.calibration_bundles \
                 WHERE is_current = TRUE",
                &[],
            )
            .await
            .map_err(|e| crate::derived::Error::Backend(format!("select current bundle: {e}")))?;
        Ok(row_opt.map(row_to_calibration_bundle))
    }

    async fn get_calibration_bundle_by_version(
        &self,
        version: i32,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?;
        let row_opt = client
            .query_opt(
                "SELECT ratchet_calibration_version, projection_version, calibrated_at, \
                    calibration_corpus_sha256, calibration_corpus_n, sample_size_gate, \
                    manifold_threshold_global, projection_metadata, cohort_centroids, \
                    is_current, canonical_bytes, ed25519_sig, ml_dsa_65_sig, \
                    signing_key_id, inserted_at \
                 FROM cirislens_derived.calibration_bundles \
                 WHERE ratchet_calibration_version = $1",
                &[&version],
            )
            .await
            .map_err(|e| {
                crate::derived::Error::Backend(format!("select bundle by version: {e}"))
            })?;
        Ok(row_opt.map(row_to_calibration_bundle))
    }
}

fn row_to_calibration_bundle(r: tokio_postgres::Row) -> crate::derived::CalibrationBundle {
    crate::derived::CalibrationBundle {
        ratchet_calibration_version: r.get(0),
        projection_version: r.get(1),
        calibrated_at: r.get(2),
        calibration_corpus_sha256: r.get(3),
        calibration_corpus_n: r.get(4),
        sample_size_gate: r.get(5),
        manifold_threshold_global: r.get(6),
        projection_metadata: r.get(7),
        cohort_centroids: r.get(8),
        is_current: r.get(9),
        canonical_bytes: r.get(10),
        ed25519_sig: r.get(11),
        ml_dsa_65_sig: r.get(12),
        signing_key_id: r.get(13),
        inserted_at: r.get(14),
    }
}

// ─── Integration tests, gated on a real Postgres ───────────────────
//
// Mission category §4 "Backend parity": the same row sequence that
// passes against SQLite must produce the same observable
// results against Postgres. The conformance test harness lives in
// `tests/postgres_conformance.rs` (gated behind
// `CIRIS_PERSIST_TEST_PG_URL`).

/// v30.0.1 — the scan behind
/// [`tests::every_postgres_test_takes_the_serial_lock`]. Separated from the
/// test so the predicate itself is dye-testable in isolation: a gate whose
/// predicate lives inline can only be exercised by the tree it polices, which
/// means a clean tree proves nothing about whether it can fire.
#[cfg(all(test, feature = "postgres"))]
pub(crate) mod postgres_serial_scan {
    /// Does this source line read the test DSN env var directly, instead of
    /// going through [`crate::test_pg::dsn`]?
    ///
    /// Kept separate from the walk so the predicate is dye-testable on a
    /// planted string: a gate whose predicate can only be exercised by the tree
    /// it polices proves nothing on a clean tree.
    /// A line may exempt itself with this marker. Exactly two lines need it —
    /// this predicate's own body and the dye test's planted string — because
    /// both necessarily CONTAIN the pattern they exist to detect. Without the
    /// marker the gate flags its own implementation: the same self-match that
    /// makes `pgrep -f` kill the shell that ran it.
    ///
    /// The marker is deliberately ugly and greppable. An exemption that is easy
    /// to add quietly is a suppression file waiting to happen.
    pub(crate) const EXEMPT: &str = "SCAN-EXEMPT-SELF-MATCH";

    pub(crate) fn is_direct_env_read(line: &str) -> bool {
        if line.contains(EXEMPT) {
            return false;
        }
        line.contains("CIRIS_PERSIST_TEST_PG_URL") && line.contains("env::var") // SCAN-EXEMPT-SELF-MATCH
    }

    /// Walk `src/**.rs`, returning (files examined, offending `file:line  text`).
    pub(crate) fn scan_direct_env_reads() -> (usize, Vec<String>) {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        files.sort();

        let mut scanned = 0usize;
        let mut bad = Vec::new();
        for f in files {
            // `test_pg.rs` is the ONE place allowed to read it — it is the
            // provisioner that turns the base DSN into a per-test one.
            if f.file_name().is_some_and(|n| n == "test_pg.rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            scanned += 1;
            for (i, l) in text.split('\n').enumerate() {
                if is_direct_env_read(l) {
                    bad.push(format!(
                        "  {}:{}  {}",
                        f.strip_prefix(env!("CARGO_MANIFEST_DIR"))
                            .unwrap_or(&f)
                            .display(),
                        i + 1,
                        l.trim()
                    ));
                }
            }
        }
        (scanned, bad)
    }
}

/// v62.0.0 (WD-fix3 rev 2; CC 6.1.5 N5) — the backend's own bytes plane for a
/// door's descent (`FederationDirectory::withdrawn_bytes_evictor`):
/// the purge's one eviction (`engine::purge_evict_blob_on`: the bytes, then
/// the DAG children no live manifest keeps), with no signer, so no holding
/// claim is retracted (an Engine door supplies its own, which does).
#[async_trait::async_trait]
impl crate::federation::steward_purge::BytesEvictor for PostgresBackend {}
