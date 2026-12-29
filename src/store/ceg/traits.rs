//! Every store trait for [`CegBackend`], each function handing over to the one of the same name in its group's
//! file. **Made by `design/ceg-store/step2/shell.py write`: do not change it by hand.**
//!
//! In Rust a trait's version for a type is one block. It is here once, so that nobody who writes a function
//! has to change a file that somebody else changes too.
use super::CegBackend;

impl crate::store::Backend for CegBackend {
    async fn trace_blob_held(&self, sha256: &[u8; 32]) -> Result<bool, crate::store::Error> {
        CegBackend::trace_blob_held(self, sha256).await
    }

    async fn discard_trace_blob(&self, sha256: &[u8; 32]) -> Result<(), crate::store::Error> {
        CegBackend::discard_trace_blob(self, sha256).await
    }

    async fn store_trace_blob(
        &self,
        sha256: &[u8; 32],
        blob: Vec<u8>,
        cohort_scope: &str,
        group_key_id: Option<&str>,
        author_key_id: &str,
    ) -> Result<(), crate::store::Error> {
        CegBackend::store_trace_blob(
            self,
            sha256,
            blob,
            cohort_scope,
            group_key_id,
            author_key_id,
        )
        .await
    }

    async fn resolve_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<String>, crate::store::Error> {
        CegBackend::resolve_identity_for_occurrence(self, occurrence_key_id).await
    }

    async fn admission_family_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        CegBackend::admission_family_key_ids(self, member_identity_key_id).await
    }

    async fn admission_community_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        CegBackend::admission_community_key_ids(self, member_identity_key_id).await
    }

    async fn insert_trace_events_batch(
        &self,
        rows: &[crate::store::types::TraceEventRow],
    ) -> Result<crate::store::InsertReport, crate::store::Error> {
        CegBackend::insert_trace_events_batch(self, rows).await
    }

    async fn insert_trace_llm_calls_batch(
        &self,
        rows: &[crate::store::types::TraceLlmCallRow],
    ) -> Result<usize, crate::store::Error> {
        CegBackend::insert_trace_llm_calls_batch(self, rows).await
    }

    async fn run_migrations(&self) -> Result<(), crate::store::Error> {
        CegBackend::run_migrations(self).await
    }

    async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<crate::store::types::ErasureSummary, crate::store::Error> {
        CegBackend::delete_traces_for_agent_id_hash(self, agent_id_hash).await
    }

    async fn fetch_trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, crate::store::types::TraceEventRow)>, crate::store::Error> {
        CegBackend::fetch_trace_events_page(self, after_event_id, limit, agent_id_hash).await
    }

    async fn put_fountain_content(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
    ) -> Result<(), crate::store::Error> {
        CegBackend::put_fountain_content(self, manifest, symbols).await
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::store::Error> {
        CegBackend::evict_fountain_content_to_tier(self, content_id, corpus_kind, tier).await
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::store::Error> {
        CegBackend::evict_fountain_content_hard_delete(self, content_id, corpus_kind).await
    }

    async fn get_fountain_content(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainContent>, crate::store::Error> {
        CegBackend::get_fountain_content(self, content_id, corpus_kind).await
    }

    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::store::Error> {
        CegBackend::list_held_fountain_content(self, publisher_key_id).await
    }

    async fn put_installed_storage_budget(
        &self,
        budget: &crate::fountain::storage_contention::InstalledStorageBudget,
    ) -> Result<bool, crate::store::Error> {
        CegBackend::put_installed_storage_budget(self, budget).await
    }

    async fn get_installed_storage_budget(
        &self,
        node_id: &str,
    ) -> Result<
        Option<crate::fountain::storage_contention::InstalledStorageBudget>,
        crate::store::Error,
    > {
        CegBackend::get_installed_storage_budget(self, node_id).await
    }

    async fn list_installed_storage_budgets(
        &self,
    ) -> Result<Vec<crate::fountain::storage_contention::InstalledStorageBudget>, crate::store::Error>
    {
        CegBackend::list_installed_storage_budgets(self).await
    }

    async fn list_fountain_decay_candidates(
        &self,
    ) -> Result<Vec<crate::fountain::FountainDecayCandidate>, crate::store::Error> {
        CegBackend::list_fountain_decay_candidates(self).await
    }

    async fn put_aggregated_tier(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
        agg: &crate::fountain::AggregationMetaV1,
        aggregated_at_unix_ms: i64,
    ) -> Result<(), crate::store::Error> {
        CegBackend::put_aggregated_tier(self, manifest, symbols, agg, aggregated_at_unix_ms).await
    }

    async fn get_aggregation(
        &self,
        aggregate_content_id: &str,
    ) -> Result<Option<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        CegBackend::get_aggregation(self, aggregate_content_id).await
    }

    async fn list_aggregations_at_level(
        &self,
        level: i64,
        limit: i64,
    ) -> Result<Vec<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        CegBackend::list_aggregations_at_level(self, level, limit).await
    }
}

#[async_trait::async_trait]
impl crate::federation::FederationDirectory for CegBackend {
    async fn stream_named_digests(
        &self,
        stream_id: &str,
    ) -> Result<Option<([u8; 32], Vec<[u8; 32]>)>, crate::federation::Error> {
        CegBackend::stream_named_digests(self, stream_id).await
    }

    fn as_dyn_directory(&self) -> &dyn crate::federation::FederationDirectory {
        CegBackend::as_dyn_directory(self)
    }

    async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        CegBackend::edition2_statements_about(self, family, sub).await
    }

    async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_authored_in_family(self, family, author).await
    }

    async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_of_key(self, key, after, limit).await
    }

    async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_open_of_key(self, key, after, limit).await
    }

    async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_addressed_to(self, key, after, limit).await
    }

    async fn edition2_changed_since(
        &self,
        from: &crate::federation::edition2::store::Generation,
    ) -> Result<crate::federation::edition2::store::Changed, crate::federation::Error> {
        CegBackend::edition2_changed_since(self, from).await
    }

    async fn edition2_generation(
        &self,
    ) -> Result<Option<crate::federation::edition2::store::Generation>, crate::federation::Error>
    {
        CegBackend::edition2_generation(self).await
    }

    async fn edition2_rows_of_family(
        &self,
        family: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_of_family(self, family).await
    }

    async fn edition2_subs_of_family(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::edition2_subs_of_family(self, family, after, limit).await
    }

    async fn edition2_rows_at_address(
        &self,
        family: &str,
        address: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_at_address(self, family, address).await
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
        CegBackend::edition2_row_heads(self, ids).await
    }

    async fn edition2_rows_where(
        &self,
        selector: &crate::federation::edition2::index_reads::RowSelector,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_where(self, selector).await
    }

    async fn edition2_objects(&self, typ: &str) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        CegBackend::edition2_objects(self, typ).await
    }

    async fn put_edition2_object(
        &self,
        object: &crate::federation::edition2::store::HeldObject,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::put_edition2_object(self, object).await
    }

    async fn edition2_rows_naming(
        &self,
        named: &crate::federation::edition2::names::RowId,
        role: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::edition2_rows_naming(self, named, role).await
    }

    async fn edition2_voices(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        CegBackend::edition2_voices(self, row_id).await
    }

    async fn blob_received_under(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::blob_received_under(self, sha256).await
    }

    async fn voice_proofs(&self, rules: &str) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        CegBackend::voice_proofs(self, rules).await
    }

    async fn note_voice_proofs(
        &self,
        statement_ids: &[[u8; 32]],
        rules: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::note_voice_proofs(self, statement_ids, rules).await
    }

    async fn trace_id_of_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::trace_id_of_blob(self, sha256).await
    }

    async fn held_blob_is_a_disclosure(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<bool>, crate::federation::Error> {
        CegBackend::held_blob_is_a_disclosure(self, sha256).await
    }

    async fn first_row_stating(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::first_row_stating(self, digest).await
    }

    async fn note_blob_received(
        &self,
        sha256: &[u8; 32],
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::note_blob_received(self, sha256, row).await
    }

    async fn root_edges_carried(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        CegBackend::root_edges_carried(self, ids).await
    }

    async fn edition2_first_held_each(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
        CegBackend::edition2_first_held_each(self, row_id).await
    }

    async fn edition2_first_held_us(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<i64>, crate::federation::Error> {
        CegBackend::edition2_first_held_us(self, row_id).await
    }

    async fn put_edition2_statement(
        &self,
        row: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::put_edition2_statement(self, row).await
    }

    async fn put_fold_record(
        &self,
        rec: &crate::federation::edition2::fold::FoldRecord,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_fold_record(self, rec).await
    }

    async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        CegBackend::fold_held(self, row_id).await
    }

    async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        CegBackend::fold_held_page(self, after, limit).await
    }

    async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::fold_dependents(self, read_keys).await
    }

    async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, crate::federation::Error>
    {
        CegBackend::fold_state(self, row_id).await
    }

    async fn put_fold_reason(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        held: Option<(String, String)>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::put_fold_reason(self, row_id, held).await
    }

    async fn drop_erased_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        withdrawal: &crate::federation::edition2::names::RowId,
        stub: &str,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::drop_erased_row(self, row_id, withdrawal, stub).await
    }

    async fn drop_held_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::drop_held_row(self, row_id).await
    }

    async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::fold_slot_rows(self, slot).await
    }

    async fn fold_slot_held(&self, slot: &str) -> Result<bool, crate::federation::Error> {
        CegBackend::fold_slot_held(self, slot).await
    }

    async fn fold_slot_all_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        CegBackend::fold_slot_all_rows(self, slot).await
    }

    async fn fold_any_refolding(&self) -> Result<bool, crate::federation::Error> {
        CegBackend::fold_any_refolding(self).await
    }

    async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::note_accord_skip(self, feed, at_ms).await
    }

    async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        CegBackend::accord_skips(self).await
    }

    async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::clear_accord_skip(self, plane, peer, from_position).await
    }

    async fn put_dial_hints(
        &self,
        hints: &crate::federation::edition2::contact::DialHints,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_dial_hints(self, hints).await
    }

    async fn dial_hints_for(
        &self,
        node: &str,
    ) -> Result<Option<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        CegBackend::dial_hints_for(self, node).await
    }

    async fn list_dial_hints(
        &self,
    ) -> Result<Vec<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        CegBackend::list_dial_hints(self).await
    }

    async fn remove_dial_hints(&self, node: &str) -> Result<bool, crate::federation::Error> {
        CegBackend::remove_dial_hints(self, node).await
    }

    async fn clear_occurrence_projection(
        &self,
        identity_key_id: &str,
        occurrence_key_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::clear_occurrence_projection(self, identity_key_id, occurrence_key_id).await
    }

    async fn unconclude_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::unconclude_attestation(self, attestation_id).await
    }

    async fn put_edition2_genesis(
        &self,
        write: &crate::federation::edition2::genesis::GenesisWrite,
    ) -> Result<Vec<bool>, crate::federation::Error> {
        CegBackend::put_edition2_genesis(self, write).await
    }

    async fn upsert_edition2_key_projection(
        &self,
        set: &crate::federation::edition2::projection::ProjectionSet,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::upsert_edition2_key_projection(self, set).await
    }

    async fn key_edition(&self, key_id: &str) -> Result<Option<i16>, crate::federation::Error> {
        CegBackend::key_edition(self, key_id).await
    }

    async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, crate::federation::Error>
    {
        CegBackend::edition2_statements_since(self, cursor, limit).await
    }

    async fn edition2_statement(
        &self,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        CegBackend::edition2_statement(self, statement_id).await
    }

    async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::edition2_statement_ids_since(self, after, limit).await
    }

    fn blackhole_rules_surface(&self) -> Option<&dyn crate::federation::BlackholeRules> {
        CegBackend::blackhole_rules_surface(self)
    }

    fn manifest_blobs_surface(&self) -> Option<&dyn crate::federation::blobs::ManifestBlobs> {
        CegBackend::manifest_blobs_surface(self)
    }

    fn edge_detection_surface(&self) -> Option<&dyn crate::derived::EdgeDetectionSink> {
        CegBackend::edge_detection_surface(self)
    }

    async fn purge_scan_attestations(
        &self,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::purge_scan_attestations(self, after_id, limit).await
    }

    async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::purge_trace_ids_for_llm_model(self, model).await
    }

    async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::purge_trace_ids_signed_by(self, key_id).await
    }

    async fn purge_trace_row_counts(
        &self,
        trace_ids: &[String],
    ) -> Result<(u64, u64), crate::federation::Error> {
        CegBackend::purge_trace_row_counts(self, trace_ids).await
    }

    async fn purge_put_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        CegBackend::purge_put_execution(self, execution, tombstones).await
    }

    async fn purge_drop_tombstoned_row(
        &self,
        row_id: &[u8; 32],
        plane: &str,
        record_ref: &str,
        notice_id: &str,
        stub: Option<&str>,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::purge_drop_tombstoned_row(self, row_id, plane, record_ref, notice_id, stub)
            .await
    }

    async fn purge_row_stub(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::purge_row_stub(self, row_id_hex).await
    }

    async fn purge_execution(
        &self,
        notice_id: &str,
    ) -> Result<Option<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        CegBackend::purge_execution(self, notice_id).await
    }

    async fn purge_tombstones_of(
        &self,
        notice_id: &str,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeTombstone>, crate::federation::Error>
    {
        CegBackend::purge_tombstones_of(self, notice_id).await
    }

    async fn put_erasure_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_erasure_execution(self, execution, tombstones).await
    }

    async fn put_disclosure_seal(
        &self,
        digest: &[u8; 32],
        at_rest_sha256: &[u8; 32],
        row_id: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_disclosure_seal(
            self,
            digest,
            at_rest_sha256,
            row_id,
            wrapped_dek,
            cohort_scope,
        )
        .await
    }

    async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        CegBackend::disclosure_seal_of(self, digest).await
    }

    async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::disclosure_seal_rows_at(self, at_rest_sha256).await
    }

    async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        CegBackend::list_disclosure_seals(self).await
    }

    async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::purge_tombstoned(self, plane, record_ref).await
    }

    async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::purge_tombstone_notices(self, plane, record_ref).await
    }

    async fn list_purge_executions_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        CegBackend::list_purge_executions_since(self, since, limit).await
    }

    async fn purge_delete_tombstoned_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::purge_delete_tombstoned_attestation(self, attestation_id).await
    }

    async fn list_withdrawals_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        CegBackend::list_withdrawals_since(self, since, limit).await
    }

    async fn purge_delete_tombstoned_statements(
        &self,
        attestation_id: &str,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::purge_delete_tombstoned_statements(self, attestation_id).await
    }

    async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        CegBackend::purge_delete_tombstoned_trace(self, trace_id).await
    }

    async fn purge_mark_finalized(
        &self,
        notice_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::purge_mark_finalized(self, notice_id, at).await
    }

    fn withdraws_delegation_depth(&self) -> usize {
        CegBackend::withdraws_delegation_depth(self)
    }

    async fn withdraws_admission_depth(
        &self,
        attestation_id: &str,
    ) -> Result<Option<usize>, crate::federation::Error> {
        CegBackend::withdraws_admission_depth(self, attestation_id).await
    }

    async fn trust_direction_held_among(
        &self,
        attestation_ids: &[String],
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::trust_direction_held_among(self, attestation_ids).await
    }

    fn node_key_id(&self) -> Option<String> {
        CegBackend::node_key_id(self)
    }

    fn withdrawn_bytes_evictor(
        &self,
    ) -> Option<&dyn crate::federation::steward_purge::BytesEvictor> {
        CegBackend::withdrawn_bytes_evictor(self)
    }

    async fn list_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<Vec<crate::federation::types::KeyRegistrationHistoryRow>, crate::federation::Error>
    {
        CegBackend::list_key_registration_history(self, key_id).await
    }

    async fn list_derived_hex(
        &self,
        original_sha256_hex: &str,
    ) -> Result<Vec<crate::federation::renditions::Rendition>, crate::federation::Error> {
        CegBackend::list_derived_hex(self, original_sha256_hex).await
    }

    async fn apply_replicated_key_record(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        CegBackend::apply_replicated_key_record(self, record).await
    }

    async fn put_public_key(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_public_key(self, record).await
    }

    async fn lookup_public_key(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::KeyRecord>, crate::federation::Error> {
        CegBackend::lookup_public_key(self, key_id).await
    }

    async fn lookup_keys_for_identity(
        &self,
        identity_ref: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        CegBackend::lookup_keys_for_identity(self, identity_ref).await
    }

    async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        CegBackend::list_keys_by_identity_type(self, identity_type).await
    }

    async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::CanonicalWithdrawal>, crate::federation::Error> {
        CegBackend::list_canonical_withdrawals(self).await
    }

    async fn record_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
        superseded_by: Option<&str>,
        authority_decision_digest: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::record_role_withdrawal(
            self,
            role,
            key_id,
            superseded_by,
            authority_decision_digest,
        )
        .await
    }

    async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, crate::federation::Error>
    {
        CegBackend::lookup_role_withdrawal(self, role, key_id).await
    }

    async fn key_grant_held_owner(
        &self,
        axis: &crate::federation::key_grant::KeyGrantAxis,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::key_grant_held_owner(self, axis).await
    }

    async fn execute_attestation_query(
        &self,
        q: &crate::federation::attestation_query::AttestationQuery,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        CegBackend::execute_attestation_query(self, q).await
    }

    async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_attestations_referencing(self, target_attestation_id).await
    }

    async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_composers_referencing_any(
            self,
            target_attestation_ids,
            attested_key_id,
            attesting_key_id,
        )
        .await
    }

    async fn list_attestations_citing_by_dimension(
        &self,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_attestations_citing_by_dimension(self, dimension, evidence_ref).await
    }

    async fn list_attestations_by_dimension_citing(
        &self,
        attesting_key_id: &str,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_attestations_by_dimension_citing(
            self,
            attesting_key_id,
            dimension,
            evidence_ref,
        )
        .await
    }

    async fn list_targeted_by_dimension_prefix(
        &self,
        cohort_scopes: &[&str],
        cohort_target: &str,
        dimension_prefix: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_targeted_by_dimension_prefix(
            self,
            cohort_scopes,
            cohort_target,
            dimension_prefix,
        )
        .await
    }

    async fn list_consent_peers_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        CegBackend::list_consent_peers_for(self, for_key_id).await
    }

    async fn list_consent_peers(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::list_consent_peers(self, node_key_id).await
    }

    async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_live_consent_grants_by(self, node_key_id).await
    }

    async fn list_live_consent_grants_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_live_consent_grants_for(self, for_key_id).await
    }

    async fn list_local_tier_attestations(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_local_tier_attestations(self, after_attestation_id, limit).await
    }

    async fn list_widening_candidates(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_widening_candidates(self, after_attestation_id, limit).await
    }

    async fn list_attestations_for_migration(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_attestations_for_migration(self, after_attestation_id, limit).await
    }

    async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::list_key_plane_wire_hashes_since(self, family, after_content_hash, limit).await
    }

    async fn known_wire_hash_contains(
        &self,
        kind: &str,
        content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::known_wire_hash_contains(self, kind, content_hash).await
    }

    async fn list_known_wire_hashes_since(
        &self,
        kind: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::KnownWireHash>, crate::federation::Error> {
        CegBackend::list_known_wire_hashes_since(self, kind, after_content_hash, limit).await
    }

    async fn evict_known_wire_hashes(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        bound: u64,
    ) -> Result<crate::federation::KnownHashEviction, crate::federation::Error> {
        CegBackend::evict_known_wire_hashes(self, cutoff, bound).await
    }

    async fn list_expired_attestation_ids(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::list_expired_attestation_ids(self, now, limit, offset).await
    }

    async fn dag_streams_naming(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<String>>, crate::federation::Error> {
        CegBackend::dag_streams_naming(self, sha256).await
    }

    async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        CegBackend::dag_manifests_of_chunk(self, chunk_sha256).await
    }

    async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::attestations_binding_content(self, content_sha256).await
    }

    async fn attestations_binding_content_with_placements(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::attestations_binding_content_with_placements(self, content_sha256).await
    }

    async fn put_revocation(
        &self,
        revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_revocation(self, revocation).await
    }

    async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<crate::federation::Revocation>, crate::federation::Error> {
        CegBackend::revocations_for_subject(self, revoked_key_sha256_ed25519_raw).await
    }

    #[cfg(test)]
    async fn test_seam_put_identity_occurrence(
        &self,
        occurrence: crate::federation::IdentityOccurrence,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::test_seam_put_identity_occurrence(self, occurrence).await
    }

    async fn put_identity_occurrence_edition2(
        &self,
        bind: crate::federation::edition2::occurrence::OccurrenceBind,
        door: crate::federation::DoorToken,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::put_identity_occurrence_edition2(self, bind, door).await
    }

    async fn store_projected_trust(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_projected_trust(self, row).await
    }

    async fn retract_projected_trust(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::retract_projected_trust(self, key, at).await
    }

    async fn put_delivery_receipt_edition2(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_delivery_receipt_edition2(self, receipt).await
    }

    async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        CegBackend::list_identity_occurrences_for(self, identity_key_id).await
    }

    async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, crate::federation::Error> {
        CegBackend::list_signed_identity_occurrences_for(self, identity_key_id).await
    }

    async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        CegBackend::list_identity_occurrences_by_occurrence_key(self, occurrence_key_id).await
    }

    async fn list_identity_occurrence_history_by_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::OccurrenceAssertion>, crate::federation::Error> {
        CegBackend::list_identity_occurrence_history_by_occurrence(self, occurrence_key_id).await
    }

    async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        CegBackend::lookup_identity_for_occurrence(self, occurrence_key_id).await
    }

    async fn lookup_family(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::Family>, crate::federation::Error> {
        CegBackend::lookup_family(self, family_key_id).await
    }

    async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Family>, crate::federation::Error> {
        CegBackend::list_families_for_member(self, member_identity_key_id).await
    }

    async fn list_lineage_head_cosigns_for(
        &self,
        lineage_key_id: &str,
    ) -> Result<Vec<crate::federation::lineage_witness::LineageHeadCosign>, crate::federation::Error>
    {
        CegBackend::list_lineage_head_cosigns_for(self, lineage_key_id).await
    }

    async fn lookup_signed_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::SignedCommunity>, crate::federation::Error> {
        CegBackend::lookup_signed_community(self, community_key_id).await
    }

    async fn lookup_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::Community>, crate::federation::Error> {
        CegBackend::lookup_community(self, community_key_id).await
    }

    async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        CegBackend::list_communities_for_member(self, member_identity_key_id).await
    }

    async fn set_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
        latch_json: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::set_active_halt(self, family_key_id, active_halt_id, latch_json).await
    }

    async fn get_active_halt(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::types::ActiveHalt>, crate::federation::Error> {
        CegBackend::get_active_halt(self, family_key_id).await
    }

    async fn get_halt_latch(
        &self,
        family_key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::get_halt_latch(self, family_key_id).await
    }

    async fn clear_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::clear_active_halt(self, family_key_id, active_halt_id).await
    }

    async fn put_identity_occurrence_revocation_edition2(
        &self,
        revocation: crate::federation::IdentityOccurrenceRevocation,
        door: crate::federation::DoorToken,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_identity_occurrence_revocation_edition2(self, revocation, door).await
    }

    async fn note_self_roster_proposal(
        &self,
        proposal_id: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        CegBackend::note_self_roster_proposal(self, proposal_id, identity_key_id, received_at).await
    }

    async fn vote_window_first_held(
        &self,
        action_id: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::Error> {
        CegBackend::vote_window_first_held(self, action_id).await
    }

    async fn list_open_self_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        CegBackend::list_open_self_roster_proposals(self, identity_key_id).await
    }

    async fn list_settled_self_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        CegBackend::list_settled_self_roster_proposals(self, identity_key_id).await
    }

    async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::settle_self_roster_proposal(self, proposal_id, outcome, settled_at).await
    }

    async fn note_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        CegBackend::note_edition2_roster_proposal(self, row_id_hex, identity_key_id, received_at)
            .await
    }

    async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        CegBackend::list_open_edition2_roster_proposals(self, identity_key_id).await
    }

    async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        CegBackend::list_settled_edition2_roster_proposals(self, identity_key_id).await
    }

    async fn edition2_roster_proposal(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        CegBackend::edition2_roster_proposal(self, row_id_hex).await
    }

    async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::settle_edition2_roster_proposal(self, row_id_hex, outcome, settled_at).await
    }

    async fn cosign_receipt(
        &self,
        quorum_key: &str,
    ) -> Result<Option<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        CegBackend::cosign_receipt(self, quorum_key).await
    }

    async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        CegBackend::list_open_cosign_receipts(self).await
    }

    async fn settle_cosign_receipt(
        &self,
        quorum_key: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::settle_cosign_receipt(self, quorum_key, outcome, settled_at).await
    }

    async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        CegBackend::list_cosign_signatures(self, quorum_key).await
    }

    async fn note_cosign_alias(
        &self,
        alias_attestation_id: &str,
        quorum_key: &str,
        held_attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::note_cosign_alias(self, alias_attestation_id, quorum_key, held_attestation_id)
            .await
    }

    async fn list_cosign_aliases(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        CegBackend::list_cosign_aliases(self, quorum_key).await
    }

    async fn cosign_alias(
        &self,
        attestation_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::Error> {
        CegBackend::cosign_alias(self, attestation_id).await
    }

    async fn read_group_plane_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<
        Option<(crate::federation::group_plane::GroupSigned, Option<String>)>,
        crate::federation::Error,
    > {
        CegBackend::read_group_plane_object(self, link).await
    }

    async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrenceRevocation>, crate::federation::Error>
    {
        CegBackend::list_identity_occurrence_revocations_for(self, identity_key_id).await
    }

    async fn list_family_membership_revocations_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipRevocation>, crate::federation::Error> {
        CegBackend::list_family_membership_revocations_for(self, family_key_id).await
    }

    async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipRevocation>, crate::federation::Error>
    {
        CegBackend::list_community_membership_revocations_for(self, community_key_id).await
    }

    async fn list_family_membership_widenings_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipWidening>, crate::federation::Error> {
        CegBackend::list_family_membership_widenings_for(self, family_key_id).await
    }

    async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, crate::federation::Error> {
        CegBackend::list_community_membership_widenings_for(self, community_key_id).await
    }

    async fn community_roster_signers(
        &self,
        community_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        CegBackend::community_roster_signers(self, community_key_id).await
    }

    async fn family_roster_signers(
        &self,
        family_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        CegBackend::family_roster_signers(self, family_key_id).await
    }

    async fn withdraw_location_proof(
        &self,
        proof: crate::federation::SignedLocationProof,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::withdraw_location_proof(self, proof).await
    }

    async fn list_location_proofs_for(
        &self,
        subject_key_id: &str,
    ) -> Result<Vec<crate::federation::LocationProof>, crate::federation::Error> {
        CegBackend::list_location_proofs_for(self, subject_key_id).await
    }

    async fn try_acquire_shared_instance(
        &self,
        instance_name: &str,
        owner_pid: i32,
        owner_hostname: &str,
        stale_after: Option<std::time::Duration>,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        CegBackend::try_acquire_shared_instance(
            self,
            instance_name,
            owner_pid,
            owner_hostname,
            stale_after,
        )
        .await
    }

    async fn heartbeat_shared_instance(
        &self,
        lease: &crate::federation::SharedInstanceLease,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        CegBackend::heartbeat_shared_instance(self, lease).await
    }

    async fn lookup_shared_instance_lease(
        &self,
        instance_name: &str,
    ) -> Result<Option<crate::federation::SharedInstanceLease>, crate::federation::Error> {
        CegBackend::lookup_shared_instance_lease(self, instance_name).await
    }

    async fn release_shared_instance_lease(
        &self,
        lease: &crate::federation::SharedInstanceLease,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::release_shared_instance_lease(self, lease).await
    }

    async fn put_transport_destination(
        &self,
        destination: &crate::federation::TransportDestination,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_transport_destination(self, destination).await
    }

    async fn put_signed_transport_destination(
        &self,
        signed: &crate::federation::SignedTransportDestination,
    ) -> Result<crate::federation::TransportDestinationApplyOutcome, crate::federation::Error> {
        CegBackend::put_signed_transport_destination(self, signed).await
    }

    async fn list_transport_destinations_for_unfolded(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        CegBackend::list_transport_destinations_for_unfolded(self, occurrence_key_id).await
    }

    async fn list_signed_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedTransportDestination>, crate::federation::Error> {
        CegBackend::list_signed_transport_destinations_for(self, occurrence_key_id).await
    }

    async fn list_all_transport_destinations_unfolded(
        &self,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        CegBackend::list_all_transport_destinations_unfolded(self).await
    }

    async fn list_transport_destinations_by_destination_unfolded(
        &self,
        destination: &str,
    ) -> Result<Vec<crate::federation::TransportDestination>, crate::federation::Error> {
        CegBackend::list_transport_destinations_by_destination_unfolded(self, destination).await
    }

    async fn remove_transport_destination(
        &self,
        occurrence_key_id: &str,
        transport_kind: &str,
        destination: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::remove_transport_destination(
            self,
            occurrence_key_id,
            transport_kind,
            destination,
        )
        .await
    }

    async fn put_touch_claim(
        &self,
        claim: &crate::federation::types::SignedTouchClaim,
    ) -> Result<crate::federation::TouchApplyOutcome, crate::federation::Error> {
        CegBackend::put_touch_claim(self, claim).await
    }

    async fn lookup_freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::SignedTouchClaim>, crate::federation::Error> {
        CegBackend::lookup_freshness_floor(self, target_key_id, target_kind).await
    }

    async fn put_touch_claim_local(
        &self,
        target_key_id: &str,
        target_kind: &str,
        fresh_as_of: chrono::DateTime<chrono::Utc>,
        cohort_scope: &str,
    ) -> Result<crate::federation::TouchApplyOutcome, crate::federation::Error> {
        CegBackend::put_touch_claim_local(
            self,
            target_key_id,
            target_kind,
            fresh_as_of,
            cohort_scope,
        )
        .await
    }

    async fn freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::FreshnessFloor>, crate::federation::Error> {
        CegBackend::freshness_floor(self, target_key_id, target_kind).await
    }

    async fn record_hard_case(
        &self,
        event: crate::federation::HardCaseEvent,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::record_hard_case(self, event).await
    }

    fn peer_quota_observation(
        &self,
    ) -> Option<crate::federation::replication::admission::PeerQuotaObservation> {
        CegBackend::peer_quota_observation(self)
    }

    async fn list_hard_case_events(
        &self,
        filter: crate::federation::HardCaseFilter,
    ) -> Result<Vec<crate::federation::HardCaseEvent>, crate::federation::Error> {
        CegBackend::list_hard_case_events(self, filter).await
    }

    async fn put_wholeness_witness(
        &self,
        witness: &ciris_verify_core::substrate::WholenessWitness,
        signature: &crate::verify::sig19::Sig19,
        pqc_key_id: &str,
        ed25519_pubkey_b64: &str,
        ml_dsa_65_pubkey_b64: Option<&str>,
        disclosed_leaves: Option<&[Vec<u8>]>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::put_wholeness_witness(
            self,
            witness,
            signature,
            pqc_key_id,
            ed25519_pubkey_b64,
            ml_dsa_65_pubkey_b64,
            disclosed_leaves,
        )
        .await
    }

    async fn list_wholeness_witnesses_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Vec<crate::witness::StoredWitness>, crate::federation::Error> {
        CegBackend::list_wholeness_witnesses_for_peer(self, peer_id).await
    }

    async fn last_witness_epoch_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<u64>, crate::federation::Error> {
        CegBackend::last_witness_epoch_for_peer(self, peer_id).await
    }

    async fn list_witness_peer_ids(&self) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::list_witness_peer_ids(self).await
    }

    async fn list_consent_revocations(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::list_consent_revocations(self, since).await
    }

    async fn communities_containing(
        &self,
        cell_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        CegBackend::communities_containing(self, cell_id).await
    }

    async fn list_signed_families_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamily>, crate::federation::Error> {
        CegBackend::list_signed_families_since(self, since, limit).await
    }

    async fn list_signed_communities_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunity>, crate::federation::Error> {
        CegBackend::list_signed_communities_since(self, since, limit).await
    }

    async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, crate::federation::Error> {
        CegBackend::list_signed_location_proofs_since(self, since, limit).await
    }

    async fn list_signed_family_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipRevocation>, crate::federation::Error>
    {
        CegBackend::list_signed_family_membership_revocations_since(self, since, limit).await
    }

    async fn list_signed_community_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipRevocation>, crate::federation::Error>
    {
        CegBackend::list_signed_community_membership_revocations_since(self, since, limit).await
    }

    async fn list_signed_community_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipWidening>, crate::federation::Error>
    {
        CegBackend::list_signed_community_membership_widenings_since(self, since, limit).await
    }

    async fn list_signed_family_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipWidening>, crate::federation::Error>
    {
        CegBackend::list_signed_family_membership_widenings_since(self, since, limit).await
    }

    async fn list_signed_transport_destinations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedTransportDestination>, crate::federation::Error> {
        CegBackend::list_signed_transport_destinations_since(self, since, limit).await
    }

    async fn attestation_type_census(
        &self,
    ) -> Result<Vec<crate::federation::row_type::AttestationTypeCount>, crate::federation::Error>
    {
        CegBackend::attestation_type_census(self).await
    }

    async fn list_attestations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        CegBackend::list_attestations_since(self, since, limit).await
    }

    async fn get_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::get_attestation(self, attestation_id).await
    }

    async fn record_announced_peer(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        pubkey_ml_dsa_65_base64: Option<&str>,
        claimed_identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::record_announced_peer(
            self,
            key_id,
            pubkey_ed25519_base64,
            pubkey_ml_dsa_65_base64,
            claimed_identity_type,
            last_seen,
        )
        .await
    }

    async fn list_announced_peers(
        &self,
    ) -> Result<Vec<crate::federation::types::AnnouncedPeer>, crate::federation::Error> {
        CegBackend::list_announced_peers(self).await
    }

    async fn lookup_trust(
        &self,
        key: &str,
    ) -> Result<Option<crate::federation::TrustRow>, crate::federation::Error> {
        CegBackend::lookup_trust(self, key).await
    }

    async fn list_trusted_keys(
        &self,
        filter: crate::federation::TrustFilter,
    ) -> Result<Vec<crate::federation::TrustRow>, crate::federation::Error> {
        CegBackend::list_trusted_keys(self, filter).await
    }

    async fn get_goal(
        &self,
        goal_id: &str,
    ) -> Result<Option<crate::federation::Goal>, crate::federation::Error> {
        CegBackend::get_goal(self, goal_id).await
    }

    async fn list_goals(
        &self,
        filter: crate::federation::GoalsFilter,
    ) -> Result<Vec<crate::federation::Goal>, crate::federation::Error> {
        CegBackend::list_goals(self, filter).await
    }

    async fn remove_peer_record(
        &self,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::remove_peer_record(self, key_id, hard, reason, acting_under_delegation_id).await
    }

    async fn update_peer_alias(
        &self,
        key_id: &str,
        alias: Option<String>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::update_peer_alias(self, key_id, alias).await
    }

    async fn update_peer_trust(
        &self,
        key_id: &str,
        trust: crate::federation::TrustClass,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::update_peer_trust(self, key_id, trust).await
    }

    async fn update_peer_notes(
        &self,
        key_id: &str,
        notes: Option<String>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::update_peer_notes(self, key_id, notes).await
    }

    async fn update_peer_policy(
        &self,
        key_id: &str,
        policy: crate::federation::PeerPolicyBlob,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::update_peer_policy(self, key_id, policy).await
    }

    async fn peer_metadata_for(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::PeerMetadataRow>, crate::federation::Error> {
        CegBackend::peer_metadata_for(self, key_id).await
    }

    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::federation::Error> {
        CegBackend::list_held_fountain_content_federation_directory(self, publisher_key_id).await
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::evict_fountain_content_to_tier_federation_directory(
            self,
            content_id,
            corpus_kind,
            tier,
        )
        .await
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::evict_fountain_content_hard_delete_federation_directory(
            self,
            content_id,
            corpus_kind,
        )
        .await
    }
}

impl crate::federation::renditions::HeldBlobScope for CegBackend {
    fn own_holder_key_id(&self) -> Option<String> {
        CegBackend::own_holder_key_id(self)
    }

    async fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::held_blob_cohort_scope(self, sha256).await
    }

    async fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::holding_claim::ClaimScope>, crate::federation::Error>
    {
        CegBackend::held_claim_scope(self, sha256).await
    }
}

impl crate::federation::BlobStorage for CegBackend {
    fn inline_bytes_cap(&self) -> usize {
        CegBackend::inline_bytes_cap(self)
    }

    fn perceptual_hash_matcher(&self) -> Option<crate::federation::SharedMatcher> {
        CegBackend::perceptual_hash_matcher(self)
    }

    async fn blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        CegBackend::blob_cohort_scope(self, sha256).await
    }

    async fn blob_crypto_tier(
        &self,
        sha256: &[u8; 32],
    ) -> Result<
        Option<crate::federation::types::cohort_scope::CryptoTier>,
        crate::federation::BlobError,
    > {
        CegBackend::blob_crypto_tier(self, sha256).await
    }

    async fn delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        CegBackend::delete_blob(self, sha256).await
    }

    async fn announce_held_blob(
        &self,
        sha256: &[u8; 32],
        author_key_id: &str,
        floor: crate::federation::StorageFloor,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::announce_held_blob(self, sha256, author_key_id, floor).await
    }

    async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::put_at_rest_grant(
            self,
            at_rest_sha256,
            recipient_key_id,
            wrap_algorithm,
            wrapped_dek,
            cohort_scope,
        )
        .await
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
        CegBackend::replace_at_rest_grant(
            self,
            at_rest_sha256,
            recipient_key_id,
            wrap_algorithm,
            wrapped_dek,
            cohort_scope,
            grant_row,
        )
        .await
    }

    async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        CegBackend::get_at_rest_grant_row(self, at_rest_sha256, recipient_key_id).await
    }

    async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::stamp_at_rest_grant(
            self,
            at_rest_sha256,
            recipient_key_id,
            wrapped_dek,
            grant_row,
        )
        .await
    }

    async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        CegBackend::get_at_rest_grant(self, at_rest_sha256, recipient_key_id).await
    }

    async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        CegBackend::list_at_rest_grant_recipients(self, at_rest_sha256).await
    }

    async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::community_dek_key_grant_dirty(self, community_key_id, minter_key_id, epoch)
            .await
    }

    async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        CegBackend::community_dek_key_grant_watermark(self, community_key_id, minter_key_id, epoch)
            .await
    }

    async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::community_dek_mark_key_grant_emitted(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            watermark,
        )
        .await
    }

    async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        CegBackend::community_dek_list_key_grant_dirty(self, minter_key_id).await
    }

    async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::blob_key_grant_dirty(self, at_rest_sha256).await
    }

    async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        CegBackend::blob_key_grant_watermark(self, at_rest_sha256).await
    }

    async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::blob_mark_key_grant_emitted(self, at_rest_sha256, watermark).await
    }

    async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::blob_list_key_grant_dirty(self, author_key_id).await
    }

    async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::key_grant_pending_put(
            self,
            at_rest_sha256,
            cohort_scope,
            attestation_id,
            signer_key_id,
        )
        .await
    }

    async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        CegBackend::key_grant_pending_list(self, at_rest_sha256, cohort_scope).await
    }

    async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::key_grant_pending_delete(self, at_rest_sha256, cohort_scope, attestation_id)
            .await
    }

    async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        CegBackend::list_at_rest_grants(self, at_rest_sha256).await
    }

    async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::community_dek_current_epoch(self, community_key_id, minter_key_id).await
    }

    async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::community_dek_bump_epoch(self, community_key_id, minter_key_id).await
    }

    async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::community_dek_put_self_retention(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            wrapped_dek,
        )
        .await
    }

    async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        CegBackend::community_dek_get_self_retention(self, community_key_id, minter_key_id, epoch)
            .await
    }

    async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        CegBackend::community_dek_minted_at(self, community_key_id, minter_key_id, epoch).await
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
        CegBackend::community_dek_put_member_grant(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            member_key_id,
            wrap_algorithm,
            wrapped_dek,
        )
        .await
    }

    async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        CegBackend::community_dek_put_member_grants(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            wraps,
        )
        .await
    }

    async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        CegBackend::community_dek_member_grant_recipients(
            self,
            community_key_id,
            minter_key_id,
            epoch,
        )
        .await
    }

    async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        CegBackend::stream_key_state(self, stream_id).await
    }

    async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        CegBackend::stream_dek_list(self, stream_id).await
    }

    async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        CegBackend::stream_dek_insert(self, record).await
    }

    async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::stream_dek_evict_room_chunks(
            self,
            community_key_id,
            minter_key_id,
            max_room_epoch,
            now,
        )
        .await
    }

    async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::stream_dek_close(self, stream_id, epoch).await
    }

    async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        CegBackend::stream_dek_put_grants(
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
        CegBackend::stream_dek_grants(self, stream_id, epoch, sealer_key_id).await
    }

    async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        CegBackend::stream_dek_grants_for_recipient(self, stream_id, epoch, recipient_key_id).await
    }

    async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        CegBackend::stream_dek_key_grant_watermark(self, stream_id, epoch).await
    }

    async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::stream_dek_mark_key_grant_emitted(self, stream_id, epoch, watermark).await
    }

    async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        CegBackend::stream_dek_list_key_grant_dirty(self, owner_key_id).await
    }

    async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        CegBackend::stream_dek_list_for_recipients(self, recipients, cohort_scope, group_key_id)
            .await
    }

    async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        CegBackend::community_dek_member_grants_for_epoch(
            self,
            community_key_id,
            minter_key_id,
            epoch,
        )
        .await
    }

    async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::community_dek_has_member_grant(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            member_key_id,
        )
        .await
    }

    async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        CegBackend::community_dek_member_grant_wrap(
            self,
            community_key_id,
            minter_key_id,
            epoch,
            member_key_id,
        )
        .await
    }

    async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::community_dek_bind_blob_epoch(
            self,
            at_rest_sha256,
            community_key_id,
            minter_key_id,
            epoch,
        )
        .await
    }

    async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        CegBackend::community_dek_key_state(self, community_key_id, minter_key_id, epoch).await
    }

    async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::community_dek_set_key_state(self, community_key_id, minter_key_id, epoch, state)
            .await
    }

    async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::community_dek_epoch_object_count(self, community_key_id, minter_key_id, epoch)
            .await
    }

    async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, crate::federation::BlobError> {
        CegBackend::community_dek_retain_past_epochs(self, community_key_id, minter_key_id).await
    }

    async fn community_dek_communities(&self) -> Result<Vec<String>, crate::federation::BlobError> {
        CegBackend::community_dek_communities(self).await
    }

    async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::community_dek_set_retain_past_epochs(
            self,
            community_key_id,
            minter_key_id,
            retain,
        )
        .await
    }

    async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        CegBackend::community_dek_epochs(self, community_key_id, minter_key_id).await
    }

    async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        CegBackend::community_dek_blob_binding(self, at_rest_sha256).await
    }

    async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        CegBackend::minter_of_blob(self, at_rest_sha256).await
    }

    async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        CegBackend::community_dek_minters_granting(self, community_key_id, epoch, viewer_key_id)
            .await
    }

    async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        CegBackend::community_dek_member_grant_epochs(self, community_key_id, member_key_ids).await
    }

    async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        CegBackend::rebind_stranded_blob_epochs(self, community_key_id, minter_key_id, epoch).await
    }

    async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        CegBackend::list_stranded_blob_epochs(self, community_key_id, epoch).await
    }

    async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::rebind_blob_epoch_minter_cas(
            self,
            at_rest_sha256,
            expected_minter_key_id,
            new_minter_key_id,
        )
        .await
    }

    async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        CegBackend::community_dek_blob_epoch(self, at_rest_sha256).await
    }

    async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::put_scope_blob(
            self,
            record_id,
            symbol_index,
            nonce,
            ciphertext,
            tag,
            group_dek_ref,
        )
        .await
    }

    async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        CegBackend::get_scope_blob(self, record_id, symbol_index).await
    }

    async fn list_scope_blob_symbols(
        &self,
        record_id: [u8; 32],
    ) -> Result<Vec<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        CegBackend::list_scope_blob_symbols(self, record_id).await
    }

    async fn evict_scope_blobs(
        &self,
        max_symbols: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::evict_scope_blobs(self, max_symbols).await
    }

    async fn list_at_rest_blobs_for_recipients(
        &self,
        recipient_key_ids: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::list_at_rest_blobs_for_recipients(
            self,
            recipient_key_ids,
            cohort_scope,
            group_key_id,
        )
        .await
    }

    async fn load_or_init_content_master(&self) -> Result<[u8; 32], crate::federation::BlobError> {
        CegBackend::load_or_init_content_master(self).await
    }

    async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        CegBackend::load_or_init_content_master_row(self).await
    }

    async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        CegBackend::load_or_init_content_kem_identity(self).await
    }

    async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        CegBackend::load_content_kem_private_halves(self).await
    }

    async fn seal_stream_with_scope(
        &self,
        stream_id: &str,
        spec: crate::federation::ManifestRowSpec,
        media_type: Option<&str>,
        cohort_scope: &str,
        floor: crate::federation::StorageFloor,
        binding: Option<crate::federation::EpochBinding>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::seal_stream_with_scope(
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
        CegBackend::manifest_children(self, root_sha256).await
    }

    async fn record_manifest_child(
        &self,
        root_sha256: &[u8; 32],
        index: u64,
        child_sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::record_manifest_child(self, root_sha256, index, child_sha256).await
    }

    async fn abandon_stream_floor(
        &self,
        stream_id: &str,
        owner_key_id: &str,
    ) -> Result<crate::federation::AbandonFloorReport, crate::federation::BlobError> {
        CegBackend::abandon_stream_floor(self, stream_id, owner_key_id).await
    }

    async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        CegBackend::stream_chunks(self, stream_id).await
    }

    async fn stream_chunk_at(
        &self,
        stream_id: &str,
        seq: u64,
    ) -> Result<Option<crate::federation::StreamChunkRef>, crate::federation::BlobError> {
        CegBackend::stream_chunk_at(self, stream_id, seq).await
    }

    async fn dag_chunks_of_manifest(
        &self,
        manifest_sha: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        CegBackend::dag_chunks_of_manifest(self, manifest_sha).await
    }

    async fn list_unlinked_chunk_dags(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::list_unlinked_chunk_dags(self, after, limit).await
    }

    async fn held_blob_claim_window(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
        holder: &str,
    ) -> Result<Vec<([u8; 32], bool)>, crate::federation::BlobError> {
        CegBackend::held_blob_claim_window(self, after, limit, holder).await
    }

    async fn link_dag_chunks_if_exact(
        &self,
        manifest_sha: &[u8; 32],
        stream_id: &str,
        chunks: &[(u64, [u8; 32])],
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::link_dag_chunks_if_exact(self, manifest_sha, stream_id, chunks).await
    }

    async fn dag_link_backfill_cursor(
        &self,
    ) -> Result<Option<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::dag_link_backfill_cursor(self).await
    }

    async fn set_dag_link_backfill_cursor(
        &self,
        after: Option<[u8; 32]>,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::set_dag_link_backfill_cursor(self, after).await
    }

    async fn stream_positions_of_chunk(
        &self,
        chunk_sha: &[u8; 32],
    ) -> Result<Vec<(String, crate::federation::StreamChunkRef)>, crate::federation::BlobError>
    {
        CegBackend::stream_positions_of_chunk(self, chunk_sha).await
    }

    async fn promote_adopted_manifest_to_dag(
        &self,
        sha256: &[u8; 32],
        stream_id: &str,
        expected_chunk_count: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::promote_adopted_manifest_to_dag(self, sha256, stream_id, expected_chunk_count)
            .await
    }

    async fn blob_associations(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<(String, Option<String>)>, crate::federation::BlobError> {
        CegBackend::blob_associations(self, sha256).await
    }

    async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        CegBackend::blob_provenance(self, sha256).await
    }

    async fn blob_first_seen_ms(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<i64>, crate::federation::BlobError> {
        CegBackend::blob_first_seen_ms(self, sha256).await
    }

    async fn blob_head(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobHead>, crate::federation::BlobError> {
        CegBackend::blob_head(self, sha256).await
    }

    async fn seal_stream(&self, stream_id: &str) -> Result<[u8; 32], crate::federation::BlobError> {
        CegBackend::seal_stream(self, stream_id).await
    }

    async fn latest_stream_sth(
        &self,
        stream_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::federation::BlobError>
    {
        CegBackend::latest_stream_sth(self, stream_id).await
    }

    async fn stream_inclusion_proof(
        &self,
        stream_id: &str,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Option<ciris_verify_core::transparency::MerkleProof>, crate::federation::BlobError>
    {
        CegBackend::stream_inclusion_proof(self, stream_id, leaf_index, tree_size).await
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
        CegBackend::stream_consistency_proof(self, stream_id, from_size, to_size).await
    }

    async fn put_delivery_receipt(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::put_delivery_receipt(self, receipt).await
    }

    async fn list_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<Vec<crate::federation::stream_receipt::DeliveryReceipt>, crate::federation::BlobError>
    {
        CegBackend::list_delivery_receipts_for(self, stream_id, limit).await
    }

    async fn list_stored_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<
        Vec<crate::federation::stream_receipt::StoredDeliveryReceipt>,
        crate::federation::BlobError,
    > {
        CegBackend::list_stored_delivery_receipts_for(self, stream_id, limit).await
    }

    async fn get_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobBody>, crate::federation::BlobError> {
        CegBackend::get_blob(self, sha256).await
    }

    async fn get_blob_range(
        &self,
        sha256: &[u8; 32],
        range_start: u64,
        range_end_inclusive: u64,
    ) -> Result<Option<crate::federation::BlobRange>, crate::federation::BlobError> {
        CegBackend::get_blob_range(self, sha256, range_start, range_end_inclusive).await
    }

    async fn has_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        CegBackend::has_blob(self, sha256).await
    }

    async fn evict_actor(
        &self,
        attesting_key_id: &str,
        signer: &crate::signing::LocalSigner,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        CegBackend::evict_actor(self, attesting_key_id, signer, now).await
    }
}

#[async_trait::async_trait]
impl crate::federation::BlackholeRules for CegBackend {
    async fn blackhole_list(
        &self,
    ) -> Result<Vec<crate::federation::BlackholeRecord>, crate::federation::Error> {
        CegBackend::blackhole_list(self).await
    }

    async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::blackhole_upsert(self, identity_hash, until, reason).await
    }

    async fn blackhole_remove(&self, identity_hash: &[u8]) -> Result<(), crate::federation::Error> {
        CegBackend::blackhole_remove(self, identity_hash).await
    }

    async fn blackhole_record_hit(
        &self,
        identity_hash: &[u8],
    ) -> Result<(), crate::federation::Error> {
        CegBackend::blackhole_record_hit(self, identity_hash).await
    }

    async fn blackhole_prune_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::Error> {
        CegBackend::blackhole_prune_expired(self, now).await
    }
}

impl crate::outbound::OutboundQueue for CegBackend {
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
        CegBackend::enqueue_outbound(
            self,
            sender_key_id,
            destination_key_id,
            message_type,
            edge_schema_version,
            envelope_bytes,
            body_sha256,
            body_size_bytes,
            requires_ack,
            ack_timeout_seconds,
            max_attempts,
            ttl_seconds,
            initial_next_attempt_after,
        )
        .await
    }

    async fn claim_pending_outbound(
        &self,
        batch_size: i64,
        claim_duration_seconds: i64,
        claimed_by: &str,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        CegBackend::claim_pending_outbound(self, batch_size, claim_duration_seconds, claimed_by)
            .await
    }

    async fn mark_transport_delivered(
        &self,
        queue_id: &crate::outbound::QueueId,
        transport: &str,
    ) -> Result<(), crate::outbound::Error> {
        CegBackend::mark_transport_delivered(self, queue_id, transport).await
    }

    async fn mark_transport_failed(
        &self,
        queue_id: &crate::outbound::QueueId,
        error_class: &str,
        error_detail: &str,
        transport: &str,
        next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::OutboundFailureOutcome, crate::outbound::Error> {
        CegBackend::mark_transport_failed(
            self,
            queue_id,
            error_class,
            error_detail,
            transport,
            next_attempt_after,
        )
        .await
    }

    async fn mark_replay_resolved(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        CegBackend::mark_replay_resolved(self, queue_id).await
    }

    async fn match_ack_to_outbound(
        &self,
        in_reply_to_sha256: &[u8; 32],
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        CegBackend::match_ack_to_outbound(self, in_reply_to_sha256).await
    }

    async fn mark_ack_received(
        &self,
        queue_id: &crate::outbound::QueueId,
        ack_envelope_bytes: &[u8],
    ) -> Result<(), crate::outbound::Error> {
        CegBackend::mark_ack_received(self, queue_id, ack_envelope_bytes).await
    }

    async fn sweep_ack_timeouts(&self) -> Result<i64, crate::outbound::Error> {
        CegBackend::sweep_ack_timeouts(self).await
    }

    async fn sweep_ttl_expired(&self) -> Result<i64, crate::outbound::Error> {
        CegBackend::sweep_ttl_expired(self).await
    }

    async fn sweep_expired_claims(&self) -> Result<i64, crate::outbound::Error> {
        CegBackend::sweep_expired_claims(self).await
    }

    async fn outbound_status(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        CegBackend::outbound_status(self, queue_id).await
    }

    async fn list_outbound(
        &self,
        filter: crate::outbound::OutboundFilter,
        limit: i64,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        CegBackend::list_outbound(self, filter, limit).await
    }

    async fn outbound_counts(
        &self,
    ) -> Result<
        std::collections::HashMap<crate::outbound::OutboundStatus, u64>,
        crate::outbound::Error,
    > {
        CegBackend::outbound_counts(self).await
    }

    async fn cancel_outbound(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        CegBackend::cancel_outbound(self, queue_id).await
    }

    async fn replay_abandoned(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        CegBackend::replay_abandoned(self, queue_id).await
    }
}

#[async_trait::async_trait]
impl crate::federation::attestation_admit::AttestationStore for CegBackend {
    fn admission_cx(&self) -> crate::federation::attestation_admit::AdmissionCx<'_> {
        CegBackend::admission_cx(self)
    }

    async fn attesting_identity_type(
        &self,
        key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::attesting_identity_type(self, key_id).await
    }

    async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::composer_replay_held(self, attestation_id, original_content_hash).await
    }

    async fn repair_withdraws_depth(
        &self,
        attestation_id: &str,
        depth: usize,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::repair_withdraws_depth(self, attestation_id, depth).await
    }

    async fn store_planned_local_attestation(
        &self,
        planned: crate::federation::attestation_admit::PlannedLocalAttestation,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_local_attestation(self, planned).await
    }

    async fn store_planned_hard_case(
        &self,
        planned: crate::federation::attestation_admit::PlannedHardCase,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_hard_case(self, planned).await
    }

    async fn trace_agent_id_hash(
        &self,
        trace_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::trace_agent_id_hash(self, trace_id).await
    }

    async fn delete_attestation(
        &self,
        attestation_id: &str,
        only_if_hash: Option<&str>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::delete_attestation(self, attestation_id, only_if_hash).await
    }

    async fn set_aside_form_refused(
        &self,
        row: &crate::federation::Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::set_aside_form_refused(self, row, member, value, at).await
    }
}

impl crate::read::ReadEngine for CegBackend {
    async fn list_trace_summaries(
        &self,
        filter: crate::read::TraceFilter,
        cursor: Option<crate::read::TraceCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TraceListPage, crate::read::Error> {
        CegBackend::list_trace_summaries(self, filter, cursor, limit, scope).await
    }

    async fn trace_agents(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<String>, crate::read::Error> {
        CegBackend::trace_agents(self, window, scope).await
    }

    async fn distinct_requesters(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<u64, crate::read::Error> {
        CegBackend::distinct_requesters(self, agent_identity_ref, window).await
    }

    async fn served_traces(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<Vec<crate::read::ServedTrace>, crate::read::Error> {
        CegBackend::served_traces(self, agent_identity_ref, window).await
    }

    async fn get_trace_summary(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceSummary>, crate::read::Error> {
        CegBackend::get_trace_summary(self, trace_id, scope).await
    }

    async fn get_trace_detail(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceDetail>, crate::read::Error> {
        CegBackend::get_trace_detail(self, trace_id, scope).await
    }

    async fn list_tasks(
        &self,
        filter: crate::read::TaskFilter,
        cursor: Option<crate::read::TaskCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TaskListPage, crate::read::Error> {
        CegBackend::list_tasks(self, filter, cursor, limit, scope).await
    }

    async fn list_llm_calls(
        &self,
        filter: crate::read::LlmCallFilter,
        cursor: Option<crate::read::LlmCallCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCallListPage, crate::read::Error> {
        CegBackend::list_llm_calls(self, filter, cursor, limit, scope).await
    }

    async fn aggregate_llm_costs(
        &self,
        filter: crate::read::LlmCallFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCostAggregate, crate::read::Error> {
        CegBackend::aggregate_llm_costs(self, filter, scope).await
    }

    async fn get_repository_statistics(
        &self,
        filter: crate::ceg::RepositoryFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::ceg::RepositoryStatistics, crate::read::Error> {
        CegBackend::get_repository_statistics(self, filter, scope).await
    }

    async fn corpus_shape(
        &self,
        filter: crate::read::CorpusShapeFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::CorpusShape, crate::read::Error> {
        CegBackend::corpus_shape(self, filter, scope).await
    }

    async fn aggregate_scrub_stats(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScrubAggregate, crate::read::Error> {
        CegBackend::aggregate_scrub_stats(self, window, scope).await
    }

    async fn list_federation_keys(
        &self,
        filter: crate::read::FederationKeyFilter,
        cursor: Option<crate::read::FederationKeyCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::FederationKeyListPage, crate::read::Error> {
        CegBackend::list_federation_keys(self, filter, cursor, limit, scope).await
    }

    async fn list_attestations(
        &self,
        filter: crate::read::AttestationFilter,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        CegBackend::list_attestations(self, filter, cursor, limit, scope).await
    }

    async fn list_attestations_for(
        &self,
        target: &str,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        CegBackend::list_attestations_for(self, target, cursor, limit, scope).await
    }

    async fn list_revocations(
        &self,
        filter: crate::read::RevocationFilter,
        cursor: Option<crate::read::RevocationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::RevocationListPage, crate::read::Error> {
        CegBackend::list_revocations(self, filter, cursor, limit, scope).await
    }

    async fn cross_agent_divergence(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        metric: crate::read::DeviationMetric,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::DivergenceRow>, crate::read::Error> {
        CegBackend::cross_agent_divergence(self, deployment_domain, window, metric, scope).await
    }

    async fn temporal_drift(
        &self,
        agent_id_hash: &str,
        baseline: crate::read::TimeWindow,
        comparison: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::TemporalDriftRow>, crate::read::Error> {
        CegBackend::temporal_drift(self, agent_id_hash, baseline, comparison, scope).await
    }

    async fn hash_chain_gaps(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::HashChainGap>, crate::read::Error> {
        CegBackend::hash_chain_gaps(self, agent_id_hash, window, scope).await
    }

    async fn conscience_override_rates(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::OverrideRateRow>, crate::read::Error> {
        CegBackend::conscience_override_rates(self, deployment_domain, window, scope).await
    }

    async fn aggregate_scoring_factors(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        CegBackend::aggregate_scoring_factors(self, agent_id_hash, window, baseline_window, scope)
            .await
    }

    async fn aggregate_scoring_factors_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::ScoringFactorAggregate>, crate::read::Error> {
        CegBackend::aggregate_scoring_factors_batch(
            self,
            agent_id_hashes,
            window,
            baseline_window,
            scope,
        )
        .await
    }

    async fn aggregate_scoring_factors_stream(
        &self,
        agent_id_hashes: Vec<String>,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
        callback: impl FnMut(crate::read::ScoringFactorAggregate) -> bool + Send + 'static,
    ) -> Result<crate::read::StreamSummary, crate::read::Error> {
        CegBackend::aggregate_scoring_factors_stream(
            self,
            agent_id_hashes,
            window,
            baseline_window,
            scope,
            callback,
        )
        .await
    }

    async fn count_traces(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        CegBackend::count_traces(self, filter, scope).await
    }

    async fn count_overrides(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        CegBackend::count_overrides(self, filter, scope).await
    }

    async fn count_identity_changes(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        CegBackend::count_identity_changes(self, filter, scope).await
    }

    async fn aggregate_audit_chain(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AuditChainAggregate, crate::read::Error> {
        CegBackend::aggregate_audit_chain(self, filter, scope).await
    }
}

impl crate::derived::DerivedSchema for CegBackend {
    async fn get_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        CegBackend::get_detection_events(self, filter).await
    }

    async fn put_edge_detection_event(
        &self,
        event: crate::derived::EdgeDetectionEvent,
    ) -> Result<(), crate::derived::Error> {
        CegBackend::put_edge_detection_event(self, event).await
    }

    async fn get_edge_detection_events(
        &self,
        filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        CegBackend::get_edge_detection_events(self, filter).await
    }

    async fn put_calibration_bundle(
        &self,
        bundle: crate::derived::CalibrationBundle,
    ) -> Result<(), crate::derived::Error> {
        CegBackend::put_calibration_bundle(self, bundle).await
    }

    async fn get_current_calibration_bundle(
        &self,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        CegBackend::get_current_calibration_bundle(self).await
    }

    async fn get_calibration_bundle_by_version(
        &self,
        version: i32,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        CegBackend::get_calibration_bundle_by_version(self, version).await
    }
}

#[async_trait::async_trait]
impl crate::federation::group_plane::GroupPlaneStore for CegBackend {
    async fn group_plane_present(&self) -> Result<bool, crate::federation::Error> {
        CegBackend::group_plane_present(self).await
    }

    async fn read_group_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<Option<crate::federation::group_plane::GroupSigned>, crate::federation::Error> {
        CegBackend::read_group_object(self, link).await
    }

    async fn drop_group_projection_row(
        &self,
        link: crate::federation::group_plane::GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::drop_group_projection_row(self, link, attestation_id).await
    }

    async fn read_group_plane(
        &self,
        table: crate::federation::group_plane::GroupPlaneTable,
    ) -> Result<crate::federation::group_plane::GroupPlaneRead, crate::federation::Error> {
        CegBackend::read_group_plane(self, table).await
    }
}

#[async_trait::async_trait]
impl crate::federation::sweep_plan::SweepStore for CegBackend {
    async fn read_expired_attestation_ids(
        &self,
        selection: crate::federation::sweep_plan::ExpiredSelection,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::read_expired_attestation_ids(self, selection).await
    }

    async fn evict_known_wire_hashes_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<(u64, u64), crate::federation::Error> {
        CegBackend::evict_known_wire_hashes_before(self, cutoff).await
    }
}

#[async_trait::async_trait]
impl crate::federation::sweep_plan::RoomEvictionStore for CegBackend {
    async fn evict_selected_room_epochs(
        &self,
        eviction: crate::federation::sweep_plan::RoomChunkEviction,
    ) -> Result<u64, crate::federation::BlobError> {
        CegBackend::evict_selected_room_epochs(self, eviction).await
    }
}

#[async_trait::async_trait]
impl crate::store::backend_plan::BackendStore for CegBackend {
    async fn store_planned_fountain_content(
        &self,
        planned: crate::store::backend_plan::PlannedFountainContent<'_>,
    ) -> Result<(), crate::store::Error> {
        CegBackend::store_planned_fountain_content(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::read_plan::ReadPlanStore for CegBackend {
    async fn read_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<
        Vec<crate::federation::read_plan::StoredKeyRegistrationHistory>,
        crate::federation::Error,
    > {
        CegBackend::read_key_registration_history(self, key_id).await
    }

    async fn read_renditions(
        &self,
        original_sha256: [u8; 32],
    ) -> Result<Vec<crate::federation::renditions::Rendition>, crate::federation::Error> {
        CegBackend::read_renditions(self, original_sha256).await
    }
}

#[async_trait::async_trait]
impl crate::federation::directory_admit::DirectoryStore for CegBackend {
    async fn store_planned_peer_record(
        &self,
        planned: crate::federation::directory_admit::PlannedPeerRecord,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_peer_record(self, planned).await
    }

    async fn store_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_known_wire_hash(self, kind, content_hash, advertised_by, now).await
    }

    async fn store_purge_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        CegBackend::store_purge_execution(self, execution, tombstones).await
    }
}

#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobFloorStore for CegBackend {
    fn tombstone_plane_present(&self) -> bool {
        CegBackend::tombstone_plane_present(self)
    }

    #[cfg(test)]
    async fn pause_after_tombstone_precheck(&self) {
        CegBackend::pause_after_tombstone_precheck(self).await
    }

    async fn store_planned_chunk_batch(
        &self,
        batch: crate::federation::blob_admit::PlannedChunkBatch,
    ) -> Result<
        Vec<(usize, crate::federation::blob_admit::ItemAppended)>,
        crate::federation::BlobError,
    > {
        CegBackend::store_planned_chunk_batch(self, batch).await
    }

    async fn read_stream_chunk_hashes(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::read_stream_chunk_hashes(self, stream_id).await
    }

    async fn stream_manifests(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        CegBackend::stream_manifests(self, stream_id).await
    }

    async fn streams_of_manifest(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        CegBackend::streams_of_manifest(self, sha256).await
    }

    async fn stream_producer(
        &self,
        stream_id: &str,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        CegBackend::stream_producer(self, stream_id).await
    }

    async fn store_stream_sth(
        &self,
        sth: crate::federation::blob_admit::PlannedSth<'_>,
    ) -> Result<Option<Vec<u8>>, crate::federation::BlobError> {
        CegBackend::store_stream_sth(self, sth).await
    }

    async fn store_delivery_receipt(
        &self,
        planned: crate::federation::blob_admit::PlannedReceipt<'_>,
    ) -> Result<crate::federation::blob_admit::ReceiptWrite, crate::federation::BlobError> {
        CegBackend::store_delivery_receipt(self, planned).await
    }

    async fn store_stream_dek(
        &self,
        record: &crate::federation::StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        CegBackend::store_stream_dek(self, record, epoch_i64).await
    }

    async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        CegBackend::store_stream_dek_grants(
            self,
            stream_id,
            epoch,
            sealer_key_id,
            cohort_scope,
            wraps,
        )
        .await
    }
}

#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobWriteStore for CegBackend {
    fn blob_admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        CegBackend::blob_admission_gate(self)
    }

    async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::delete_blob_unless_claimed(self, sha256).await
    }

    async fn store_planned_blob(
        &self,
        planned: crate::federation::blob_admit::PlannedBlob,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::store_planned_blob(self, planned).await
    }

    async fn store_planned_announcement(
        &self,
        planned: crate::federation::blob_admit::PlannedAnnouncement,
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::store_planned_announcement(self, planned).await
    }

    async fn store_planned_dag(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::store_planned_dag(self, planned).await
    }

    async fn store_planned_dag_over_held(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::store_planned_dag_over_held(self, planned).await
    }

    async fn store_planned_seal(
        &self,
        planned: crate::federation::blob_admit::PlannedSeal,
    ) -> Result<crate::federation::blob_admit::SealWrite, crate::federation::BlobError> {
        CegBackend::store_planned_seal(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::transport_admit::TransportStore for CegBackend {
    async fn store_planned_destination(
        &self,
        planned: crate::federation::transport_admit::PlannedDestination<'_>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_destination(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::occurrence_admit::OccurrenceStore for CegBackend {
    async fn store_planned_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<crate::federation::occurrence_admit::OccurrenceWrite, crate::federation::Error>
    {
        CegBackend::store_planned_occurrence(self, planned).await
    }

    async fn store_planned_local_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_local_occurrence(self, planned).await
    }

    async fn store_edition2_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_edition2_occurrence(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::group_supersede_admit::GroupSupersedeStore for CegBackend {}

#[async_trait::async_trait]
impl crate::federation::family_admit::FamilyStore for CegBackend {
    async fn store_planned_family(
        &self,
        row: crate::federation::types::Family,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_family(self, row).await
    }

    async fn store_family_signature(
        &self,
        planned: crate::federation::family_admit::PlannedFamilySignature,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_family_signature(self, planned).await
    }

    async fn store_planned_family_revocation(
        &self,
        revocation: &crate::federation::SignedFamilyMembershipRevocation,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_planned_family_revocation(self, revocation).await
    }

    async fn store_planned_family_widening(
        &self,
        widening: &crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_family_widening(self, widening).await
    }
}

#[async_trait::async_trait]
impl crate::federation::evidence_admit::EvidenceStore for CegBackend {
    async fn store_planned_touch_claim(
        &self,
        planned: crate::federation::evidence_admit::PlannedTouchClaim<'_>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_planned_touch_claim(self, planned).await
    }

    async fn store_planned_touch_claim_local(
        &self,
        planned: crate::federation::evidence_admit::PlannedLocalTouch<'_>,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_planned_touch_claim_local(self, planned).await
    }

    async fn store_planned_witness(
        &self,
        planned: crate::federation::evidence_admit::PlannedWitness,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_witness(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::consent_admit::ConsentStore for CegBackend {
    async fn trust_granter(&self, key: &str) -> Result<Option<String>, crate::federation::Error> {
        CegBackend::trust_granter(self, key).await
    }

    async fn store_trust_revocation(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_trust_revocation(self, key, at).await
    }

    async fn store_planned_trust_grant(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        CegBackend::store_planned_trust_grant(self, row).await
    }

    async fn read_consent_peer_rows(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<Vec<crate::federation::consent_admit::ConsentPeerRow>, crate::federation::Error>
    {
        CegBackend::read_consent_peer_rows(self, read).await
    }

    async fn read_live_consent_grant_candidates(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        CegBackend::read_live_consent_grant_candidates(self, read).await
    }

    async fn read_consent_revocation_candidates(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        CegBackend::read_consent_revocation_candidates(self, since).await
    }
}

#[async_trait::async_trait]
impl crate::federation::key_plane::KeyPlaneStore for CegBackend {
    async fn read_key_plane_wire_hashes(
        &self,
        read: crate::federation::key_plane::KeyPlaneHoldingsRead,
    ) -> Result<Vec<String>, crate::federation::Error> {
        CegBackend::read_key_plane_wire_hashes(self, read).await
    }
}

#[async_trait::async_trait]
impl crate::federation::community_admit::CommunityStore for CegBackend {
    async fn store_planned_community(
        &self,
        planned: crate::federation::community_admit::CommunityInsert,
    ) -> Result<crate::federation::community_admit::StoredCommunity, crate::federation::Error> {
        CegBackend::store_planned_community(self, planned).await
    }

    async fn store_planned_community_revocation(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityRevocation,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_community_revocation(self, planned).await
    }

    async fn store_planned_community_widening(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityWidening,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::store_planned_community_widening(self, planned).await
    }
}

#[async_trait::async_trait]
impl crate::federation::steward_purge::BytesEvictor for CegBackend {}

#[async_trait::async_trait]
impl crate::federation::blobs::ManifestBlobs for CegBackend {
    async fn manifest_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        CegBackend::manifest_blob(self, sha256).await
    }
}

#[async_trait::async_trait]
impl crate::ask::tree_cache::TreeCacheStore for CegBackend {
    async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::tree_cache_note(self, sha256, row_hex, own, size_bytes, minute).await
    }

    async fn tree_cache_touch(
        &self,
        sha256: &[u8; 32],
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::tree_cache_touch(self, sha256, minute).await
    }

    async fn tree_cache_entries(
        &self,
    ) -> Result<Vec<crate::ask::tree_cache::CacheEntry>, crate::federation::BlobError> {
        CegBackend::tree_cache_entries(self).await
    }

    async fn tree_cache_forget(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        CegBackend::tree_cache_forget(self, sha256).await
    }

    async fn tree_cache_delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        CegBackend::tree_cache_delete_blob(self, sha256).await
    }
}

#[async_trait::async_trait]
impl crate::ask::removal_ack::RemovalAckStore for CegBackend {
    async fn removal_ack_put(
        &self,
        request: &crate::federation::edition2::names::RowId,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        CegBackend::removal_ack_put(self, request, at_ms).await
    }

    async fn removal_acks_among(
        &self,
        requests: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        CegBackend::removal_acks_among(self, requests).await
    }
}

impl crate::maintenance::MaintenanceService for CegBackend {
    async fn vacuum_substrate(
        &self,
    ) -> Result<crate::maintenance::VacuumReport, crate::maintenance::Error> {
        CegBackend::vacuum_substrate(self).await
    }

    async fn archive_expired(
        &self,
        window: crate::maintenance::ArchiveWindow,
    ) -> Result<crate::maintenance::ArchiveReport, crate::maintenance::Error> {
        CegBackend::archive_expired(self, window).await
    }

    async fn prune_audit_chain(
        &self,
        tenant: &str,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::maintenance::PruneReport, crate::maintenance::Error> {
        CegBackend::prune_audit_chain(self, tenant, before).await
    }

    async fn maintain(
        &self,
    ) -> Result<crate::maintenance::MaintenanceReport, crate::maintenance::Error> {
        CegBackend::maintain(self).await
    }

    async fn set_retention(
        &self,
        table_name: String,
        policy: crate::maintenance::RetentionPolicy,
    ) -> Result<(), crate::maintenance::Error> {
        CegBackend::set_retention(self, table_name, policy).await
    }

    async fn get_retention(
        &self,
        table_name: &str,
    ) -> Result<Option<crate::maintenance::RetentionPolicy>, crate::maintenance::Error> {
        CegBackend::get_retention(self, table_name).await
    }

    async fn list_retention(
        &self,
    ) -> Result<Vec<crate::maintenance::RetentionPolicyRow>, crate::maintenance::Error> {
        CegBackend::list_retention(self).await
    }

    async fn run_retention(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<crate::maintenance::RetentionReport>, crate::maintenance::Error> {
        CegBackend::run_retention(self, now).await
    }
}

#[cfg(feature = "cirisaudit")]
impl crate::audit::AuditService for CegBackend {
    async fn record_entry(
        &self,
        entry: crate::audit::AuditEntry,
    ) -> Result<(), crate::audit::Error> {
        CegBackend::record_entry(self, entry).await
    }

    async fn list_entries(
        &self,
        filter: crate::audit::AuditFilter,
        cursor: Option<crate::audit::types::AuditCursor>,
        limit: i64,
    ) -> Result<crate::audit::AuditListPage, crate::audit::Error> {
        CegBackend::list_entries(self, filter, cursor, limit).await
    }

    async fn verify_chain(
        &self,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> Result<crate::audit::ChainVerification, crate::audit::Error> {
        CegBackend::verify_chain(self, tenant_id, from_sequence, to_sequence).await
    }

    async fn try_claim_event(
        &self,
        content_hash: [u8; 32],
        entry: crate::audit::AuditEntry,
        accessor: String,
    ) -> Result<crate::ClaimResult<crate::audit::AuditEventRef>, crate::audit::Error> {
        CegBackend::try_claim_event(self, content_hash, entry, accessor).await
    }

    async fn query_by_correlation_id(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        filter: crate::audit::CorrelationQuery,
    ) -> Result<Vec<crate::audit::AuditEntry>, crate::audit::Error> {
        CegBackend::query_by_correlation_id(self, tenant_id, correlation_id, filter).await
    }

    async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<crate::audit::service::ChainPosition, crate::audit::Error> {
        CegBackend::next_chain_position(self, tenant_id).await
    }

    async fn current_sth(
        &self,
        tenant_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::audit::Error> {
        CegBackend::current_sth(self, tenant_id).await
    }
}
