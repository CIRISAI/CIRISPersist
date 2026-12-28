//! Statements in and out, the `edition2_*` reads, heads, the generation.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn stream_named_digests(
        &self,
        stream_id: &str,
    ) -> Result<Option<([u8; 32], Vec<[u8; 32]>)>, crate::federation::Error> {
        not_yet("stream_named_digests")
    }

    pub(crate) async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        not_yet("edition2_statements_about")
    }

    pub(crate) async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_authored_in_family")
    }

    pub(crate) async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_of_key")
    }

    pub(crate) async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_open_of_key")
    }

    pub(crate) async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_addressed_to")
    }

    pub(crate) async fn edition2_changed_since(
        &self,
        from: &crate::federation::edition2::store::Generation,
    ) -> Result<crate::federation::edition2::store::Changed, crate::federation::Error> {
        not_yet("edition2_changed_since")
    }

    pub(crate) async fn edition2_generation(
        &self,
    ) -> Result<Option<crate::federation::edition2::store::Generation>, crate::federation::Error>
    {
        not_yet("edition2_generation")
    }

    pub(crate) async fn edition2_rows_of_family(
        &self,
        family: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_of_family")
    }

    pub(crate) async fn edition2_subs_of_family(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("edition2_subs_of_family")
    }

    pub(crate) async fn edition2_rows_at_address(
        &self,
        family: &str,
        address: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_at_address")
    }

    pub(crate) async fn edition2_row_heads(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeMap<
            crate::federation::edition2::names::RowId,
            crate::federation::edition2::index_reads::RowHead,
        >,
        crate::federation::Error,
    > {
        not_yet("edition2_row_heads")
    }

    pub(crate) async fn edition2_rows_where(
        &self,
        selector: &crate::federation::edition2::index_reads::RowSelector,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_where")
    }

    pub(crate) async fn edition2_objects(
        &self,
        typ: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        not_yet("edition2_objects")
    }

    pub(crate) async fn put_edition2_object(
        &self,
        object: &crate::federation::edition2::store::HeldObject,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("put_edition2_object")
    }

    pub(crate) async fn edition2_rows_naming(
        &self,
        named: &crate::federation::edition2::names::RowId,
        role: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("edition2_rows_naming")
    }

    pub(crate) async fn edition2_voices(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        not_yet("edition2_voices")
    }

    pub(crate) async fn blob_received_under(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("blob_received_under")
    }

    pub(crate) async fn voice_proofs(
        &self,
        rules: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        not_yet("voice_proofs")
    }

    pub(crate) async fn note_voice_proofs(
        &self,
        statement_ids: &[[u8; 32]],
        rules: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_voice_proofs")
    }

    pub(crate) async fn trace_id_of_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("trace_id_of_blob")
    }

    pub(crate) async fn note_blob_received(
        &self,
        sha256: &[u8; 32],
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_blob_received")
    }

    pub(crate) async fn root_edges_carried(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        not_yet("root_edges_carried")
    }

    pub(crate) async fn edition2_first_held_each(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
        not_yet("edition2_first_held_each")
    }

    pub(crate) async fn edition2_first_held_us(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<i64>, crate::federation::Error> {
        not_yet("edition2_first_held_us")
    }

    pub(crate) async fn put_edition2_statement(
        &self,
        row: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        // FOR THE PART "ROWS", which takes this over. Missing beside SQLite's `put_row_sqlite`: the bound on
        // `asserted_at`, the position in the order of admission, a later copy's receipts (they change the bytes
        // of a held statement, and the store has no way to do that), and the names (the rule reads nothing yet).
        let bytes = crate::federation::edition2::receipts::held_bytes(&row.bytes);
        let (statement, row) = (row.statement_id, row.row_id.0);
        self.store("put_edition2_statement", move |store| {
            let first_held = crate::host::clock::now().timestamp_millis();
            let put = ceg_store::types::Put {
                statement,
                row,
                first_held: u64::try_from(first_held).unwrap_or_default(),
                bytes: &bytes,
            };
            // two calls at the same time can both answer "new": the store's `put` does not say which was
            let new = store.held(&statement)?.is_none_or(|held| held.erased);
            store.put(&[put])?;
            Ok(new)
        })
        .await
    }

    pub(crate) async fn put_edition2_genesis(
        &self,
        write: &crate::federation::edition2::genesis::GenesisWrite,
    ) -> Result<Vec<bool>, crate::federation::Error> {
        not_yet("put_edition2_genesis")
    }

    pub(crate) async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, crate::federation::Error>
    {
        not_yet("edition2_statements_since")
    }

    pub(crate) async fn edition2_statement(
        &self,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        let id = *statement_id;
        self.store("edition2_statement", move |store| {
            match store.statement(&id)?.map(|v| v.text) {
                Some(ceg_store::store::Text::Whole(bytes)) => Ok(Some(bytes)),
                // damaged is missing to the caller, who may put it again
                Some(ceg_store::store::Text::Erased | ceg_store::store::Text::Damaged) | None => {
                    Ok(None)
                }
            }
        })
        .await
    }

    pub(crate) async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("edition2_statement_ids_since")
    }
}
