//! v63.1.0 -- **the removal requests this node's person answered**
//! (`local_removal_acks`, V314). Local to the node: never a row of the
//! federation, never replicated. A removal request against one of this
//! device's keys silences the device's automatic signing until its person
//! acts ([`crate::Engine::may_sign_by_itself`]); the answer is kept here so a
//! restart does not forget it.

use crate::federation::edition2::names::RowId;
use crate::federation::Error;
use std::collections::BTreeSet;

/// The store of the acknowledgements.
#[async_trait::async_trait]
pub(crate) trait RemovalAckStore: Send + Sync {
    /// Record that the person answered `request` (idempotent: the first
    /// instant stays).
    async fn removal_ack_put(&self, request: &RowId, at_ms: i64) -> Result<(), Error>;
    /// The requests among `requests` that were answered.
    async fn removal_acks_among(&self, requests: &[RowId]) -> Result<BTreeSet<RowId>, Error>;
}

#[cfg(feature = "sqlite")]
#[async_trait::async_trait]
impl RemovalAckStore for crate::store::sqlite::SqliteBackend {
    async fn removal_ack_put(&self, request: &RowId, at_ms: i64) -> Result<(), Error> {
        let id = request.0.to_vec();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO local_removal_acks (request_id, acked_at_ms) VALUES (?1, ?2) \
                 ON CONFLICT(request_id) DO NOTHING",
                rusqlite::params![id, at_ms],
            )
            .map(|_| ())
        })
        .await
        .map_err(|e| Error::Backend(format!("removal_ack_put: {e}")))
    }

    async fn removal_acks_among(&self, requests: &[RowId]) -> Result<BTreeSet<RowId>, Error> {
        let wanted: Vec<RowId> = requests.to_vec();
        self.read(move |conn| -> Result<BTreeSet<RowId>, rusqlite::Error> {
            let mut stmt =
                conn.prepare("SELECT 1 FROM local_removal_acks WHERE request_id = ?1")?;
            let mut out = BTreeSet::new();
            for r in &wanted {
                if stmt.exists(rusqlite::params![r.0.to_vec()])? {
                    out.insert(*r);
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| Error::Backend(format!("removal_acks_among: {e}")))
    }
}

#[cfg(feature = "postgres")]
#[async_trait::async_trait]
impl RemovalAckStore for crate::store::postgres::PostgresBackend {
    async fn removal_ack_put(&self, request: &RowId, at_ms: i64) -> Result<(), Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| Error::Backend(format!("pool get: {e}")))?;
        let id = request.0.to_vec();
        client
            .execute(
                "INSERT INTO cirislens.local_removal_acks (request_id, acked_at_ms) \
                 VALUES ($1, $2) ON CONFLICT (request_id) DO NOTHING",
                &[&id, &at_ms],
            )
            .await
            .map(|_| ())
            .map_err(|e| Error::Backend(format!("removal_ack_put: {e}")))
    }

    async fn removal_acks_among(&self, requests: &[RowId]) -> Result<BTreeSet<RowId>, Error> {
        let client = self
            .get_client()
            .await
            .map_err(|e| Error::Backend(format!("pool get: {e}")))?;
        let mut out = BTreeSet::new();
        for r in requests {
            let id = r.0.to_vec();
            let found = client
                .query_opt(
                    "SELECT 1 FROM cirislens.local_removal_acks WHERE request_id = $1",
                    &[&id],
                )
                .await
                .map_err(|e| Error::Backend(format!("removal_acks_among: {e}")))?;
            if found.is_some() {
                out.insert(*r);
            }
        }
        Ok(out)
    }
}
