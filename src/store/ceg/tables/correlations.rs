//! What an agent's services did, one record for each call ([`CorrelationService`]).

use crate::correlations::types::{
    Correlation, CorrelationCursor, CorrelationFilter, CorrelationListPage, CorrelationStatus,
};
use crate::correlations::CorrelationService;
use crate::correlations::Error;
use crate::store::ceg::{not_yet, CegBackend};

impl CorrelationService for CegBackend {
    async fn record_correlation(&self, correlation: Correlation) -> Result<(), Error> {
        let _ = correlation;
        not_yet("record_correlation")
    }

    async fn get_correlation(&self, correlation_id: &str) -> Result<Option<Correlation>, Error> {
        let _ = correlation_id;
        not_yet("get_correlation")
    }

    async fn update_correlation_status(
        &self,
        correlation_id: &str,
        new_status: CorrelationStatus,
        response_data: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        let _ = (correlation_id, new_status, response_data);
        not_yet("update_correlation_status")
    }

    async fn delete_correlations(&self, correlation_ids: &[String]) -> Result<u64, Error> {
        let _ = correlation_ids;
        not_yet("delete_correlations")
    }

    async fn query_correlations(
        &self,
        filter: CorrelationFilter,
        cursor: Option<CorrelationCursor>,
        limit: i64,
    ) -> Result<CorrelationListPage, Error> {
        let _ = (filter, cursor, limit);
        not_yet("query_correlations")
    }
}
