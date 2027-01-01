//! Reports of deferrals ([`DeferralReportService`]).

use crate::deferral_reports::types::{DeferralFilter, DeferralReport};
use crate::deferral_reports::DeferralReportService;
use crate::deferral_reports::Error;
use crate::store::ceg::{not_yet, CegBackend};
use crate::ClaimResult;
use chrono::{DateTime, Utc};

impl DeferralReportService for CegBackend {
    async fn record_deferral(
        &self,
        report: DeferralReport,
    ) -> Result<ClaimResult<DeferralReport>, Error> {
        let _ = report;
        not_yet("record_deferral")
    }

    async fn get_deferral(&self, message_id: &str) -> Result<Option<DeferralReport>, Error> {
        let _ = message_id;
        not_yet("get_deferral")
    }

    async fn list_active_deferrals(
        &self,
        filter: DeferralFilter,
        limit: i64,
    ) -> Result<Vec<DeferralReport>, Error> {
        let _ = (filter, limit);
        not_yet("list_active_deferrals")
    }

    async fn resolve_deferral(
        &self,
        message_id: &str,
        resolved_at: DateTime<Utc>,
        resolution_notes: Option<String>,
    ) -> Result<bool, Error> {
        let _ = (message_id, resolved_at, resolution_notes);
        not_yet("resolve_deferral")
    }
}
