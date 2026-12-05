//! [`TimeWindow`] — the `(since, until)` pair used by every windowed
//! read primitive (sections E / F / G / H).
//!
//! Moved from `src/read/types.rs` in v4.0 (FSD §3.3). No behaviour
//! change — the v3.x `crate::read::TimeWindow` path stays valid through
//! the `crate::read` façade shim.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Half-open time window `[since, until)`.
///
/// All windowed primitives take a [`TimeWindow`] rather than separate
/// `since`/`until` parameters to make "filter by time" a single typed
/// argument. AV-4 caveat: window-filter inputs are caller-provided
/// wall-clock; the time-bound assertion is best-effort, not
/// authenticated. Documented on every windowed primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    /// Inclusive lower bound.
    pub since: DateTime<Utc>,
    /// Exclusive upper bound.
    pub until: DateTime<Utc>,
}

impl TimeWindow {
    /// Construct + validate. Returns
    /// [`crate::ceg::Error::InvalidArgument`] if `since >= until`.
    pub fn new(since: DateTime<Utc>, until: DateTime<Utc>) -> Result<Self, crate::ceg::Error> {
        if since >= until {
            return Err(crate::ceg::Error::InvalidArgument(format!(
                "TimeWindow: since ({since}) must be < until ({until})"
            )));
        }
        Ok(TimeWindow { since, until })
    }

    /// Window duration.
    pub fn duration(&self) -> chrono::Duration {
        self.until - self.since
    }
}

/// v62.0.5 (CIRISServer#931, RATCHET crc-v1e §5 rule 7) — a window on a
/// trace's SIGNED completion instant: `from < completed_at <= to`, where
/// `completed_at` is what [`crate::read::TraceSummary::completed_at`]
/// reports (the latest component timestamp). Open below, closed above, so
/// consecutive windows partition the traces. No node clock enters
/// membership: two nodes holding the same rows answer the same set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedWindow {
    /// Exclusive lower bound.
    pub from: DateTime<Utc>,
    /// Inclusive upper bound.
    pub to: DateTime<Utc>,
}

impl CompletedWindow {
    /// Construct + validate. Returns
    /// [`crate::ceg::Error::InvalidArgument`] if `from >= to`.
    pub fn new(from: DateTime<Utc>, to: DateTime<Utc>) -> Result<Self, crate::ceg::Error> {
        if from >= to {
            return Err(crate::ceg::Error::InvalidArgument(format!(
                "CompletedWindow: from ({from}) must be < to ({to})"
            )));
        }
        Ok(CompletedWindow { from, to })
    }
}

/// v62.0.5 -- one trace the people count reads: its id and its completion
/// instant (the latest component timestamp). See
/// [`crate::read::ReadEngine::served_traces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedTrace {
    /// The trace's id.
    pub trace_id: String,
    /// Its completion instant.
    pub completed: DateTime<Utc>,
}
