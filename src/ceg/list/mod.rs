//! Listing (cursor-paged) read primitives.
//!
//! v4.0 (FSD §3.3) topic home for the v3.x `read::{trace,task,llm,
//! federation}` list-shaped types. Aggregate-shaped siblings live under
//! [`crate::ceg::aggregates`].

/// v62.0.5 (CIRISServer#931) — `TraceSummary::agent_identity_ref`.
pub(crate) mod agent_identity;

/// v46.4.0 (CIRISPersist#891) — the drive query's witnesses.
#[cfg(any(test, feature = "test-anchor"))]
pub mod drive_query_invariants;
pub mod federation;
pub mod llm;
pub mod tasks;
/// v47.1.0 (CIRISPersist#844) — I148: a trace's admission instant, per trace
/// and as a pushed-down window.
#[cfg(any(test, feature = "test-anchor"))]
pub mod trace_admission_invariants;
/// v62.0.5 (CIRISServer#931) — `agent_identity_ref`, both backends.
#[cfg(test)]
mod trace_agent_identity;
/// v62.0.5 (RATCHET crc-v1e §7) — the identity-ref filter and `trace_agents`,
/// both backends.
#[cfg(test)]
mod trace_agent_reads;
/// v62.0.5 (CIRISServer#931) — the completed-at window, both backends.
#[cfg(test)]
mod trace_completed_window;
/// v62.0.5 (CIRISServer#931) — the people count, both backends.
#[cfg(test)]
mod trace_people_count;
/// v62.0.5 — trace schema version 4's summary rows, both backends.
#[cfg(test)]
mod trace_schema_v4_summary;
pub mod traces;
