//! What a node notes beside the statements about an agent's records (`ask::agent_record_notes`): which versions it
//! holds, how far it has read, what the graph shows. SQLite has tables of their own for it. **It has no place on this
//! backend yet**, so every function answers "not yet".
//!
//! `shell.py` does not write this trait, because it has a constant beside its functions. A new function is added here by
//! hand.
use super::{not_yet, CegBackend};
use crate::ask::agent_record_notes::{AgentRecordNotes, Heard, NameKey, Note, View, Writer};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::Error;

#[async_trait::async_trait]
impl AgentRecordNotes for CegBackend {
    /// Writes are one after the other, under the one writer's lock.
    const LATE_US: i64 = 0;

    async fn agent_record_note(&self, _: &str, _: &Note) -> Result<(), Error> {
        not_yet("agent_record_note")
    }

    async fn agent_record_noted(&self, _: &RowId) -> Result<Option<Note>, Error> {
        not_yet("agent_record_noted")
    }

    async fn agent_record_versions(&self, _: &str, _: &NameKey) -> Result<Vec<Note>, Error> {
        not_yet("agent_record_versions")
    }

    async fn agent_records_noted(&self, _: &str) -> Result<Vec<Note>, Error> {
        not_yet("agent_records_noted")
    }

    async fn agent_record_gone(&self, _: &RowId, _: Option<&[u8; 32]>) -> Result<(), Error> {
        not_yet("agent_record_gone")
    }

    async fn agent_record_writers(&self, _: &str) -> Result<Vec<Writer>, Error> {
        not_yet("agent_record_writers")
    }

    async fn agent_records_to_grant(
        &self,
        _: &str,
        _: &Writer,
        _: &[u8; 32],
        _: u32,
    ) -> Result<Vec<Note>, Error> {
        not_yet("agent_records_to_grant")
    }

    async fn agent_record_granted(&self, _: &RowId, _: &[u8; 32]) -> Result<(), Error> {
        not_yet("agent_record_granted")
    }

    async fn agent_record_view(&self, _: &str, _: &NameKey) -> Result<Option<View>, Error> {
        not_yet("agent_record_view")
    }

    async fn set_agent_record_view(
        &self,
        _: &str,
        _: &NameKey,
        _: Option<&View>,
    ) -> Result<(), Error> {
        not_yet("set_agent_record_view")
    }

    async fn agent_records_forgotten_beside(&self, _: &str) -> Result<Vec<NameKey>, Error> {
        not_yet("agent_records_forgotten_beside")
    }

    async fn agent_record_origin(&self, _: &str) -> Result<Option<Heard>, Error> {
        not_yet("agent_record_origin")
    }

    async fn set_agent_record_origin(&self, _: &str, _: &Heard) -> Result<(), Error> {
        not_yet("set_agent_record_origin")
    }

    async fn agent_record_feed(&self, _: &str) -> Result<Option<StatementCursor>, Error> {
        not_yet("agent_record_feed")
    }

    async fn set_agent_record_feed(&self, _: &str, _: &StatementCursor) -> Result<(), Error> {
        not_yet("set_agent_record_feed")
    }

    async fn agent_record_readers(&self) -> Result<Vec<String>, Error> {
        not_yet("agent_record_readers")
    }
}
