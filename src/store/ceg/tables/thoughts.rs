//! An agent's thoughts ([`ThoughtService`]).

use crate::store::ceg::{not_yet, CegBackend};
use crate::thoughts::types::{
    Thought, ThoughtCursor, ThoughtFilter, ThoughtListPage, ThoughtStatus,
};
use crate::thoughts::Error;
use crate::thoughts::ThoughtService;

impl ThoughtService for CegBackend {
    async fn upsert_thought(&self, thought: Thought) -> Result<(), Error> {
        let _ = thought;
        not_yet("upsert_thought")
    }

    async fn get_thought(&self, thought_id: &str) -> Result<Option<Thought>, Error> {
        let _ = thought_id;
        not_yet("get_thought")
    }

    async fn list_thoughts(
        &self,
        filter: ThoughtFilter,
        cursor: Option<ThoughtCursor>,
        limit: i64,
    ) -> Result<ThoughtListPage, Error> {
        let _ = (filter, cursor, limit);
        not_yet("list_thoughts")
    }

    async fn update_thought_status(
        &self,
        thought_id: &str,
        new_status: ThoughtStatus,
        final_action: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        let _ = (thought_id, new_status, final_action);
        not_yet("update_thought_status")
    }

    async fn get_descendants(&self, thought_id: &str) -> Result<Vec<Thought>, Error> {
        let _ = thought_id;
        not_yet("get_descendants")
    }

    async fn delete_thought(&self, thought_id: &str) -> Result<bool, Error> {
        let _ = thought_id;
        not_yet("delete_thought")
    }
}
