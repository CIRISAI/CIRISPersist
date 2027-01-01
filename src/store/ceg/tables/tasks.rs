//! An agent's tasks ([`TaskService`]).

use crate::store::ceg::{not_yet, CegBackend};
use crate::tasks::types::{
    Task, TaskCursor, TaskFilter, TaskListPage, TaskStatus, TaskUpsertOutcome,
};
use crate::tasks::Error;
use crate::tasks::TaskService;
use crate::ClaimResult;

impl TaskService for CegBackend {
    async fn upsert_task(&self, task: Task) -> Result<TaskUpsertOutcome, Error> {
        let _ = task;
        not_yet("upsert_task")
    }

    async fn get_task(&self, task_id: &str) -> Result<Option<Task>, Error> {
        let _ = task_id;
        not_yet("get_task")
    }

    async fn list_tasks(
        &self,
        filter: TaskFilter,
        cursor: Option<TaskCursor>,
        limit: i64,
    ) -> Result<TaskListPage, Error> {
        let _ = (filter, cursor, limit);
        not_yet("list_tasks")
    }

    async fn update_task_status(
        &self,
        task_id: &str,
        new_status: TaskStatus,
        outcome: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        let _ = (task_id, new_status, outcome);
        not_yet("update_task_status")
    }

    async fn try_claim_shared_task(&self, task: Task) -> Result<ClaimResult<Task>, Error> {
        let _ = task;
        not_yet("try_claim_shared_task")
    }

    async fn delete_task(&self, task_id: &str) -> Result<bool, Error> {
        let _ = task_id;
        not_yet("delete_task")
    }
}
