//! Tickets ([`TicketService`]).

use crate::store::ceg::{not_yet, CegBackend};
use crate::tickets::types::{Ticket, TicketCursor, TicketFilter, TicketListPage, TicketStatus};
use crate::tickets::Error;
use crate::tickets::TicketService;
use chrono::{DateTime, Utc};

impl TicketService for CegBackend {
    async fn upsert_ticket(&self, ticket: Ticket) -> Result<(), Error> {
        let _ = ticket;
        not_yet("upsert_ticket")
    }

    async fn get_ticket(&self, ticket_id: &str) -> Result<Option<Ticket>, Error> {
        let _ = ticket_id;
        not_yet("get_ticket")
    }

    async fn list_tickets(
        &self,
        filter: TicketFilter,
        cursor: Option<TicketCursor>,
        limit: i64,
    ) -> Result<TicketListPage, Error> {
        let _ = (filter, cursor, limit);
        not_yet("list_tickets")
    }

    async fn assign_ticket(
        &self,
        ticket_id: &str,
        user_identifier: &str,
        new_status: Option<TicketStatus>,
    ) -> Result<bool, Error> {
        let _ = (ticket_id, user_identifier, new_status);
        not_yet("assign_ticket")
    }

    async fn update_ticket_status(
        &self,
        ticket_id: &str,
        new_status: TicketStatus,
        completed_at: Option<DateTime<Utc>>,
        notes: Option<String>,
    ) -> Result<bool, Error> {
        let _ = (ticket_id, new_status, completed_at, notes);
        not_yet("update_ticket_status")
    }
}
