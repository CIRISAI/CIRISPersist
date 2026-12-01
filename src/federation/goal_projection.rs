//! v60.0.0 (CIRISPersist#988 item 4; CC 3.1.9.7, CC 2.4.2,
//! CLM-silo-projection-rebuildable) — **the `goals` table is the projection
//! of the goal rows this node holds.**
//!
//! # The fold, per declaration
//!
//! A goal is its declaration `D` (a `scores` row on `goal:{scale}:v1`,
//! admitted by [`super::goal::check_goal_row_admission`]) and the structural
//! rows that name it:
//!
//! 1. **the head** — follow the amendment chain from `D`: at each link, the
//!    declarer's `supersedes` naming that link and carrying a well-formed goal
//!    body ([`chain_next`]); the §6.1 replay rule leaves at most one per link,
//!    and a tie is broken as §6.1 breaks it. The body projected is the head's;
//! 2. **the retractions** — the `withdraws` / `recants` naming `D` whose
//!    attester is entitled to retract it
//!    ([`retraction_entitled`](super::precedence::retraction_entitled)); the
//!    §6.1 [`precedence_winner`](super::precedence::precedence_winner) of
//!    them decides: a `recants` winner removes the goal (never mine), a
//!    `withdraws` winner retires it at its signed instant.
//!
//! The goal's id, declarer and `declared_at` are `D`'s; `attestation_id` and
//! `persist_row_hash` are the head's. Every column is a pure function of held
//! rows, so the table is byte-equal to its from-rows rebuild, and the order
//! rows arrive in never changes it: whichever row of a chain lands last, the
//! executor refolds the whole declaration ([`refold_goal`]) in that row's
//! transaction.
//!
//! # Who decides
//!
//! [`goal_to_refold`] (which declaration a put touches; read through the
//! directory in the shared plan), [`chain_next`] and [`fold_goal`] are the
//! whole decision. The backends' executors only read the declaration and the
//! rows naming each link, and write what [`fold_goal`] returns.

use super::goal::{canonicalize_goal_text, goal_body_of, GoalBody};
use super::types::{attestation_type, Attestation};

/// The longest amendment chain the fold follows (a bound on the reads one
/// refold makes; a chain past it projects the link reached).
pub const MAX_GOAL_CHAIN: usize = 256;

/// One `goals` row, as the fold writes it.
#[derive(Debug, Clone, PartialEq)]
pub struct GoalProjection {
    /// The declaration's id.
    pub goal_id: String,
    /// The declaration's attester.
    pub declared_by_key_id: String,
    /// The declaration's signed instant.
    pub declared_at: chrono::DateTime<chrono::Utc>,
    /// The head's body.
    pub body: GoalBody,
    /// The winning `withdraws`' signed instant.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The head's id.
    pub attestation_id: String,
    /// The head's `persist_row_hash`.
    pub persist_row_hash: String,
}

impl GoalProjection {
    /// `goal_text_canonical`.
    #[must_use]
    pub fn goal_text_canonical(&self) -> String {
        canonicalize_goal_text(&self.body.goal_text)
    }

    /// `meta_deliberation`, as the column stores it (JSON text).
    #[must_use]
    pub fn meta_deliberation(&self) -> Option<String> {
        self.body
            .meta_goal_alignment
            .deliberation_ref
            .as_ref()
            .map(|d| serde_json::json!(d).to_string())
    }

    /// The read type.
    #[must_use]
    pub fn to_goal(&self) -> super::goal::Goal {
        super::goal::Goal {
            goal_id: self.goal_id.clone(),
            declared_by_key_id: self.declared_by_key_id.clone(),
            declared_at: self.declared_at,
            goal_text: self.body.goal_text.clone(),
            scope: self.body.scope.clone(),
            meta_goal_alignment: self.body.meta_goal_alignment.clone(),
            score: self.body.score,
            retired_at: self.retired_at,
            attestation_id: self.attestation_id.clone(),
        }
    }
}

/// Is `row` a goal declaration (a `scores` row on the goal family with a
/// well-formed body)?
#[must_use]
pub fn is_goal_declaration(row: &Attestation) -> bool {
    row.attestation_type == attestation_type::SCORES && goal_body_of(row).is_some()
}

/// Is `c` an amendment of `decl`'s goal: its declarer's `supersedes`
/// carrying a well-formed goal body?
fn is_amendment_of(decl: &Attestation, c: &Attestation) -> bool {
    c.attestation_type == attestation_type::SUPERSEDES
        && c.attesting_key_id == decl.attesting_key_id
        && goal_body_of(c).is_some()
}
