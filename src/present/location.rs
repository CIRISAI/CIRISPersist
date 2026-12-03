//! The location lane: `location::LocationRow` for [`PRow`] (CC 3.3.3, family
//! `location_proof:v1`; CC 3.2, K37 and K39).
//!
//! This file maps wire members to accessors and decides nothing. Whether a
//! proof is in force, whether a roster version admits the members it adds,
//! and whether a cell is inside a constraint are the crate's
//! (`location::in_force`, `location::admits_member`, `location::h3::contains`),
//! over the crate's `Concluded`. A cell is read as the 64-bit H3 index its
//! `cell_id` spells (15 lowercase hex characters); a text that is not one
//! reads as no cell, which the crate contains in nothing.

use super::k5::location::LocationRow;
use super::{Id, Ms, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::sync::OnceLock;

/// The family of a location proof (`location_proof:v1`).
const P_LOCATION_PROOF: &str = "location_proof:{version}";
const ROLE_TARGET: &str = "target";

fn proof_family() -> &'static str {
    static F: OnceLock<String> = OnceLock::new();
    F.get_or_init(|| family_id(P_LOCATION_PROOF))
}

/// The H3 index a `cell_id` (or a constraint's `cell_id`) spells, as the
/// caller decoded it: `None` for a text that is not hex.
#[must_use]
pub fn cell_index(cell_id: &str) -> Option<u64> {
    u64::from_str_radix(cell_id, 16).ok()
}

fn ms_member(row: &PRow, name: &str) -> Option<Ms> {
    row.payload
        .as_ref()
        .and_then(|p| p.get_text(name))
        .and_then(ciris_verify_core::cde::Value::as_i64)
}

impl LocationRow for PRow {
    type T = Ms;

    fn is_location_proof(&self) -> bool {
        self.family == proof_family()
    }

    /// The proof's subject: its `sub` (a proof is its subject's own).
    fn proof_subject(&self) -> Option<&String> {
        self.is_location_proof().then_some(&self.sub)
    }

    fn proof_cell(&self) -> Option<u64> {
        if !self.is_location_proof() {
            return None;
        }
        self.payload
            .as_ref()
            .and_then(|p| p.get_text("cell_id"))
            .and_then(ciris_verify_core::cde::Value::as_text)
            .and_then(cell_index)
    }

    fn proof_from(&self) -> Option<Ms> {
        self.is_location_proof().then_some(self.asserted_at_ms)
    }

    fn proof_until(&self) -> Option<Ms> {
        if !self.is_location_proof() {
            return None;
        }
        ms_member(self, "valid_until")
    }

    /// A `withdraws` row names the row it withdraws under `refs.target`.
    fn proof_withdraws(&self) -> Option<&Id> {
        if self.row_type != "withdraws" {
            return None;
        }
        self.refs
            .iter()
            .find(|n| n.role == ROLE_TARGET)
            .map(|n| &n.row)
    }

    fn version_instant(&self) -> Option<Ms> {
        Some(self.asserted_at_ms)
    }

    /// `refs.also.cites`, as the seat lane reads it.
    fn version_cites(&self) -> &[Id] {
        &self.seat.cites
    }
}
