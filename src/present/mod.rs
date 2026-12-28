//! Presentation: a stored edition-2 row as the views `ciris-kernel`
//! reads (v62.0.0, the kernel swap).
//!
//! THE CONTRACT (Kernel's `ADOPTING.md`, "The wire map, and how to call",
//! and `WIRE_MAP.md`; read both before changing anything here):
//!
//! - Real rows in. Every [`PRow`] is built from statements this node holds
//!   and verified at its door. Nothing is synthesised: no made-up row, head,
//!   version or id.
//! - One crate row per ROW ID. The statements of a counted row land on one
//!   [`PRow`]; a later voice presents the same row again with one more
//!   voice.
//! - No verdict in, no verdict out. No stored conclusion is fed back as a
//!   row field, and no answer of the crate is written to a table.
//! - No rule here. This module MAPS wire members to accessors (`WIRE_MAP.md`
//!   sections 6 and 7). A decision that reads more than one row belongs to
//!   the crate; if the crate lacks it, it is reported, not written here.
//! - No table of persist's own. The policy and acts tables are the vendored
//!   Constitution files, decoded and handed to `tables::law_from_tables` and
//!   `window::spec_from_policy` ([`tables`]).
//! - Keys are identity references as written on the wire
//!   (`urn:ietf:params:oauth:ckt:sha-256:…`); a `kid` is turned into one.
//!   Instants are POSIX milliseconds (`i64`), never mixed with µs.
//!
//! Layout: one file per view, so each can be built and reviewed alone.

pub mod audience;
pub mod blind;
pub mod blob;
pub mod content;
pub mod key_grant;
pub mod keys;
pub mod kind;
pub mod location;
pub mod mls;
pub mod moderation;
pub mod refused;
pub mod root;
pub mod route;
pub mod row;
pub mod seat;
pub mod selectors;
pub mod standing;
pub mod tables;
pub mod window;

pub use row::{PRow, PVoice, PresentError};

/// The crate, at the tag `Cargo.toml` pins.
pub use ciris_kernel5 as k5;

/// A key as the crate sees it: the identity reference, as written.
pub type Key = String;
/// A row id or an object id.
pub type Id = crate::federation::edition2::names::RowId;
/// A scope word, a policy word, a family parameter.
pub type Word = String;
/// POSIX milliseconds.
pub type Ms = i64;
